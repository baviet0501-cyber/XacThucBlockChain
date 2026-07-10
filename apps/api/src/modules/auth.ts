import { Router } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import {
  hashPassword,
  verifyPassword,
  decryptSecret,
  verifyTotpToken,
  generateTotpToken,
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
  randomToken,
  sha256Hex,
  randomId,
} from "../security.js";
import {
  mintWalletEnrollmentToken,
  verifyWalletEnrollmentToken,
  walletEnrollmentStoreKey,
} from "../wallet-tokens.js";
import { getStore } from "../store.js";
import { config } from "../config.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { chainClient } from "./chain/client.js";
import { createAuthEvent } from "./audit-anchor.js";
import { normalizeZkAuthPublicSignals } from "../zkp/zkauth-proof.js";
import {
  AppError,
  ErrorCodes,
  type PublicUser,
  type FactorInfo,
  type LoginResponse,
  type RegisterResponse,
  type AuthTokens,
  CHALLENGE_TTL_MINUTES,
  SESSION_TTL_DAYS,
  MAX_MFA_ATTEMPTS,
  FactorType,
  FactorStatus,
  ChallengeStatus,
  AuthEventOutcome,
} from "@blockchain-mfa/shared";

// ─── Zod Schemas ────────────────────────────────────

const registerSchema = z.object({
  email: z.string().trim().toLowerCase().email("Invalid email format").max(254),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password must be at most 128 characters")
    .regex(/[A-Z]/, "Password must contain an uppercase letter")
    .regex(/[a-z]/, "Password must contain a lowercase letter")
    .regex(/[0-9]/, "Password must contain a number"),
  displayName: z.string().trim().min(2, "Display name must be at least 2 characters").max(100),
});

const loginSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(1).max(128),
});

const verifyChallengeSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  token: z.string().max(128),
  proofData: z
    .object({
      pi_a: z.tuple([z.string(), z.string()]),
      pi_b: z.tuple([z.tuple([z.string(), z.string()]), z.tuple([z.string(), z.string()])]),
      pi_c: z.tuple([z.string(), z.string()]),
      pub_signals: z.array(z.string()),
    })
    .optional(),
  merkleProof: z
    .object({
      leafHash: z.string(),
      branchHashes: z.array(z.string()),
      pathIndices: z.array(z.number()),
      root: z.string(),
    })
    .optional(),
});

const refreshTokenField = z.string().trim().min(1).max(4096).optional();

const refreshSchema = z.object({
  refreshToken: refreshTokenField,
});

const logoutSchema = z.object({
  refreshToken: refreshTokenField,
  allDevices: z.boolean().optional(),
});

const refreshCookieName = "refreshToken";
const ZKPASS_REAL_CIRCUIT_VERSION = "v1.0.0";

function refreshCookieValue(token: string) {
  const maxAge = SESSION_TTL_DAYS * 24 * 60 * 60;
  return [
    `${refreshCookieName}=${encodeURIComponent(token)}`,
    "HttpOnly",
    "Path=/",
    "SameSite=Lax",
    `Max-Age=${maxAge}`,
    config.isDev ? "" : "Secure",
  ]
    .filter(Boolean)
    .join("; ");
}

function clearRefreshCookieValue() {
  return [
    `${refreshCookieName}=`,
    "HttpOnly",
    "Path=/",
    "SameSite=Lax",
    "Max-Age=0",
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    config.isDev ? "" : "Secure",
  ]
    .filter(Boolean)
    .join("; ");
}

function readRefreshToken(req: { body?: unknown; headers: { cookie?: string | string[] | undefined } }) {
  const bodyToken = (req.body as { refreshToken?: string } | undefined)?.refreshToken;
  if (bodyToken) return bodyToken;

  const cookieHeader = Array.isArray(req.headers.cookie)
    ? req.headers.cookie.join("; ")
    : req.headers.cookie;
  if (!cookieHeader) return undefined;

  const match = cookieHeader.match(
    new RegExp(`(?:^|; )${refreshCookieName}=([^;]+)`)
  );
  return match ? decodeURIComponent(match[1]) : undefined;
}

function setRefreshCookie(res: { setHeader: (name: string, value: string) => void }, token: string) {
  res.setHeader("Set-Cookie", refreshCookieValue(token));
}

function clearRefreshCookie(res: { setHeader: (name: string, value: string) => void }) {
  res.setHeader("Set-Cookie", clearRefreshCookieValue());
}

async function createWalletEnrollmentToken(userId: string): Promise<string> {
  const token = mintWalletEnrollmentToken({ userId });
  const payload = verifyWalletEnrollmentToken(token);
  await getStore().set(
    walletEnrollmentStoreKey(payload.jti),
    JSON.stringify({ userId }),
    10 * 60 * 1000
  );
  return token;
}

// ─── Helpers ────────────────────────────────────────

function toPublicUser(user: any): PublicUser {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    roles: user.roles,
    mfaEnabled: user.factors?.some(
      (f: any) => f.status === "active"
    ) ?? false,
    createdAt: user.createdAt.toISOString(),
    lastLoginAt: user.lastLoginAt?.toISOString() ?? null,
  };
}

function toFactorInfo(factor: any): FactorInfo {
  return {
    id: factor.id,
    type: factor.type,
    status: factor.status,
    label: factor.label,
    walletBound: Boolean(factor.walletBindingId),
    confirmedAt: factor.confirmedAt?.toISOString() ?? null,
    createdAt: factor.createdAt.toISOString(),
  };
}

async function assertFactorAvailableOnChain(factor: {
  type: string;
  commitment?: string | null;
  merkleRoot?: string | null;
}) {
  if (factor.type === FactorType.ZkPasswordless && factor.commitment) {
    const active = await chainClient.commitmentRegistry.verify(factor.commitment);
    if (active === false) {
      throw new AppError("FACTOR_003", 403, "ZKPass factor has been revoked on-chain");
    }
    if (active === null && config.isStrictBlockchainMode) {
      throw new AppError("BLOCKCHAIN_003", 503, "Chain state unavailable for ZKPass verification");
    }
  }

  if (factor.type === FactorType.ZkTotp && factor.merkleRoot) {
    if (!chainClient.enabled) {
      if (config.isStrictBlockchainMode) {
        throw new AppError("BLOCKCHAIN_003", 503, "Chain state unavailable for zkAuth verification");
      }
      return;
    }

    try {
      const publicClientVerify = await chainClient.merkleRootRegistry.verifyActiveRoot?.(factor.merkleRoot);
      if (publicClientVerify === false) {
        throw new AppError("FACTOR_003", 403, "zkAuth factor has been revoked on-chain");
      }
      if (publicClientVerify === null && config.isStrictBlockchainMode) {
        throw new AppError("BLOCKCHAIN_003", 503, "Chain state unavailable for zkAuth verification");
      }
    } catch (err) {
      if (err instanceof AppError) throw err;
      if (config.isStrictBlockchainMode) {
        throw new AppError("BLOCKCHAIN_003", 503, "Chain state unavailable for zkAuth verification");
      }
    }
  }
}

async function createTokens(
  userId: string,
  email: string,
  roles: string[],
  ip: string,
  userAgent: string
): Promise<AuthTokens & { sessionId: string }> {
  const sessionId = randomId();
  const ipHash = sha256Hex(ip || "unknown");
  const uaHash = sha256Hex(userAgent || "unknown");

  const payload = { userId, email, roles, sessionId };
  const accessToken = signAccessToken(payload);
  const refreshToken = signRefreshToken(payload);

  // Store session
  await prisma.session.create({
      data: {
        id: sessionId,
        userId,
        tokenHash: sha256Hex(refreshToken),

      factorsUsed: 2,
      factorsRequired: 2,
      ipHash,
      userAgentHash: uaHash,
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    },
  });

  return { accessToken, refreshToken, sessionId };
}

// ─── Route Handler ──────────────────────────────────

export function registerAuthRoutes(router: Router): Router {
  // ── Register ─────────────────────────────────────
  router.post(
    "/auth/register",
    wrap(async (req, res) => {
      const { email, password, displayName } = registerSchema.parse(req.body);
      const { requestId } = req;
      const ip = req.ip ?? "unknown";
      const ua = req.headers["user-agent"] ?? "unknown";

      // Check existing user
      const existing = await prisma.user.findUnique({ where: { email } });
      if (existing) {
        throw new AppError("AUTH_003", 409, "Email already registered");
      }

      // Create user
      const passwordHash = await hashPassword(password);
      const user = await prisma.user.create({
        data: {
          email,
          displayName,
          credentials: {
            create: { type: "password", passwordHash },
          },
        },
        include: { factors: true },
      });

      // Create audit event
      await createAuthEvent(
        user.id,
        "auth.register",
        AuthEventOutcome.Success,
        undefined,
        requestId,
        ip,
        ua
      );

      const setupToken = await createWalletEnrollmentToken(user.id);

      const response: RegisterResponse = {
        user: toPublicUser(user),
        status: "requires_wallet_enrollment",
        setupToken,
      };

      res.status(201).json(response);
    })
  );

  // ── Login ─────────────────────────────────────────
  router.post(
    "/auth/login",
    wrap(async (req, res) => {
      const { email, password } = loginSchema.parse(req.body);
      const { requestId } = req;
      const ip = req.ip ?? "unknown";
      const ua = req.headers["user-agent"] ?? "unknown";

      // Find user
      const user = await prisma.user.findUnique({
        where: { email },
        include: {
          credentials: true,
          factors: { where: { status: "active" } },
        },
      });

      if (!user) {
        await createAuthEvent(
          undefined,
          "auth.login.failure",
          AuthEventOutcome.Failure,
          "user_not_found",
          requestId,
          ip,
          ua
        );
        throw new AppError("AUTH_001", 401, "Invalid email or password");
      }

      // Verify password
      const credential = user.credentials.find((c) => c.type === "password");
      if (!credential?.passwordHash) {
        throw new AppError("AUTH_001", 401, "Invalid email or password");
      }

      const valid = await verifyPassword(password, credential.passwordHash);
      if (!valid) {
        await createAuthEvent(
          user.id,
          "auth.login.failure",
          AuthEventOutcome.Failure,
          "invalid_password",
          requestId,
          ip,
          ua
        );
        throw new AppError("AUTH_001", 401, "Invalid email or password");
      }

      const binding = await prisma.walletBinding.findUnique({
        where: { userId: user.id },
        include: { factors: { where: { status: FactorStatus.Active } } },
      });
      const ipHash = sha256Hex(ip);
      const uaHash = sha256Hex(ua);

      if (binding?.status === "active") {
        const walletFactors = binding.factors.filter(
          (factor: any) =>
            factor.walletBindingId === binding.id &&
            (factor.type === FactorType.ZkPasswordless || factor.type === FactorType.ZkTotp)
        );
        if (walletFactors.length !== 2) {
          throw new AppError("AUTH_005", 409, "Wallet MFA enrollment is incomplete");
        }
        // Create MFA challenge
        const challenge = await prisma.mfaChallenge.create({
          data: {
            userId: user.id,
            requestId,
            factorType: FactorType.ZkPasswordless,
            ipHash,
            userAgentHash: uaHash,
            expiresAt: new Date(
              Date.now() + CHALLENGE_TTL_MINUTES * 60 * 1000
            ),
          },
        });

        await createAuthEvent(
          user.id,
          "auth.challenge.created",
          AuthEventOutcome.Success,
          undefined,
          requestId,
          ip,
          ua
        );

        const response: LoginResponse = {
          status: "requires_mfa",
          challengeId: challenge.id,
          factors: walletFactors.map(toFactorInfo),
          expiresAt: challenge.expiresAt.toISOString(),
        };

        res.json(response);
      } else {
        // No MFA — direct login
        if (binding) {
          throw new AppError("AUTH_004", 409, "Wallet recovery is required before this account can enroll again");
        }
        const factorHistory = await prisma.factor.findMany({
          where: {
            userId: user.id,
            type: { in: [FactorType.ZkPasswordless, FactorType.ZkTotp] },
          },
          select: { id: true },
          take: 1,
        });
        if (factorHistory.length > 0) {
          throw new AppError("AUTH_004", 409, "Wallet recovery is required for accounts with factor history");
        }
        const setupToken = await createWalletEnrollmentToken(user.id);
        const response: LoginResponse = {
          status: "requires_wallet_enrollment",
          setupToken,
        };

        res.json(response);
      }
    })
  );

  // ── Verify Challenge ──────────────────────────────
  router.post(
    "/auth/challenge/verify",
    wrap(async () => {
      throw new AppError("AUTH_005", 410, "Legacy single-factor verification is disabled; use ordered wallet MFA");
    })
  );

  router.post(
    "/auth/challenge/verify",
    wrap(async (req, res) => {
      const { challengeId, factorId, token, proofData, merkleProof } =
        verifyChallengeSchema.parse(req.body);
      const { requestId } = req;
      const ip = req.ip ?? "unknown";
      const ua = req.headers["user-agent"] ?? "unknown";

      // Find challenge
      const challenge = await prisma.mfaChallenge.findUnique({
        where: { id: challengeId },
        include: { user: true },
      });

      if (!challenge) {
        throw new AppError("AUTH_004", 404, "Challenge not found");
      }

      if (challenge.status !== "pending") {
        throw new AppError("AUTH_004", 400, "Challenge already consumed");
      }

      if (new Date() > challenge.expiresAt) {
        await prisma.mfaChallenge.updateMany({
          where: {
            id: challengeId,
            status: ChallengeStatus.Pending,
          },
          data: { status: ChallengeStatus.Expired },
        });
        throw new AppError("AUTH_007", 410, "Challenge expired");
      }

      if (
        challenge.ipHash !== sha256Hex(ip) ||
        challenge.userAgentHash !== sha256Hex(ua)
      ) {
        throw new AppError("AUTH_004", 403, "Challenge context mismatch");
      }

      if (challenge.attempts >= MAX_MFA_ATTEMPTS) {
        throw new AppError("AUTH_008", 429, "Too many MFA attempts");
      }

        // Reserve one attempt atomically. The conditional update is evaluated
        // against the current row, so concurrent requests cannot all pass a
        // stale attempts check and exceed the configured limit.
        const attemptStartedAt = new Date();
        const reservedAttempt = await prisma.mfaChallenge.updateMany({
          where: {
            id: challengeId,
            status: ChallengeStatus.Pending,
            expiresAt: { gt: attemptStartedAt },
            attempts: { lt: MAX_MFA_ATTEMPTS },
          },
          data: { attempts: { increment: 1 } },
        });
        if (reservedAttempt.count !== 1) {
          const latestChallenge = await prisma.mfaChallenge.findUnique({
            where: { id: challengeId },
          });
          if (!latestChallenge) {
            throw new AppError("AUTH_004", 404, "Challenge not found");
          }
          if (latestChallenge.status !== ChallengeStatus.Pending) {
            throw new AppError("AUTH_004", 400, "Challenge already consumed");
          }
          if (new Date() > latestChallenge.expiresAt) {
            await prisma.mfaChallenge.updateMany({
              where: {
                id: challengeId,
                status: ChallengeStatus.Pending,
              },
              data: { status: ChallengeStatus.Expired },
            });
            throw new AppError("AUTH_007", 410, "Challenge expired");
          }
          if (latestChallenge.attempts >= MAX_MFA_ATTEMPTS) {
            throw new AppError("AUTH_008", 429, "Too many MFA attempts");
          }
          throw new AppError("AUTH_004", 400, "Challenge unavailable");
        }

        // Find factor
        const factor = await prisma.factor.findUnique({
          where: { id: factorId },
        });

        if (!factor || factor.userId !== challenge.userId) {
          throw new AppError("FACTOR_003", 403, "Factor not owned by user");
        }
        if (factor.status !== "active") {
          throw new AppError("FACTOR_002", 400, "Factor is not active");
        }
        if (
          factor.walletBindingId &&
          (factor.type === FactorType.ZkPasswordless || factor.type === FactorType.ZkTotp)
        ) {
          throw new AppError(
            "AUTH_004",
            409,
            "Wallet-bound ZK factors require the ordered wallet MFA flow"
          );
        }

        await assertFactorAvailableOnChain(factor);

        let verified = false;

        switch (factor.type) {
          case FactorType.Totp: {
            const secret = decryptSecret(
              {
                ciphertext: factor.secretCiphertext!,
                iv: factor.secretIv!,
                tag: factor.secretTag!,
                salt: factor.keySalt ?? undefined,
              },
              config.appEncryptionKey
            );
            verified = verifyTotpToken(token, secret);
            break;
          }

          case FactorType.ZkPasswordless: {
            // Real ZK proof verification using snarkjs.
            // No bypass: if there's no proof, or no challenge data, verification fails.
            if (proofData && factor.commitment) {
              try {
                if (
                  config.isRealZkPassProofMode &&
                  factor.circuitVersion !== ZKPASS_REAL_CIRCUIT_VERSION
                ) {
                  throw new AppError(
                    "ZK_002",
                    401,
                    `Unsupported ZKPass circuitVersion: ${factor.circuitVersion ?? "missing"}`
                  );
                }
                const { verifyZKPassProof } = await import("../zkp/passwordless.js");
                const store = getStore();
                const challengeData = await store.get(`zkpass:challenge:${challengeId}`);
                if (challengeData) {
                  const { uid, nonce } = JSON.parse(challengeData);
                  verified = await verifyZKPassProof(proofData, uid, nonce, factor.commitment);
                }
                // No challenge data → verified stays false (was previously bypassed).
              } catch (err) {
                if (err instanceof AppError) throw err;
                verified = false;
              }
            }
            break;
          }

          case FactorType.ZkTotp: {
            const store = getStore();
            const markerKey = `zkauth:verified:${challengeId}:${factorId}`;
            const markerData = await store.get(markerKey);

            if (token === "zkauth" && markerData && factor.merkleRoot) {
              try {
                const marker = JSON.parse(markerData) as { timestep?: unknown; merkleRoot?: unknown; nonce?: unknown };
                const proofStep = Number(marker.timestep);
                if (
                  marker.merkleRoot === factor.merkleRoot &&
                  typeof marker.nonce === "string" &&
                  Number.isInteger(proofStep)
                ) {
                  verified = true;
                  await store.del(markerKey);
                  await prisma.factor.update({
                    where: { id: factorId },
                    data: { lastUsedStep: proofStep },
                  });
                }
              } catch {
                verified = false;
              }
            }

            if (!verified && proofData && factor.merkleRoot) {
              try {
                const challengeData = await store.get(`zkauth:challenge:${challengeId}`);
                if (challengeData) {
                  const { nonce, timestep: challengeStep, merkleRoot } = JSON.parse(challengeData);
                  const signals = normalizeZkAuthPublicSignals(proofData.pub_signals);
                  const proofStep = Number(signals?.timestep);
                  const stepOk = Number.isInteger(proofStep) && [challengeStep - 1, challengeStep, challengeStep + 1].includes(proofStep);
                  if (signals?.nonce === nonce && stepOk && merkleRoot === factor.merkleRoot) {
                    const { verifyZkAuthGroth16Proof } = await import("../zkp/zkauth-proof.js");
                    verified = await verifyZkAuthGroth16Proof(proofData, factor.merkleRoot, proofStep, nonce);
                    if (verified) {
                      await store.del(`zkauth:challenge:${challengeId}`);
                      await prisma.factor.update({
                        where: { id: factorId },
                        data: { lastUsedStep: proofStep },
                      });
                    }
                  }
                }
              } catch (err) {
                if (err instanceof AppError) throw err;
                verified = false;
              }
            }
            break;
          }

          default:
            throw new AppError("FACTOR_007", 400, "Unsupported factor type");
        }

        if (!verified) {
          await createAuthEvent(
            challenge.userId,
            `factor.${factor.type}.verify.failure`,
            AuthEventOutcome.Failure,
            "invalid_token",
            requestId,
            ip,
            ua
          );
          throw new AppError("AUTH_006", 401, "Invalid MFA token");
        }

        // Atomically consume the challenge. Multiple proof requests can finish
        // concurrently, but only the request that wins this pending -> verified
        // compare-and-set is allowed to create a session.
        const consumedAt = new Date();
        const consumed = await prisma.mfaChallenge.updateMany({
          where: {
            id: challengeId,
            status: ChallengeStatus.Pending,
            expiresAt: { gt: consumedAt },
          },
          data: {
            status: ChallengeStatus.Verified,
            consumedAt,
          },
        });
        if (consumed.count !== 1) {
          throw new AppError("AUTH_004", 400, "Challenge already consumed");
        }

        // Create tokens
        const tokens = await createTokens(
          challenge.user.id,
          challenge.user.email,
          challenge.user.roles,
          ip,
          ua
        );

        // Update last login
        await prisma.user.update({
          where: { id: challenge.user.id },
          data: { lastLoginAt: new Date() },
        });

        // Create audit event
        await createAuthEvent(
          challenge.user.id,
          `factor.${factor.type}.verify.success`,
          AuthEventOutcome.Success,
          undefined,
          requestId,
          ip,
          ua
        );

        setRefreshCookie(res, tokens.refreshToken);
        res.json({
          status: "authenticated",
          accessToken: tokens.accessToken,
          user: toPublicUser(challenge.user),
        });
      })
    );

    // ── Refresh ───────────────────────────────────────
    router.post(
      "/auth/refresh",
      wrap(async (req, res) => {
        const { refreshToken: bodyRefreshToken } = refreshSchema.parse(req.body);
        const refreshToken = bodyRefreshToken ?? readRefreshToken(req);
        if (!refreshToken) {
          throw new AppError("AUTH_001", 401, "Missing refresh token");
        }

        // Verify token
        let payload;
        try {
          payload = verifyRefreshToken(refreshToken);
        } catch {
          throw new AppError("AUTH_001", 401, "Invalid or expired refresh token");
        }

        const sourceSession = await prisma.session.findFirst({
          where: {
            tokenHash: sha256Hex(refreshToken),
            userId: payload.userId,
            revokedAt: null,
            expiresAt: { gt: new Date() },
            factorsUsed: 2,
            factorsRequired: 2,
          },
        });
        const binding = await prisma.walletBinding.findUnique({ where: { userId: payload.userId } });
        if (!sourceSession || binding?.status !== "active") {
          throw new AppError("AUTH_001", 401, "Wallet MFA session required");
        }

        const revoked = await prisma.session.updateMany({
          where: {
            tokenHash: sha256Hex(refreshToken),
            userId: payload.userId,
            revokedAt: null,
          },
          data: { revokedAt: new Date() },
        });
        if (revoked.count === 0) {
          throw new AppError("AUTH_001", 401, "Session not found or revoked");
        }

        // Create new tokens
        const ip = req.ip ?? "unknown";
        const ua = req.headers["user-agent"] ?? "unknown";
        const tokens = await createTokens(
          payload.userId,
          payload.email,
          payload.roles,
          ip,
          ua
        );

        setRefreshCookie(res, tokens.refreshToken);
        res.json({
          accessToken: tokens.accessToken,
        });
      })
    );

    // ── Logout ────────────────────────────────────────
    router.post(
      "/auth/logout",
      authGuard,
      wrap(async (req, res) => {
        const { refreshToken, allDevices } = logoutSchema.parse(req.body);
        const store = getStore();
        const cookieRefreshToken = readRefreshToken(req);

        // Revoke specific refresh token
        if (!allDevices) {
          const tokenToRevoke = refreshToken ?? cookieRefreshToken;
          if (tokenToRevoke) {
            try {
              const payload = verifyRefreshToken(tokenToRevoke);
              await prisma.session.updateMany({
                where: {
                  tokenHash: sha256Hex(tokenToRevoke),
                  userId: payload.userId,
                  revokedAt: null,
                },
                data: { revokedAt: new Date() },
              });
            } catch {
              // Token invalid, ignore
            }
          }
        }

        // Revoke all sessions
        if (allDevices && req.user) {
          await prisma.session.updateMany({
            where: {
              userId: req.user.userId,
              revokedAt: null,
            },
            data: { revokedAt: new Date() },
          });
        }

        // Add access token to denylist
        const authHeader = req.headers.authorization;
        if (authHeader?.startsWith("Bearer ")) {
          const token = authHeader.slice(7);
          await store.set(`denylist:${token}`, "1", 15 * 60 * 1000); // 15 min
        }

        clearRefreshCookie(res);
        res.json({ message: "logged_out" });
      })
    );

    // ── Me ────────────────────────────────────────────
    router.get(
      "/auth/me",
      authGuard,
      wrap(async (req, res) => {
        const user = await prisma.user.findUnique({
          where: { id: req.user!.userId },
          include: {
            factors: true,
            sessions: {
              where: { revokedAt: null },
              orderBy: { createdAt: "desc" },
              take: 10,
            },
          },
        });

        if (!user) {
          throw new AppError("AUTH_001", 404, "User not found");
        }

        res.json({
          user: toPublicUser(user),
          factors: user.factors.map(toFactorInfo),
          activeSessions: user.sessions.length,
        });
      })
    );

    return router;
  }
