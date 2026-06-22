import { Router, Request, Response, NextFunction } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import {
  hashPassword,
  verifyPassword,
  createTotpSecret,
  encryptSecret,
  decryptSecret,
  generateTotpQrUrl,
  verifyTotpToken,
  generateTotpToken,
  createRecoveryCodes,
  createRecoveryCodeHash,
  signAccessToken,
  signRefreshToken,
  verifyToken,
  randomToken,
  sha256Hex,
  randomId,
} from "../security.js";
import { getStore } from "../store.js";
import { config } from "../config.js";
import { authGuard } from "../middleware/auth.js";
import { chainClient } from "./chain/client.js";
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
  AuditAnchorStatus,
} from "@blockchain-mfa/shared";

// ─── Zod Schemas ────────────────────────────────────

const registerSchema = z.object({
  email: z.string().email("Invalid email format"),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .regex(/[A-Z]/, "Password must contain an uppercase letter")
    .regex(/[a-z]/, "Password must contain a lowercase letter")
    .regex(/[0-9]/, "Password must contain a number"),
  displayName: z.string().min(2, "Display name must be at least 2 characters"),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string(),
});

const verifyChallengeSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  token: z.string(),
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

const refreshSchema = z.object({
  refreshToken: z.string(),
});

const logoutSchema = z.object({
  refreshToken: z.string().optional(),
  allDevices: z.boolean().optional(),
});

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
    confirmedAt: factor.confirmedAt?.toISOString() ?? null,
    createdAt: factor.createdAt.toISOString(),
  };
}

function createAuthEvent(
  userId: string | undefined,
  eventType: string,
  outcome: AuthEventOutcome,
  reason: string | undefined,
  requestId: string,
  ip: string,
  userAgent: string,
  opts?: { proofHash?: string; merkleRoot?: string }
) {
  const ipHash = sha256Hex(ip || "unknown");
  const uaHash = sha256Hex(userAgent || "unknown");
  const userCommitment = sha256Hex(`${userId ?? "anon"}:${eventType}`);
  const factorCommitment = sha256Hex(`${eventType}:${outcome}`);
  const requestCommitment = sha256Hex(`${requestId}:${ipHash}`);
  const eventHash = sha256Hex(
    `${eventType}:${userId ?? "anon"}:${outcome}:${requestId}:${Date.now()}`
  );

  // Create the audit row, then trigger async on-chain anchor (non-blocking).
  // Promise.resolve wrap makes the chain robust to mocked prisma that returns
  // undefined instead of a real Promise (common in unit tests).
  return Promise.resolve(
    prisma.authEvent.create({
      data: {
        eventType,
        actorUserId: userId ?? null,
        outcome,
        reason,
        eventHash,
        userCommitment,
        factorCommitment,
        requestCommitment,
        requestId,
        ipHash,
        userAgentHash: uaHash,
        proofHash: opts?.proofHash,
        merkleRoot: opts?.merkleRoot,
        anchorStatus: AuditAnchorStatus.Queued,
      },
    })
  )
    .then((event) => {
      // Async anchor — non-blocking. User does NOT wait for the tx.
      anchorEventAsync(event?.id, eventHash);
      return event;
    })
    .catch((err) => {
      // Log but don't throw — audit failures must not break auth flows.
      console.warn("[audit] createAuthEvent create failed:", err);
    });
}

/**
 * Fire-and-forget on-chain anchor of an audit event. If chain is not
 * configured, the event is marked as simulated. Never rejects — all
 * errors are swallowed and logged.
 */
function anchorEventAsync(eventId: string | undefined, eventHash: string) {
  if (!eventId) return;
  const mark = (status: AuditAnchorStatus, extra: Record<string, unknown> = {}) => {
    Promise.resolve(
      prisma.authEvent.update({ where: { id: eventId }, data: { anchorStatus: status, ...extra } })
    ).catch((e) => console.warn("[audit] status update failed:", e));
  };

  if (!chainClient.enabled) {
    mark(AuditAnchorStatus.Simulated);
    return;
  }

  chainClient.auditTrail
    .anchorEvent(eventHash)
    .then(async (txHash) => {
      if (!txHash) {
        mark(AuditAnchorStatus.Simulated);
        return;
      }
      const receipt = await chainClient.waitForTx(txHash);
      if (receipt?.status === "success") {
        mark(AuditAnchorStatus.Anchored, {
          txHash,
          blockNumber: receipt.blockNumber,
          chainId: config.chainId,
        });
      } else {
        mark(AuditAnchorStatus.Failed, {
          txHash,
          anchorError: "tx reverted",
        });
      }
    })
    .catch((err) => {
      mark(AuditAnchorStatus.Failed, {
        anchorError:
          err instanceof Error
            ? err.message.slice(0, 500)
            : String(err).slice(0, 500),
      });
    });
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
      userId,
      tokenHash: sha256Hex(refreshToken),
      factorsUsed: 1,
      factorsRequired: 1,
      ipHash,
      userAgentHash: uaHash,
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    },
  });

  return { accessToken, refreshToken, sessionId };
}

// ─── Route Handler ──────────────────────────────────

const wrap =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>) =>
  (req: Request, res: Response, next: NextFunction) =>
    fn(req, res, next).catch(next);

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
      const totpSecret = createTotpSecret();
      const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);
      const recoveryCodes = createRecoveryCodes();

      const user = await prisma.user.create({
        data: {
          email,
          displayName,
          credentials: {
            create: { type: "password", passwordHash },
          },
          factors: {
            create: {
              type: FactorType.Totp,
              status: FactorStatus.Pending,
              label: config.issuerName,
              secretCiphertext: encrypted.ciphertext,
              secretIv: encrypted.iv,
              secretTag: encrypted.tag,
              keySalt: encrypted.salt,
            },
          },
          recoveryCodes: {
            create: await Promise.all(
              recoveryCodes.map(async (code) => ({
                codeHash: await createRecoveryCodeHash(code),
              }))
            ),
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

      // Generate QR code
      const qrUrl = generateTotpQrUrl(totpSecret, email);
      const qrModule = await import("qrcode");
      const qrCode = await qrModule.default.toDataURL(qrUrl);

      const factor = user.factors[0];

      // Issue tokens immediately so the freshly registered user can call
      // authenticated routes (e.g. /factors/totp/confirm) without logging in
      // again. Registration already verified password strength & email.
      const tokens = await createTokens(
        user.id,
        user.email,
        user.roles,
        ip,
        ua
      );

      const response: RegisterResponse = {
        user: toPublicUser(user),
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
        totpEnrollment: {
          factorId: factor.id,
          secret: totpSecret,
          qrCode,
          recoveryCodes,
        },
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

      const activeFactors = user.factors;
      const ipHash = sha256Hex(ip);
      const uaHash = sha256Hex(ua);

      if (activeFactors.length > 0) {
        // Create MFA challenge
        const challenge = await prisma.mfaChallenge.create({
          data: {
            userId: user.id,
            requestId,
            factorType: activeFactors[0].type,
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
          factors: activeFactors.map(toFactorInfo),
          expiresAt: challenge.expiresAt.toISOString(),
        };

        res.json(response);
      } else {
        // No MFA — direct login
        const tokens = await createTokens(
          user.id,
          user.email,
          user.roles,
          ip,
          ua
        );

        await prisma.user.update({
          where: { id: user.id },
          data: { lastLoginAt: new Date() },
        });

        await createAuthEvent(
          user.id,
          "auth.login.success",
          AuthEventOutcome.Success,
          undefined,
          requestId,
          ip,
          ua
        );

        const response: LoginResponse = {
          status: "authenticated",
          accessToken: tokens.accessToken,
          refreshToken: tokens.refreshToken,
          user: toPublicUser(user),
        };

        res.json(response);
      }
    })
  );

  // ── Verify Challenge ──────────────────────────────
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
        await prisma.mfaChallenge.update({
          where: { id: challengeId },
          data: { status: ChallengeStatus.Expired },
        });
        throw new AppError("AUTH_007", 410, "Challenge expired");
      }

      if (challenge.attempts >= MAX_MFA_ATTEMPTS) {
        await prisma.mfaChallenge.update({
          where: { id: challengeId },
          data: { status: ChallengeStatus.Failed },
        });
        throw new AppError("AUTH_008", 429, "Too many MFA attempts");
        }

        // Increment attempts
        await prisma.mfaChallenge.update({
          where: { id: challengeId },
          data: { attempts: { increment: 1 } },
        });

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
                const { verifyZKPassProof } = await import("../zkp/passwordless.js");
                const store = getStore();
                const challengeData = await store.get(`zkpass:challenge:${challengeId}`);
                if (challengeData) {
                  const { uid, nonce } = JSON.parse(challengeData);
                  verified = await verifyZKPassProof(proofData, uid, nonce, factor.commitment);
                }
                // No challenge data → verified stays false (was previously bypassed).
              } catch {
                verified = false;
              }
            }
            break;
          }

          case FactorType.ZkTotp: {
            // zkAuth = TOTP (RFC 6238) + Merkle proof that the code is a member of
            // the tree registered at enroll time.
            if (!factor.secretCiphertext) break;
            const zkSecret = decryptSecret(
              { ciphertext: factor.secretCiphertext, iv: factor.secretIv!, tag: factor.secretTag!, salt: factor.keySalt ?? undefined },
              config.appEncryptionKey
            );
            // 1) The token must be a valid current TOTP for this factor's secret.
            if (!verifyTotpToken(token, zkSecret)) {
              verified = false;
              break;
            }
            // 2) The Merkle proof must anchor that code to the registered root.
            if (merkleProof && factor.merkleRoot) {
              try {
                const { verifyZkAuthProof } = await import("../zkp/zkauth.js");
                const timestep = Math.floor(Date.now() / 30000);
                verified = verifyZkAuthProof(merkleProof, factor.merkleRoot, token, timestep);
              } catch {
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

        // Mark challenge as verified
        await prisma.mfaChallenge.update({
          where: { id: challengeId },
          data: {
            status: ChallengeStatus.Verified,
            consumedAt: new Date(),
          },
        });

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

        res.json({
          status: "authenticated",
          accessToken: tokens.accessToken,
          refreshToken: tokens.refreshToken,
          user: toPublicUser(challenge.user),
        });
      })
    );

    // ── Refresh ───────────────────────────────────────
    router.post(
      "/auth/refresh",
      wrap(async (req, res) => {
        const { refreshToken } = refreshSchema.parse(req.body);

        // Verify token
        let payload;
        try {
          payload = verifyToken(refreshToken);
        } catch {
          throw new AppError("AUTH_001", 401, "Invalid or expired refresh token");
        }

        // Check if session exists and not revoked
        const session = await prisma.session.findFirst({
          where: {
            tokenHash: sha256Hex(refreshToken),
            userId: payload.userId,
            revokedAt: null,
          },
        });

        if (!session) {
          throw new AppError("AUTH_001", 401, "Session not found or revoked");
        }

        // Revoke old session
        await prisma.session.update({
          where: { id: session.id },
          data: { revokedAt: new Date() },
        });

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

        res.json({
          accessToken: tokens.accessToken,
          refreshToken: tokens.refreshToken,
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

        // Revoke specific refresh token
        if (refreshToken && !allDevices) {
          try {
            const payload = verifyToken(refreshToken);
            await prisma.session.updateMany({
              where: {
                tokenHash: sha256Hex(refreshToken),
                userId: payload.userId,
                revokedAt: null,
              },
              data: { revokedAt: new Date() },
            });
          } catch {
            // Token invalid, ignore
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
