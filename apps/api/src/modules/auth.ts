import { Router } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import {
  hashPassword,
  verifyPassword,
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
  sha256Hex,
  randomId,
  passwordSchema,
} from "../security.js";
import { clientIp, clientUserAgent, requestContextHashes } from "../request-context.js";
import { getStore } from "../store.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { createAuthEvent } from "./audit-anchor.js";
import { clearRefreshCookie, setRefreshCookie } from "../refresh-cookie.js";
import { config } from "../config.js";
import {
  AppError,
  ErrorCodes,
  type PublicUser,
  type FactorInfo,
  type LoginResponse,
  type AuthTokens,
  CHALLENGE_TTL_MINUTES,
  FactorType,
  AuthEventOutcome,
} from "@blockchain-mfa/shared";

// ─── Zod Schemas ────────────────────────────────────

const registerSchema = z.object({
  email: z.string().trim().toLowerCase().email("Invalid email format").max(254),
  password: passwordSchema,
  displayName: z.string().trim().min(2, "Display name must be at least 2 characters").max(100),
});

const loginSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(1).max(128),
});

const refreshTokenField = z.string().trim().min(1).max(4096).optional();

const refreshSchema = z.object({
  refreshToken: refreshTokenField,
});

const logoutSchema = z.object({
  refreshToken: refreshTokenField,
  allDevices: z.boolean().optional(),
});

function readRefreshToken(req: { body?: unknown; headers: { cookie?: string | string[] | undefined } }) {
  const bodyToken = (req.body as { refreshToken?: string } | undefined)?.refreshToken;
  if (bodyToken) return bodyToken;

  const cookieHeader = Array.isArray(req.headers.cookie)
    ? req.headers.cookie.join("; ")
    : req.headers.cookie;
  if (!cookieHeader) return undefined;

  const match = cookieHeader.match(
    new RegExp("(?:^|; )refreshToken=([^;]+)")
  );
  return match ? decodeURIComponent(match[1]) : undefined;
}

// ─── Helpers ────────────────────────────────────────

function isCurrentZkFactor(factor: any): boolean {
  const binding = factor.walletBinding;
  return (
    factor.status === "active" &&
    (factor.type === FactorType.ZkPasswordless || factor.type === FactorType.ZkTotp) &&
    Boolean(factor.walletBindingId) &&
    binding?.status === "active" &&
    binding.userId === factor.userId &&
    binding.chainId === config.chainId
  );
}

function toPublicUser(user: any): PublicUser {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    roles: user.roles,
    mfaEnabled: user.factors?.some(isCurrentZkFactor) ?? false,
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

async function createTokens(
  userId: string,
  email: string,
  roles: string[],
  ip: string,
  userAgent: string,
  factorsUsed = 2,
  factorsRequired = 2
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

      factorsUsed,
      factorsRequired,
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
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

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

      const response = {
        user: toPublicUser(user),
        status: "registered",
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
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      // Find user
      const user = await prisma.user.findUnique({
        where: { email },
        include: {
          credentials: true,
          factors: { where: { status: "active" }, include: { walletBinding: true } },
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

      // The same helper the wallet-challenge and MFA verifiers use, so the
      // hashes stored on the challenge row below can actually be reproduced.
      const { ipHash, userAgentHash: uaHash } = requestContextHashes(req);
      const activeZkFactors = user.factors.filter(isCurrentZkFactor);

      if (activeZkFactors.length > 0) {
        // Create MFA challenge
        const challenge = await prisma.mfaChallenge.create({
          data: {
            userId: user.id,
            requestId,
            factorType: null,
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

        const response = {
          status: "requires_mfa",
          challengeId: challenge.id,
          factors: activeZkFactors.map(toFactorInfo),
          walletChainId: activeZkFactors[0].walletBinding?.chainId ?? config.chainId,
          expiresAt: challenge.expiresAt.toISOString(),
        } as const;

        res.json(response);
      } else {
        // No MFA — direct login
        const tokens = await createTokens(user.id, user.email, user.roles, ip, ua, 1, 1);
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
          user: toPublicUser(user),
        };

        setRefreshCookie(res, tokens.refreshToken);
        res.json(response);
      }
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
          },
        });
        if (!sourceSession) {
          throw new AppError("AUTH_001", 401, "Session not found or revoked");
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

        // Email and roles come from the user row, never from the token the
        // client just handed us. A refresh token minted before a demotion
        // carries the old roles in its payload, and copying them forward let
        // every rotation re-mint them for the token's full 30-day life — a
        // revoked admin kept admin claims as long as they kept refreshing.
        const user = await prisma.user.findUnique({
          where: { id: payload.userId },
        });
        if (!user) {
          throw new AppError("AUTH_001", 401, "Session not found or revoked");
        }

        const tokens = await createTokens(
          user.id,
          user.email,
          user.roles,
          clientIp(req),
          clientUserAgent(req),
          sourceSession.factorsUsed,
          sourceSession.factorsRequired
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
          } else if (req.user) {
            // Cookie-less API clients can still revoke the session authenticated
            // by their access token, invalidating its corresponding refresh token.
            await prisma.session.updateMany({
              where: {
                id: req.user.sessionId,
                userId: req.user.userId,
                revokedAt: null,
              },
              data: { revokedAt: new Date() },
            });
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
            factors: { include: { walletBinding: true } },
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
