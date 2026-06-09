import type { NextFunction, Request, RequestHandler, Response, Router } from "express";
import QRCode from "qrcode";
import { z } from "zod";
import type { Config } from "../runtime-types.js";
import type { PrismaClientInstance } from "../db/prisma.js";
import type { RateStore } from "../db/redis.js";
import {
  createOtpAuthUrl,
  createRecoveryCodeHash,
  createRecoveryCodes,
  createRefreshTokenHash,
  createTotpSecret,
  decryptSecret,
  encryptSecret,
  hashPassword,
  hashRequestMetadata,
  normalizeEmail,
  randomId,
  randomToken,
  signAccessToken,
  verifyAccessToken,
  verifyPassword,
  verifyTotpToken
} from "../security.js";
import { AppError } from "../shared/errors.js";
import { asyncRoute, sendData } from "../shared/http.js";
import type { AuditService } from "./audit.js";

const registerSchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  displayName: z.string().min(1).max(80)
});

const confirmRegistrationSchema = z.object({
  userId: z.string().uuid(),
  factorId: z.string().uuid().optional(),
  token: z.string().regex(/^\s*\d{3}\s?\d{3}\s*$/)
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1)
});

const verifyLoginSchema = z.object({
  challengeId: z.string().uuid(),
  token: z.string().regex(/^\s*\d{3}\s?\d{3}\s*$/)
});

const refreshSchema = z.object({
  refreshToken: z.string().min(32)
});

const logoutSchema = z.object({
  refreshToken: z.string().min(32).optional()
});

type RequestMeta = {
  requestId: string;
  ip?: string;
  userAgent?: string;
};

type PublicUser = {
  id: string;
  email: string;
  displayName: string;
  roles: string[];
  mfaEnabled: boolean;
  createdAt: string;
  lastLoginAt?: string;
};

type UserWithFactors = Awaited<ReturnType<PrismaClientInstance["user"]["findUnique"]>>;

const publicUser = (user: {
  id: string;
  email: string;
  displayName: string;
  roles: string[];
  createdAt: Date;
  lastLoginAt: Date | null;
  factors?: Array<{ status: string }>;
}): PublicUser => ({
  id: user.id,
  email: user.email,
  displayName: user.displayName,
  roles: user.roles,
  mfaEnabled: user.factors?.some((factor) => factor.status === "active") ?? false,
  createdAt: user.createdAt.toISOString(),
  lastLoginAt: user.lastLoginAt?.toISOString()
});

const requestMeta = (req: Request): RequestMeta => ({
  requestId: req.requestId,
  ip: req.ip,
  userAgent: req.get("user-agent")
});

const accessTokenTtlSeconds = 15 * 60;
const refreshTokenTtlSeconds = 30 * 24 * 60 * 60;

export class AuthService {
  constructor(
    private readonly prisma: PrismaClientInstance,
    private readonly audit: AuditService,
    private readonly redis: RateStore,
    private readonly config: Config
  ) {}

  async register(input: unknown, meta: RequestMeta) {
    const parsed = registerSchema.safeParse(input);

    if (!parsed.success) {
      throw new AppError("invalid_register_payload", "Dữ liệu đăng ký không hợp lệ.", 400);
    }

    const email = normalizeEmail(parsed.data.email);
    const existing = await this.prisma.user.findUnique({ where: { email } });

    if (existing) {
      throw new AppError("email_already_registered", "Email đã được đăng ký.", 409);
    }

    const totpSecret = createTotpSecret();
    const encrypted = encryptSecret(totpSecret, this.config.appEncryptionKey);
    const passwordHash = await hashPassword(parsed.data.password);
    const user = await this.prisma.user.create({
      data: {
        email,
        displayName: parsed.data.displayName.trim(),
        credentials: {
          create: {
            type: "password",
            passwordHash
          }
        },
        factors: {
          create: {
            type: "totp",
            status: "pending",
            label: this.config.issuerName,
            secretCiphertext: encrypted.ciphertext,
            secretIv: encrypted.iv,
            secretTag: encrypted.tag
          }
        }
      },
      include: { factors: true }
    });
    const factor = user.factors[0];
    const otpAuthUrl = createOtpAuthUrl(email, this.config.issuerName, totpSecret);
    const qrCodeDataUrl = await QRCode.toDataURL(otpAuthUrl, { margin: 1, width: 224 });

    return {
      user: publicUser(user),
      factorId: factor.id,
      otpAuthUrl,
      manualSecret: totpSecret,
      qrCodeDataUrl
    };
  }

  async confirmRegistration(input: unknown, meta: RequestMeta) {
    const parsed = confirmRegistrationSchema.safeParse(input);

    if (!parsed.success) {
      throw new AppError("invalid_totp_token", "Mã xác thực không hợp lệ.", 400);
    }

    const user = await this.prisma.user.findUnique({
      where: { id: parsed.data.userId },
      include: { factors: true }
    });

    if (!user) {
      throw new AppError("user_not_found", "Không tìm thấy tài khoản.", 404);
    }

    const factor = user.factors.find((item) =>
      parsed.data.factorId ? item.id === parsed.data.factorId : item.type === "totp" && item.status !== "revoked"
    );

    if (!factor) {
      throw new AppError("factor_not_found", "Không tìm thấy thiết bị MFA.", 404);
    }

    const secret = decryptSecret(
      {
        ciphertext: factor.secretCiphertext,
        iv: factor.secretIv,
        tag: factor.secretTag
      },
      this.config.appEncryptionKey
    );
    const valid = verifyTotpToken(parsed.data.token, secret);
    await this.audit.create({
      eventType: "factor.totp.enroll.confirm",
      actorUserId: user.id,
      userCommitmentSource: user.id,
      factor: "totp-enrollment",
      requestId: `enroll:${user.id}:${meta.requestId}`,
      outcome: valid ? "success" : "failure",
      reason: valid ? undefined : "invalid-enrollment-token",
      ip: meta.ip,
      userAgent: meta.userAgent
    });

    if (!valid) {
      throw new AppError("invalid_enrollment_token", "Mã Google Authenticator chưa đúng.", 401);
    }

    const recoveryCodes = createRecoveryCodes();
    const updatedUser = await this.prisma.user.update({
      where: { id: user.id },
      data: {
        factors: {
          update: {
            where: { id: factor.id },
            data: {
              status: "active",
              confirmedAt: new Date()
            }
          }
        },
        recoveryCodes: {
          deleteMany: {},
          create: recoveryCodes.map((code) => ({
            codeHash: createRecoveryCodeHash(code, this.config.appEncryptionKey)
          }))
        }
      },
      include: { factors: true }
    });

    return {
      user: publicUser(updatedUser),
      recoveryCodes
    };
  }

  async login(input: unknown, meta: RequestMeta) {
    const parsed = loginSchema.safeParse(input);

    if (!parsed.success) {
      throw new AppError("invalid_login_payload", "Thông tin đăng nhập không hợp lệ.", 400);
    }

    const email = normalizeEmail(parsed.data.email);
    const user = await this.prisma.user.findUnique({
      where: { email },
      include: { credentials: true, factors: true }
    });
    const passwordCredential = user?.credentials.find((credential) => credential.type === "password");
    const passwordOk = passwordCredential
      ? await verifyPassword(parsed.data.password, passwordCredential.passwordHash)
      : false;

    if (!user || !passwordOk) {
      await this.audit.create({
        eventType: "auth.password.login",
        actorUserId: user?.id,
        userCommitmentSource: user?.id ?? email,
        factor: "password",
        requestId: meta.requestId,
        outcome: "failure",
        reason: "invalid-primary-factor",
        ip: meta.ip,
        userAgent: meta.userAgent
      });

      throw new AppError("invalid_primary_factor", "Email hoặc mật khẩu không đúng.", 401);
    }

    const activeFactor = user.factors.find((factor) => factor.type === "totp" && factor.status === "active");

    if (!activeFactor) {
      throw new AppError("mfa_not_enabled", "Tài khoản chưa kích hoạt MFA.", 403);
    }

    const challenge = await this.prisma.mfaChallenge.create({
      data: {
        userId: user.id,
        requestId: randomId(),
        expiresAt: new Date(Date.now() + 5 * 60 * 1000),
        ipHash: hashRequestMetadata(meta.ip),
        userAgentHash: hashRequestMetadata(meta.userAgent)
      }
    });

    return {
      challengeId: challenge.id,
      expiresAt: challenge.expiresAt.toISOString(),
      user: publicUser(user)
    };
  }

  async verifyMfa(input: unknown, meta: RequestMeta) {
    const parsed = verifyLoginSchema.safeParse(input);

    if (!parsed.success) {
      throw new AppError("invalid_totp_token", "Mã xác thực không hợp lệ.", 400);
    }

    const challenge = await this.prisma.mfaChallenge.findUnique({
      where: { id: parsed.data.challengeId },
      include: {
        user: {
          include: { factors: true }
        }
      }
    });

    if (!challenge || challenge.status !== "pending" || challenge.consumedAt) {
      throw new AppError("challenge_expired", "Phiên xác thực đã hết hạn.", 410);
    }

    if (challenge.expiresAt.getTime() < Date.now()) {
      await this.prisma.mfaChallenge.update({
        where: { id: challenge.id },
        data: { status: "expired" }
      });

      throw new AppError("challenge_expired", "Phiên xác thực đã hết hạn.", 410);
    }

    const attemptCount = await this.incrementOtpAttempts(challenge.id, challenge.attempts);

    const factor = challenge.user.factors.find((item) => item.type === "totp" && item.status === "active");

    if (!factor) {
      throw new AppError("factor_not_found", "Không tìm thấy thiết bị MFA.", 404);
    }

    const secret = decryptSecret(
      {
        ciphertext: factor.secretCiphertext,
        iv: factor.secretIv,
        tag: factor.secretTag
      },
      this.config.appEncryptionKey
    );
    const valid = verifyTotpToken(parsed.data.token, secret);
    const audit = await this.audit.create({
      eventType: "auth.mfa.totp.verify",
      actorUserId: challenge.user.id,
      userCommitmentSource: challenge.user.id,
      factor: "totp",
      requestId: challenge.requestId,
      outcome: valid ? "success" : "failure",
      reason: valid ? undefined : "invalid-totp-token",
      ip: meta.ip,
      userAgent: meta.userAgent
    });

    if (!valid) {
      const locked = attemptCount >= 5;

      await this.prisma.mfaChallenge.update({
        where: { id: challenge.id },
        data: {
          attempts: attemptCount,
          status: locked ? "failed" : "pending"
        }
      });

      if (locked) {
        throw new AppError("mfa_locked", "Mã xác thực đã bị khóa tạm thời sau nhiều lần thử sai.", 429);
      }

      throw new AppError("invalid_totp_token", "Mã Google Authenticator chưa đúng.", 401);
    }

    const updatedUser = await this.prisma.user.update({
      where: { id: challenge.user.id },
      data: {
        lastLoginAt: new Date(),
        challenges: {
          update: {
            where: { id: challenge.id },
            data: {
              status: "verified",
              consumedAt: new Date(),
              attempts: attemptCount
            }
          }
        }
      },
      include: { factors: true }
    });
    const tokens = await this.createTokenPair(updatedUser, true);

    return {
      ...tokens,
      user: publicUser(updatedUser),
      audit
    };
  }

  async refresh(input: unknown) {
    const parsed = refreshSchema.safeParse(input);

    if (!parsed.success) {
      throw new AppError("invalid_refresh_token", "Refresh token không hợp lệ.", 400);
    }

    const tokenHash = createRefreshTokenHash(parsed.data.refreshToken);
    const existing = await this.prisma.refreshToken.findUnique({
      where: { tokenHash },
      include: { user: { include: { factors: true } } }
    });

    if (!existing || existing.revokedAt || existing.expiresAt.getTime() < Date.now()) {
      throw new AppError("invalid_refresh_token", "Refresh token không còn hiệu lực.", 401);
    }

    await this.prisma.refreshToken.update({
      where: { id: existing.id },
      data: { revokedAt: new Date() }
    });

    const tokens = await this.createTokenPair(existing.user, true, existing.sessionId);

    return {
      ...tokens,
      user: publicUser(existing.user)
    };
  }

  async logout(input: unknown, auth?: Request["auth"]) {
    const parsed = logoutSchema.safeParse(input ?? {});

    if (!parsed.success) {
      throw new AppError("invalid_logout_payload", "Yêu cầu đăng xuất không hợp lệ.", 400);
    }

    if (parsed.data.refreshToken) {
      await this.prisma.refreshToken.updateMany({
        where: { tokenHash: createRefreshTokenHash(parsed.data.refreshToken) },
        data: { revokedAt: new Date() }
      });
    }

    if (auth?.sessionId) {
      await this.safeRedis(() => this.redis.setDenylist(`deny:session:${auth.sessionId}`, accessTokenTtlSeconds));
    }

    return { ok: true };
  }

  async overview(userId: string) {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
      include: {
        factors: true,
        refreshTokens: {
          where: { revokedAt: null },
          orderBy: { createdAt: "desc" },
          take: 5
        }
      }
    });

    if (!user) {
      throw new AppError("user_not_found", "Không tìm thấy tài khoản.", 404);
    }

    const events = await this.audit.latestForUser(user.id, 8);

    return {
      user: publicUser(user),
      factors: user.factors.map((factor) => ({
        id: factor.id,
        type: factor.type,
        status: factor.status,
        confirmedAt: factor.confirmedAt?.toISOString(),
        revokedAt: factor.revokedAt?.toISOString(),
        createdAt: factor.createdAt.toISOString()
      })),
      activeSessions: user.refreshTokens.length,
      latestEvents: events
    };
  }

  verifyBearerToken(req: Request) {
    const header = req.get("authorization");

    if (!header?.startsWith("Bearer ")) {
      throw new AppError("missing_access_token", "Bạn cần đăng nhập để thực hiện thao tác này.", 401);
    }

    const token = header.slice("Bearer ".length).trim();
    const claims = verifyAccessToken(token, this.config.jwtPublicKey);

    return {
      userId: claims.sub,
      email: claims.email,
      roles: claims.roles,
      sessionId: claims.sessionId,
      mfaVerified: claims.mfaVerified
    };
  }

  async isSessionDenied(sessionId: string) {
    return this.safeRedis(() => this.redis.exists(`deny:session:${sessionId}`), false);
  }

  private async createTokenPair(
    user: { id: string; email: string; roles: string[] },
    mfaVerified: boolean,
    sessionId: string = randomId()
  ) {
    const accessToken = signAccessToken(
      {
        sub: user.id,
        email: user.email,
        roles: user.roles,
        sessionId,
        mfaVerified
      },
      this.config.jwtPrivateKey
    );
    const refreshToken = randomToken(48);
    const refreshExpiresAt = new Date(Date.now() + refreshTokenTtlSeconds * 1000);
    await this.prisma.refreshToken.create({
      data: {
        userId: user.id,
        tokenHash: createRefreshTokenHash(refreshToken),
        sessionId,
        expiresAt: refreshExpiresAt
      }
    });

    return {
      accessToken,
      refreshToken,
      tokenType: "Bearer" as const,
      expiresIn: accessTokenTtlSeconds,
      refreshExpiresAt: refreshExpiresAt.toISOString()
    };
  }

  private async incrementOtpAttempts(challengeId: string, currentAttempts: number) {
    return this.safeRedis(() => this.redis.increment(`mfa:challenge:${challengeId}:attempts`, 10 * 60), currentAttempts + 1);
  }

  private async safeRedis<T>(operation: () => Promise<T>, fallback?: T): Promise<T> {
    try {
      return await operation();
    } catch {
      if (fallback !== undefined) {
        return fallback;
      }

      return undefined as T;
    }
  }
}

export const requireAuth = (authService: AuthService): RequestHandler =>
  asyncRoute(async (req, _res, next: NextFunction) => {
    const auth = authService.verifyBearerToken(req);

    if (await authService.isSessionDenied(auth.sessionId)) {
      throw new AppError("session_revoked", "Phiên đăng nhập đã hết hiệu lực.", 401);
    }

    req.auth = auth;
    next();
  });

export const requireRole = (roles: string[]): RequestHandler => (req, _res, next) => {
  if (!req.auth || !roles.some((role) => req.auth?.roles.includes(role))) {
    throw new AppError("forbidden", "Bạn không có quyền thực hiện thao tác này.", 403);
  }

  next();
};

export const registerAuthRoutes = (router: Router, authService: AuthService, audit: AuditService) => {
  const authGuard = requireAuth(authService);

  router.post(
    "/v1/auth/register",
    asyncRoute(async (req, res) => sendData(res, await authService.register(req.body, requestMeta(req)), 201))
  );
  router.post(
    "/v1/auth/mfa/enroll/confirm",
    asyncRoute(async (req, res) => sendData(res, await authService.confirmRegistration(req.body, requestMeta(req))))
  );
  router.post(
    "/v1/auth/login",
    asyncRoute(async (req, res) => sendData(res, await authService.login(req.body, requestMeta(req))))
  );
  router.post(
    "/v1/auth/mfa/verify",
    asyncRoute(async (req, res) => sendData(res, await authService.verifyMfa(req.body, requestMeta(req))))
  );
  router.post(
    "/v1/auth/refresh",
    asyncRoute(async (req, res) => sendData(res, await authService.refresh(req.body)))
  );
  router.post(
    "/v1/auth/logout",
    authGuard,
    asyncRoute(async (req, res) => sendData(res, await authService.logout(req.body, req.auth)))
  );
  router.get(
    "/v1/auth/me",
    authGuard,
    asyncRoute(async (req, res) => sendData(res, await authService.overview(req.auth!.userId)))
  );
  router.get(
    "/v1/audit/events",
    asyncRoute(async (_req, res) => sendData(res, { events: await audit.latest(50) }))
  );

  router.post(
    "/api/register",
    asyncRoute(async (req, res) => res.status(201).json(await authService.register(req.body, requestMeta(req))))
  );
  router.post(
    "/api/register/confirm",
    asyncRoute(async (req, res) => res.json(await authService.confirmRegistration(req.body, requestMeta(req))))
  );
  router.post(
    "/api/login",
    asyncRoute(async (req, res) => res.json(await authService.login(req.body, requestMeta(req))))
  );
  router.post(
    "/api/login/verify",
    asyncRoute(async (req, res) => res.json(await authService.verifyMfa(req.body, requestMeta(req))))
  );
  router.get(
    "/api/audits",
    asyncRoute(async (_req, res) => res.json({ audits: await audit.latest(50) }))
  );
};
