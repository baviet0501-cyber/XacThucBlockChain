import crypto from "node:crypto";
import { Router } from "express";
import { z } from "zod";
import { AppError, AuthEventOutcome } from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import {
  hashPassword,
  passwordSchema,
  verifyPassword,
} from "../security.js";
import { createAuthEvent } from "./audit-anchor.js";

const OTP_TTL_MS = 10 * 60 * 1000;
const MAX_OTP_ATTEMPTS = 5;
const DUMMY_OTP_HASH = "$2b$12$clwY1Xn9thS7wg2Inb.sxOxjiDE5XCbpqOdo1RfPkYqtjJR1M0cUG";

const requestSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
}).strict();

const confirmSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  otp: z.string().regex(/^\d{6}$/),
  password: passwordSchema,
}).strict();

function createOtp(): string {
  return crypto.randomInt(0, 1_000_000).toString().padStart(6, "0");
}

function maskEmail(email: string): string {
  const [local, domain] = email.split("@");
  const visibleLocal = local.length > 2 ? local.slice(0, 2) : "";
  return `${visibleLocal}***@${domain}`;
}

function logDevelopmentOtp(email: string, otp: string): void {
  if (!config.isDev || process.env.npm_lifecycle_event !== "dev") return;
  console.info(`[password-reset] development OTP for ${maskEmail(email)}: ${otp}`);
}

function invalidResetCode(): AppError {
  return new AppError("AUTH_001", 401, "Invalid or expired reset code");
}

async function recordResetEvent(
  userId: string | undefined,
  eventType: string,
  outcome: AuthEventOutcome,
  reason: string | undefined,
  req: { requestId?: string; ip?: string; headers: { [key: string]: string | string[] | undefined } }
) {
  const userAgent = req.headers["user-agent"];
  await createAuthEvent(
    userId,
    eventType,
    outcome,
    reason,
    req.requestId ?? "unknown",
    req.ip ?? "unknown",
    Array.isArray(userAgent) ? userAgent.join(" ") : userAgent ?? "unknown"
  );
}

export function registerPasswordResetRoutes(router: Router): Router {
  router.post(
    "/auth/password-reset/request",
    wrap(async (req, res) => {
      const { email } = requestSchema.parse(req.body);
      const user = await prisma.user.findUnique({ where: { email } });

      if (!user) {
        await hashPassword(createOtp());
        await recordResetEvent(
          undefined,
          "auth.password_reset.request",
          AuthEventOutcome.Success,
          "user_not_found",
          req
        );
        res.status(202).json({ status: "accepted" });
        return;
      }

      const otp = createOtp();
      const otpHash = await hashPassword(otp);
      const now = new Date();

      await prisma.$transaction(async (tx) => {
        const previousOtp = await tx.passwordResetOtp.findFirst({
          where: { userId: user.id, consumedAt: null, expiresAt: { gt: now } },
          orderBy: { createdAt: "desc" },
        });
        await tx.passwordResetOtp.updateMany({
          where: { userId: user.id, consumedAt: null },
          data: { consumedAt: now },
        });
        await tx.passwordResetOtp.create({
          data: {
            userId: user.id,
            otpHash,
            expiresAt: new Date(now.getTime() + OTP_TTL_MS),
            attempts: previousOtp?.attempts ?? 0,
          },
        });
      });

      await recordResetEvent(
        user.id,
        "auth.password_reset.request",
        AuthEventOutcome.Success,
        undefined,
        req
      );

      logDevelopmentOtp(email, otp);
      res.status(202).json({ status: "accepted" });
    })
  );

  router.post(
    "/auth/password-reset/confirm",
    wrap(async (req, res) => {
      const input = confirmSchema.parse(req.body);
      const user = await prisma.user.findUnique({ where: { email: input.email } });
      if (!user) {
        await verifyPassword(input.otp, DUMMY_OTP_HASH);
        await recordResetEvent(
          undefined,
          "auth.password_reset.failure",
          AuthEventOutcome.Failure,
          "invalid_otp",
          req
        );
        throw invalidResetCode();
      }

      const reset = await prisma.$transaction(async (tx) => {
        const now = new Date();
        const otp = await tx.passwordResetOtp.findFirst({
          where: {
            userId: user.id,
            consumedAt: null,
            expiresAt: { gt: now },
            attempts: { lt: MAX_OTP_ATTEMPTS },
          },
          orderBy: { createdAt: "desc" },
        });
        if (!otp) {
          await verifyPassword(input.otp, DUMMY_OTP_HASH);
          return false;
        }

        if (!(await verifyPassword(input.otp, otp.otpHash))) {
          await tx.passwordResetOtp.updateMany({
            where: {
              id: otp.id,
              consumedAt: null,
              expiresAt: { gt: now },
              attempts: { lt: MAX_OTP_ATTEMPTS },
            },
            data: { attempts: { increment: 1 } },
          });
          return false;
        }

        const consumed = await tx.passwordResetOtp.updateMany({
          where: {
            id: otp.id,
            consumedAt: null,
            expiresAt: { gt: now },
            attempts: { lt: MAX_OTP_ATTEMPTS },
          },
          data: { consumedAt: now },
        });
        if (consumed.count !== 1) return false;

        const passwordHash = await hashPassword(input.password);
        await tx.credential.updateMany({
          where: { userId: user.id, type: "password" },
          data: { passwordHash },
        });
        await tx.session.updateMany({
          where: { userId: user.id, revokedAt: null },
          data: { revokedAt: now },
        });
        return true;
      });
      if (!reset) {
        await recordResetEvent(
          user.id,
          "auth.password_reset.failure",
          AuthEventOutcome.Failure,
          "invalid_otp",
          req
        );
        throw invalidResetCode();
      }

      await recordResetEvent(
        user.id,
        "auth.password_reset.success",
        AuthEventOutcome.Success,
        undefined,
        req
      );

      res.json({ status: "password_reset" });
    })
  );

  return router;
}
