import crypto from "node:crypto";
import { Router } from "express";
import { z } from "zod";
import { AppError } from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import {
  hashPassword,
  passwordSchema,
  verifyPassword,
} from "../security.js";

const OTP_TTL_MS = 10 * 60 * 1000;
const MAX_OTP_ATTEMPTS = 5;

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

function invalidResetCode(): AppError {
  return new AppError("AUTH_001", 401, "Invalid or expired reset code");
}

export function registerPasswordResetRoutes(router: Router): Router {
  router.post(
    "/auth/password-reset/request",
    wrap(async (req, res) => {
      const { email } = requestSchema.parse(req.body);
      const user = await prisma.user.findUnique({ where: { email } });

      if (!user) {
        res.status(202).json({ status: "accepted" });
        return;
      }

      const otp = createOtp();
      const otpHash = await hashPassword(otp);
      const now = new Date();

      await prisma.$transaction(async (tx) => {
        await tx.passwordResetOtp.updateMany({
          where: { userId: user.id, consumedAt: null },
          data: { consumedAt: now },
        });
        await tx.passwordResetOtp.create({
          data: {
            userId: user.id,
            otpHash,
            expiresAt: new Date(now.getTime() + OTP_TTL_MS),
          },
        });
      });

      res.status(202).json(config.isDev ? { status: "accepted", devOtp: otp } : { status: "accepted" });
    })
  );

  router.post(
    "/auth/password-reset/confirm",
    wrap(async (req, res) => {
      const input = confirmSchema.parse(req.body);
      const user = await prisma.user.findUnique({ where: { email: input.email } });
      if (!user) throw invalidResetCode();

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
        if (!otp) return false;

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
      if (!reset) throw invalidResetCode();

      res.json({ status: "password_reset" });
    })
  );

  return router;
}
