import { Request, Response, NextFunction } from "express";
import { verifyAccessToken, type JwtPayload } from "../security.js";
import { prisma } from "../db/prisma.js";
import { getStore } from "../store.js";
import { AppError } from "@blockchain-mfa/shared";

declare global {
  namespace Express {
    interface Request {
      user?: JwtPayload;
    }
  }
}

export async function authGuard(
  req: Request,
  _res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    next(new AppError("AUTH_001", 401, "Missing or invalid authorization header"));
    return;
  }

  const token = authHeader.slice(7);
  let payload: JwtPayload;
  try {
    payload = verifyAccessToken(token);
  } catch {
    next(new AppError("AUTH_001", 401, "Invalid or expired token"));
    return;
  }

  try {
    const revoked = await getStore().get(`denylist:${token}`);
    if (revoked) {
      next(new AppError("AUTH_001", 401, "Token has been revoked"));
      return;
    }
    if (!payload.sessionId || !payload.userId) {
      next(new AppError("AUTH_001", 401, "Session not found or revoked"));
      return;
    }

    const session = await prisma.session.findFirst({
      where: {
        id: payload.sessionId,
        userId: payload.userId,
        revokedAt: null,
        expiresAt: { gt: new Date() },
        factorsUsed: 2,
        factorsRequired: 2,
        user: { walletBinding: { is: { status: "active" } } },
      },
    });
    if (!session) {
      next(new AppError("AUTH_001", 401, "Session not found or revoked"));
      return;
    }

    req.user = payload;
    next();
  } catch (err) {
    next(err);
  }
}
