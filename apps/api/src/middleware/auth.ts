import { Request, Response, NextFunction } from "express";
import { verifyAccessToken, type JwtPayload } from "../security.js";
import { getStore } from "../store.js";
import { ErrorCodes, AppError } from "@blockchain-mfa/shared";

declare global {
  namespace Express {
    interface Request {
      user?: JwtPayload;
    }
  }
}

export function authGuard(
  req: Request,
  _res: Response,
  next: NextFunction
): void {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    throw new AppError("AUTH_001", 401, "Missing or invalid authorization header");
  }

  const token = authHeader.slice(7);
  try {
    const payload = verifyAccessToken(token);

    // Check if token is revoked (in denylist)
    const store = getStore();      store.get(`denylist:${token}`).then((revoked) => {
      if (revoked) {
        return next(new AppError("AUTH_001", 401, "Token has been revoked"));
      }
      req.user = payload;
      next();
    }).catch((err) => next(err));
  } catch {
    next(new AppError("AUTH_001", 401, "Invalid or expired token"));
  }
}
