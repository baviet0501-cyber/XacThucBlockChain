import { Request, Response, NextFunction } from "express";
import { clientIp } from "../request-context.js";
import { getStore } from "../store.js";
import { RATE_LIMIT_WINDOW_MS, RATE_LIMIT_MAX_REQUESTS, ErrorCodes, AppError } from "@blockchain-mfa/shared";

export function rateLimitMiddleware(
  req: Request,
  _res: Response,
  next: NextFunction
): void {
  // Skip rate limiting for health check
  if (req.path === "/health") {
    next();
    return;
  }

  // Interpolating req.ip directly turned an undetermined address into the
  // literal string "undefined", so every such client shared one 300/min
  // bucket and could lock the others out. The placeholder is still shared,
  // but it is now the same one the audit and challenge paths record.
  const key = `ratelimit:${clientIp(req)}:${req.method}:${req.path}`;
  const store = getStore();

  store.incr(key).then((count) => {
    if (count === 1) {
      store.expire(key, RATE_LIMIT_WINDOW_MS);
    }

    if (count > RATE_LIMIT_MAX_REQUESTS) {
      next(new AppError("RATE_001", 429, "Too many requests. Please try again later."));
      return;
    }

    next();
  }).catch(next);
}
