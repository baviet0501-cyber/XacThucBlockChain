import { Request, Response, NextFunction } from "express";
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

  const key = `ratelimit:${req.ip}:${req.method}:${req.path}`;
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
