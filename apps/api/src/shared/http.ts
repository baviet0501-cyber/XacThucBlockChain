import crypto from "node:crypto";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { isAppError } from "./errors.js";

declare global {
  namespace Express {
    interface Request {
      requestId: string;
      auth?: {
        userId: string;
        email: string;
        roles: string[];
        sessionId: string;
        mfaVerified: boolean;
      };
    }
  }
}

export const asyncRoute =
  (handler: RequestHandler): RequestHandler =>
  (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch(next);
  };

export const requestIdMiddleware: RequestHandler = (req, res, next) => {
  const incoming = req.get("x-request-id");
  req.requestId = incoming && incoming.length <= 128 ? incoming : crypto.randomUUID();
  res.setHeader("x-request-id", req.requestId);
  next();
};

export const sendData = <T>(res: Response, data: T, status = 200) => {
  res.status(status).json({ data, requestId: res.req.requestId });
};

export const errorMiddleware = (error: unknown, req: Request, res: Response, _next: NextFunction) => {
  if (isAppError(error)) {
    res.status(error.status).json({
      error: {
        code: error.code,
        message: error.message
      },
      requestId: req.requestId
    });
    return;
  }

  console.error(error);
  res.status(500).json({
    error: {
      code: "internal_error",
      message: "Lỗi hệ thống. Vui lòng thử lại."
    },
    requestId: req.requestId
  });
};
