import { Request, Response, NextFunction } from "express";
import { AppError } from "@blockchain-mfa/shared";

export function errorMiddleware(
  err: Error,
  _req: Request,
  res: Response,
  _next: NextFunction
): void {
  if (err instanceof AppError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
      details: err.details ?? undefined,
    });
    return;
  }

  // Zod validation errors
  if (err.name === "ZodError") {
    res.status(422).json({
      error: "Validation failed",
      code: "VALIDATION_ERROR",
      details: (err as any).issues ?? err.message,
    });
    return;
  }

  // Express JSON parse error
  if ("type" in err && (err as any).type === "entity.parse.failed") {
    res.status(400).json({
      error: "Invalid JSON in request body",
      code: "PARSE_ERROR",
    });
    return;
  }

  // Unknown errors (don't leak details in production)
  console.error("Unhandled error:", err);
  res.status(500).json({
    error: process.env.NODE_ENV === "production"
      ? "Internal server error"
      : err.message || "Internal server error",
    code: "INTERNAL_ERROR",
  });
}
