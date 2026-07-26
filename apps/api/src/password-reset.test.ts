import crypto from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import bcrypt from "bcryptjs";

const TEST_OTP = "123456";

interface PasswordResetOtpRecord {
  id: string;
  userId: string;
  otpHash: string;
  expiresAt: Date;
  attempts: number;
  consumedAt: Date | null;
  createdAt: Date;
}

interface PasswordResetOtpCreateArgs {
  data: Pick<PasswordResetOtpRecord, "userId" | "otpHash" | "expiresAt"> & {
    attempts?: number;
  };
}

interface PasswordResetOtpFindFirstArgs {
  where?: {
    consumedAt?: null;
    expiresAt?: { gt: Date };
    attempts?: { lt: number };
  };
}

interface PasswordResetOtpUpdateArgs {
  where?: { consumedAt?: null };
  data: {
    consumedAt?: Date;
    attempts?: number | { increment: number };
  };
}

function nextAttempts(
  currentAttempts: number,
  attempts: PasswordResetOtpUpdateArgs["data"]["attempts"]
) {
  if (typeof attempts === "number") return attempts;
  return currentAttempts + (attempts?.increment ?? 0);
}

const { prismaMock } = vi.hoisted(() => {
  const prismaMock = {
    user: { findUnique: vi.fn() },
    credential: { updateMany: vi.fn() },
    passwordResetOtp: {
      create: vi.fn(),
      findFirst: vi.fn(),
      update: vi.fn(),
      updateMany: vi.fn(),
    },
    session: { updateMany: vi.fn() },
  };

  const $transaction = vi.fn(async (callback: (tx: typeof prismaMock) => unknown) => callback(prismaMock));
  return { prismaMock: { ...prismaMock, $transaction } };
});

vi.mock("./db/prisma.js", () => ({ prisma: prismaMock }));

vi.mock("./modules/audit-anchor.js", () => ({
  createAuthEvent: vi.fn(),
}));

vi.mock("./config.js", () => ({
  config: {
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    jwtSecret: "test-jwt-secret",
    refreshJwtSecret: "test-refresh-jwt-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    issuerName: "Test MFA",
    webOrigin: "http://localhost:5173",
    isDev: true,
    allowDevStubs: true,
    hasChainConfig: false,
    get isStrictBlockchainMode() {
      return false;
    },
  },
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    get enabled() {
      return false;
    },
    waitForTx: vi.fn(async () => ({ blockNumber: 1, status: "success" })),
    commitmentRegistry: { verify: vi.fn(async () => null) },
    merkleRootRegistry: { verifyActiveRoot: vi.fn(async () => null) },
    auditTrail: { anchorEvent: vi.fn(async () => null) },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { config } from "./config.js";
import { createAuthEvent } from "./modules/audit-anchor.js";

const configMock = config as { isDev: boolean };

const member = {
  id: "member-1",
  email: "member@example.com",
  displayName: "Member",
  roles: ["member"],
};

describe("Password reset API", () => {
  let app: ReturnType<typeof createApp>;
  let resetOtp: PasswordResetOtpRecord | null;
  let consoleInfo: ReturnType<typeof vi.spyOn>;
  let originalNpmLifecycleEvent: string | undefined;

  beforeEach(() => {
    vi.clearAllMocks();
    originalNpmLifecycleEvent = process.env.npm_lifecycle_event;
    delete process.env.npm_lifecycle_event;
    vi.spyOn(crypto, "randomInt").mockImplementation(
      (() => Number(TEST_OTP)) as typeof crypto.randomInt
    );
    consoleInfo = vi.spyOn(console, "info").mockImplementation(() => undefined);
    configMock.isDev = true;
    resetOtp = null;
    prismaMock.user.findUnique.mockResolvedValue(member);
    prismaMock.passwordResetOtp.create.mockImplementation(async ({ data }: PasswordResetOtpCreateArgs) => {
      resetOtp = {
        id: "reset-1",
        attempts: 0,
        consumedAt: null,
        createdAt: new Date(),
        ...data,
      };
      return resetOtp;
    });
    prismaMock.passwordResetOtp.findFirst.mockImplementation(async ({ where }: PasswordResetOtpFindFirstArgs) => {
      if (!resetOtp || (where?.consumedAt === null && resetOtp.consumedAt)) return null;
      if (where?.expiresAt?.gt && resetOtp.expiresAt <= where.expiresAt.gt) return null;
      if (where?.attempts?.lt !== undefined && resetOtp.attempts >= where.attempts.lt) return null;
      return resetOtp;
    });
    prismaMock.passwordResetOtp.update.mockImplementation(async ({ data }: PasswordResetOtpUpdateArgs) => {
      if (!resetOtp) return null;
      resetOtp = {
        ...resetOtp,
        consumedAt: data.consumedAt ?? resetOtp.consumedAt,
        attempts: nextAttempts(resetOtp.attempts, data.attempts),
      };
      return resetOtp;
    });
    prismaMock.passwordResetOtp.updateMany.mockImplementation(async ({ where, data }: PasswordResetOtpUpdateArgs) => {
      if (!resetOtp || (where?.consumedAt === null && resetOtp.consumedAt)) return { count: 0 };
      resetOtp = {
        ...resetOtp,
        consumedAt: data.consumedAt ?? resetOtp.consumedAt,
        attempts: nextAttempts(resetOtp.attempts, data.attempts),
      };
      return { count: 1 };
    });
    prismaMock.credential.updateMany.mockResolvedValue({ count: 1 });
    prismaMock.session.updateMany.mockResolvedValue({ count: 2 });
    app = createApp();
  });

  afterEach(() => {
    if (originalNpmLifecycleEvent === undefined) {
      delete process.env.npm_lifecycle_event;
    } else {
      process.env.npm_lifecycle_event = originalNpmLifecycleEvent;
    }
    vi.restoreAllMocks();
  });

  async function requestReset(email = member.email) {
    return request(app)
      .post("/v1/auth/password-reset/request")
      .send({ email });
  }

  async function confirmReset(email: string, otp: string, password = "NewPass123!") {
    return request(app)
      .post("/v1/auth/password-reset/confirm")
      .send({ email, otp, password });
  }

  function incorrectOtp(otp: string): string {
    return ((Number.parseInt(otp, 10) + 1) % 1_000_000).toString().padStart(6, "0");
  }

  function rollBackTransactionsOnError() {
    prismaMock.$transaction.mockImplementation(async (callback: (tx: typeof prismaMock) => unknown) => {
      const snapshot = resetOtp ? { ...resetOtp } : null;
      try {
        return await callback(prismaMock);
      } catch (error) {
        resetOtp = snapshot;
        throw error;
      }
    });
  }

  it("consumes a reset OTP once and revokes all sessions", async () => {
    const requested = await requestReset();
    expect(requested.status).toBe(202);
    expect(requested.body).toEqual({ status: "accepted" });

    const response = await confirmReset(member.email, TEST_OTP);
    expect(response.status).toBe(200);
    expect(prismaMock.session.updateMany).toHaveBeenCalledWith(
      {
        where: { userId: member.id, revokedAt: null },
        data: { revokedAt: expect.any(Date) },
      }
    );

    const reused = await confirmReset(member.email, TEST_OTP);
    expect(reused.status).toBe(401);
  });

  it("rejects an OTP after its ten-minute lifetime", async () => {
    const requestedAt = Date.now();
    const requested = await requestReset();
    expect(requested.status).toBe(202);
    const issuedOtp = resetOtp;
    if (!issuedOtp) throw new Error("Expected reset request to persist an OTP");
    expect(issuedOtp.expiresAt.getTime()).toBeGreaterThanOrEqual(requestedAt + 10 * 60 * 1000);
    expect(issuedOtp.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + 10 * 60 * 1000);
    issuedOtp.expiresAt = new Date(Date.now() - 1);

    const response = await confirmReset(member.email, TEST_OTP);
    expect(response.status).toBe(401);
    expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
  });

  it("allows four incorrect OTP attempts before a valid confirmation", async () => {
    rollBackTransactionsOnError();
    const requested = await requestReset();
    expect(requested.status).toBe(202);
    const wrongOtp = incorrectOtp(TEST_OTP);

    for (let attempt = 0; attempt < 4; attempt += 1) {
      const response = await confirmReset(member.email, wrongOtp);
      expect(response.status).toBe(401);
    }

    const accepted = await confirmReset(member.email, TEST_OTP);
    expect(accepted.status).toBe(200);
  });

  it("locks a reset OTP after the fifth incorrect attempt", async () => {
    rollBackTransactionsOnError();
    const fresh = await requestReset();
    expect(fresh.status).toBe(202);
    const freshWrongOtp = incorrectOtp(TEST_OTP);

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const response = await confirmReset(member.email, freshWrongOtp);
      expect(response.status).toBe(401);
    }

    const locked = await confirmReset(member.email, TEST_OTP);
    expect(locked.status).toBe(401);
    expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
  });

  it("preserves the attempt budget when issuing a replacement OTP", async () => {
    const first = await requestReset();
    expect(first.status).toBe(202);
    if (!resetOtp) throw new Error("Expected reset request to persist an OTP");
    resetOtp.attempts = 4;

    const replacement = await requestReset();
    expect(replacement.status).toBe(202);
    if (!resetOtp) throw new Error("Expected replacement OTP to persist");
    expect(resetOtp.attempts).toBe(4);

    const wrongOtp = incorrectOtp(TEST_OTP);
    expect((await confirmReset(member.email, wrongOtp)).status).toBe(401);
    expect((await confirmReset(member.email, TEST_OTP)).status).toBe(401);
  });

  it("resets an expired OTP attempt budget before issuing a usable replacement", async () => {
    const first = await requestReset();
    expect(first.status).toBe(202);
    if (!resetOtp) throw new Error("Expected reset request to persist an OTP");
    resetOtp.attempts = 5;
    resetOtp.expiresAt = new Date(Date.now() - 1);

    const replacement = await requestReset();
    expect(replacement.status).toBe(202);
    if (!resetOtp) throw new Error("Expected replacement OTP to persist");
    expect(resetOtp.attempts).toBe(0);
    expect((await confirmReset(member.email, TEST_OTP)).status).toBe(200);
  });

  it("does bcrypt work for unknown reset requests and confirmations", async () => {
    const hash = vi.spyOn(bcrypt, "hash");
    const compare = vi.spyOn(bcrypt, "compare");
    prismaMock.user.findUnique.mockResolvedValue(null);

    expect((await requestReset("unknown@example.com")).status).toBe(202);
    expect(hash).toHaveBeenCalled();
    expect((await confirmReset("unknown@example.com", "000000")).status).toBe(401);
    expect(compare).toHaveBeenCalled();
  });

  it("does bcrypt work when no active reset OTP exists", async () => {
    const compare = vi.spyOn(bcrypt, "compare");

    expect((await confirmReset(member.email, "000000")).status).toBe(401);
    expect(compare).toHaveBeenCalled();
  });

  it("records reset audit events without including the OTP", async () => {
    await requestReset();
    const confirmed = await confirmReset(member.email, TEST_OTP);

    expect(confirmed.status).toBe(200);
    expect(createAuthEvent).toHaveBeenCalledWith(
      member.id,
      "auth.password_reset.request",
      "success",
      undefined,
      expect.any(String),
      expect.any(String),
      expect.any(String)
    );
    expect(createAuthEvent).toHaveBeenCalledWith(
      member.id,
      "auth.password_reset.success",
      "success",
      undefined,
      expect.any(String),
      expect.any(String),
      expect.any(String)
    );
    expect(JSON.stringify((createAuthEvent as any).mock.calls)).not.toContain(TEST_OTP);
  });

  it("logs known-account OTPs only to the development API terminal", async () => {
    process.env.npm_lifecycle_event = "dev";
    prismaMock.user.findUnique
      .mockResolvedValueOnce(member)
      .mockResolvedValueOnce(null);

    const existing = await requestReset(member.email);
    const unknown = await requestReset("unknown@example.com");

    expect(existing.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect(existing.body).toEqual({ status: "accepted" });
    expect(unknown.body).toEqual({ status: "accepted" });
    expect(consoleInfo).toHaveBeenCalledTimes(1);
    expect(consoleInfo).toHaveBeenCalledWith(
      `[password-reset] development OTP for me***@example.com: ${TEST_OTP}`
    );
  });

  it("does not log development OTPs when the npm lifecycle is unset", async () => {
    const response = await requestReset();

    expect(response.body).toEqual({ status: "accepted" });
    expect(consoleInfo).not.toHaveBeenCalled();
  });

  it("does not log development OTPs for non-dev npm lifecycle commands", async () => {
    process.env.npm_lifecycle_event = "start";

    const response = await requestReset();

    expect(response.body).toEqual({ status: "accepted" });
    expect(consoleInfo).not.toHaveBeenCalled();
  });

  it.each(["a@example.com", "ab@example.com"])(
    "does not reveal short local parts when logging an OTP for %s",
    async (email) => {
      process.env.npm_lifecycle_event = "dev";

      const response = await requestReset(email);

      expect(response.body).toEqual({ status: "accepted" });
      expect(consoleInfo).toHaveBeenCalledOnce();
      expect(consoleInfo).toHaveBeenCalledWith(
        `[password-reset] development OTP for ***@example.com: ${TEST_OTP}`
      );
    }
  );

  it("returns identical accepted responses for known and unknown emails in production", async () => {
    configMock.isDev = false;
    process.env.npm_lifecycle_event = "dev";
    prismaMock.user.findUnique
      .mockResolvedValueOnce(member)
      .mockResolvedValueOnce(null);

    const existing = await requestReset(member.email);
    const unknown = await requestReset("unknown@example.com");

    expect(existing.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect(existing.body).toEqual({ status: "accepted" });
    expect(unknown.body).toEqual(existing.body);
    expect(consoleInfo).not.toHaveBeenCalled();
  });
});
