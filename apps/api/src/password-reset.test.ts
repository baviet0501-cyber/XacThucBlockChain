import { beforeEach, describe, expect, it, vi } from "vitest";

const { prismaMock } = vi.hoisted(() => {
  const prismaMock: any = {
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

  prismaMock.$transaction = vi.fn(async (callback: (tx: typeof prismaMock) => unknown) => callback(prismaMock));
  return { prismaMock };
});

vi.mock("./db/prisma.js", () => ({ prisma: prismaMock }));

vi.mock("./config.js", () => ({
  config: {
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    jwtSecret: "test-jwt-secret",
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

const member = {
  id: "member-1",
  email: "member@example.com",
  displayName: "Member",
  roles: ["member"],
};

describe("Password reset API", () => {
  let app: ReturnType<typeof createApp>;
  let resetOtp: any;

  beforeEach(() => {
    vi.clearAllMocks();
    resetOtp = null;
    prismaMock.user.findUnique.mockResolvedValue(member);
    prismaMock.passwordResetOtp.create.mockImplementation(async ({ data }: any) => {
      resetOtp = {
        id: "reset-1",
        attempts: 0,
        consumedAt: null,
        createdAt: new Date(),
        ...data,
      };
      return resetOtp;
    });
    prismaMock.passwordResetOtp.findFirst.mockImplementation(async ({ where }: any) => {
      if (!resetOtp || (where?.consumedAt === null && resetOtp.consumedAt)) return null;
      if (where?.expiresAt?.gt && resetOtp.expiresAt <= where.expiresAt.gt) return null;
      if (where?.attempts?.lt !== undefined && resetOtp.attempts >= where.attempts.lt) return null;
      return resetOtp;
    });
    prismaMock.passwordResetOtp.update.mockImplementation(async ({ data }: any) => {
      resetOtp = {
        ...resetOtp,
        ...data,
        attempts: resetOtp.attempts + (data.attempts?.increment ?? 0),
      };
      return resetOtp;
    });
    prismaMock.passwordResetOtp.updateMany.mockImplementation(async ({ where, data }: any) => {
      if (!resetOtp || (where?.consumedAt === null && resetOtp.consumedAt)) return { count: 0 };
      resetOtp = {
        ...resetOtp,
        ...data,
        attempts: resetOtp.attempts + (data.attempts?.increment ?? 0),
      };
      return { count: 1 };
    });
    prismaMock.credential.updateMany.mockResolvedValue({ count: 1 });
    prismaMock.session.updateMany.mockResolvedValue({ count: 2 });
    app = createApp();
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

  it("consumes a reset OTP once and revokes all sessions", async () => {
    const requested = await requestReset();
    expect(requested.status).toBe(202);
    expect(requested.body.devOtp).toMatch(/^\d{6}$/);

    const response = await confirmReset(member.email, requested.body.devOtp);
    expect(response.status).toBe(200);
    expect(prismaMock.session.updateMany).toHaveBeenCalledWith(
      expect.objectContaining({ data: { revokedAt: expect.any(Date) } })
    );

    const reused = await confirmReset(member.email, requested.body.devOtp);
    expect(reused.status).toBe(400);
  });

  it("rejects an OTP after its ten-minute lifetime", async () => {
    const requestedAt = Date.now();
    const requested = await requestReset();
    expect(requested.status).toBe(202);
    expect(resetOtp.expiresAt.getTime()).toBeGreaterThanOrEqual(requestedAt + 10 * 60 * 1000);
    expect(resetOtp.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + 10 * 60 * 1000);
    resetOtp.expiresAt = new Date(Date.now() - 1);

    const response = await confirmReset(member.email, requested.body.devOtp);
    expect(response.status).toBe(400);
    expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
  });

  it("locks a reset OTP after five failed attempts", async () => {
    const requested = await requestReset();
    expect(requested.status).toBe(202);

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const response = await confirmReset(member.email, "000000");
      expect(response.status).toBe(400);
    }

    const locked = await confirmReset(member.email, requested.body.devOtp);
    expect(locked.status).toBe(400);
    expect(prismaMock.session.updateMany).not.toHaveBeenCalled();
  });

  it("returns the same accepted result for existing and unknown emails", async () => {
    prismaMock.user.findUnique
      .mockResolvedValueOnce(member)
      .mockResolvedValueOnce(null);

    const existing = await requestReset(member.email);
    const unknown = await requestReset("unknown@example.com");

    expect(existing.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect(existing.body.status).toBe("accepted");
    expect(unknown.body.status).toBe("accepted");
  });
});
