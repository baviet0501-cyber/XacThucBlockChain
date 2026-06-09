import request from "supertest";
import { PrismaClient } from "@prisma/client";
import { authenticator } from "otplib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { BlockchainAuditService } from "./blockchain.js";
import { createApp } from "./app.js";
import { config } from "./config.js";
import { MemoryRateStore } from "./db/redis.js";
import { verifyTotpToken } from "./security.js";

const runNative = process.env.RUN_NATIVE_TESTS === "1";
const describeNative = runNative ? describe : describe.skip;
const testRunId = `month1-${Date.now()}-${Math.random().toString(16).slice(2)}`;
const testAgent = `month1-native-test/${testRunId}`;
const emailFor = (name: string) => `${testRunId}.${name}@example.com`;
const requestIdFor = (name: string) => `${testRunId}:${name}`;
const invalidTokenFor = (secret: string) => {
  const candidates = ["000000", "111111", "222222", "333333", "444444", "555555", "666666", "777777", "888888", "999999"];
  const invalid = candidates.find((candidate) => !verifyTotpToken(candidate, secret));

  if (!invalid) {
    throw new Error("Could not find an invalid TOTP test token.");
  }

  return invalid;
};

let prisma: PrismaClient;
let app: ReturnType<typeof createApp>;
const createdUserIds = new Set<string>();

const trackUser = (userId: string) => {
  createdUserIds.add(userId);
};

const postJson = (path: string, requestId: string, body: unknown, token?: string) => {
  const req = request(app)
    .post(path)
    .set("x-request-id", requestId)
    .set("user-agent", testAgent)
    .send(body);

  return token ? req.set("authorization", `Bearer ${token}`) : req;
};

const cleanup = async () => {
  const auditFilters: Array<Record<string, unknown>> = [{ requestId: { contains: testRunId } }];
  const userIds = [...createdUserIds];

  if (userIds.length > 0) {
    auditFilters.push({ actorUserId: { in: userIds } });
  }

  await prisma.authEvent.deleteMany({ where: { OR: auditFilters } });
  await prisma.user.deleteMany({ where: { email: { startsWith: `${testRunId}.` } } });
};

type RegisterPayload = {
  user: { id: string; email: string };
  factorId: string;
  manualSecret: string;
};

const registerUser = async (name: string) => {
  const email = emailFor(name);
  const response = await postJson("/v1/auth/register", requestIdFor(`${name}:register`), {
    displayName: `Month 1 ${name}`,
    email,
    password: "DemoPass123!"
  }).expect(201);
  const payload = response.body.data as RegisterPayload;

  trackUser(payload.user.id);

  return payload;
};

const confirmRegistration = async (name: string, registration: RegisterPayload) => {
  const token = authenticator.generate(registration.manualSecret);
  const response = await postJson("/v1/auth/mfa/enroll/confirm", requestIdFor(`${name}:confirm`), {
    userId: registration.user.id,
    factorId: registration.factorId,
    token
  }).expect(200);

  return response.body.data as { recoveryCodes: string[]; user: { id: string; mfaEnabled: boolean } };
};

const loginPassword = async (name: string, email: string, password = "DemoPass123!") => {
  const response = await postJson("/v1/auth/login", requestIdFor(`${name}:login`), {
    email,
    password
  }).expect(200);

  return response.body.data as { challengeId: string; user: { id: string }; expiresAt: string };
};

describeNative("auth/MFA/audit native PostgreSQL integration", () => {
  beforeAll(async () => {
    const databaseUrl = process.env.TEST_DATABASE_URL ?? process.env.DATABASE_URL ?? config.databaseUrl;

    prisma = new PrismaClient({ datasources: { db: { url: databaseUrl } } });
    await prisma.$connect();
    await prisma.$queryRaw`SELECT 1`;

    app = createApp({
      prisma: prisma as never,
      redis: new MemoryRateStore(),
      blockchain: new BlockchainAuditService({}),
      config: { ...config, databaseUrl }
    });

    await cleanup();
  });

  afterAll(async () => {
    if (prisma) {
      await cleanup();
      await prisma.$disconnect();
    }
  });

  it("completes register, TOTP confirmation, login, refresh, logout, health, and audit", async () => {
    const registration = await registerUser("happy");
    const confirmation = await confirmRegistration("happy", registration);

    expect(confirmation.user.mfaEnabled).toBe(true);
    expect(confirmation.recoveryCodes).toHaveLength(8);

    const storedUser = await prisma.user.findUniqueOrThrow({
      where: { id: registration.user.id },
      include: { factors: true, recoveryCodes: true }
    });
    const storedFactor = storedUser.factors[0];

    expect(storedFactor.status).toBe("active");
    expect(storedFactor.secretCiphertext).not.toBe(registration.manualSecret);
    expect(storedFactor.secretIv.length).toBeGreaterThan(0);
    expect(storedFactor.secretTag.length).toBeGreaterThan(0);
    expect(storedUser.recoveryCodes).toHaveLength(8);
    expect(storedUser.recoveryCodes.map((code) => code.codeHash)).not.toContain(confirmation.recoveryCodes[0]);

    const login = await loginPassword("happy", registration.user.email);
    const challenge = await prisma.mfaChallenge.findUniqueOrThrow({ where: { id: login.challengeId } });

    expect(challenge.ipHash).toMatch(/^0x[a-f0-9]{64}$/);
    expect(challenge.userAgentHash).toMatch(/^0x[a-f0-9]{64}$/);
    expect(challenge.userAgentHash).not.toBe(testAgent);

    const verifyResponse = await postJson("/v1/auth/mfa/verify", requestIdFor("happy:verify"), {
      challengeId: login.challengeId,
      token: authenticator.generate(registration.manualSecret)
    }).expect(200);
    const session = verifyResponse.body.data as {
      accessToken: string;
      refreshToken: string;
      audit: { eventHash: string; anchorStatus: string; chainMode: string };
    };

    expect(session.accessToken).toBeTruthy();
    expect(session.refreshToken).toBeTruthy();
    expect(session.audit.eventHash).toMatch(/^0x[a-f0-9]{64}$/);
    expect(session.audit.anchorStatus).toBe("simulated");
    expect(session.audit.chainMode).toBe("simulated");

    const healthResponse = await request(app).get("/health").expect(200);
    expect(healthResponse.body.ok).toBe(true);
    expect(healthResponse.body.dependencies.database).toBe("online");

    const refreshResponse = await postJson("/v1/auth/refresh", requestIdFor("happy:refresh"), {
      refreshToken: session.refreshToken
    }).expect(200);
    const refreshedSession = refreshResponse.body.data as { accessToken: string; refreshToken: string };

    expect(refreshedSession.refreshToken).not.toBe(session.refreshToken);

    await postJson("/v1/auth/refresh", requestIdFor("happy:refresh-old"), {
      refreshToken: session.refreshToken
    }).expect(401);

    await request(app)
      .get("/v1/auth/me")
      .set("authorization", `Bearer ${refreshedSession.accessToken}`)
      .expect(200);

    await postJson(
      "/v1/auth/logout",
      requestIdFor("happy:logout"),
      { refreshToken: refreshedSession.refreshToken },
      refreshedSession.accessToken
    ).expect(200);

    const deniedSession = await request(app)
      .get("/v1/auth/me")
      .set("authorization", `Bearer ${refreshedSession.accessToken}`)
      .expect(401);
    expect(deniedSession.body.error.code).toBe("session_revoked");

    const auditEvents = await prisma.authEvent.findMany({
      where: { actorUserId: registration.user.id },
      orderBy: { createdAt: "asc" }
    });

    expect(auditEvents.map((event) => event.eventType)).toContain("factor.totp.enroll.confirm");
    expect(auditEvents.map((event) => event.eventType)).toContain("auth.mfa.totp.verify");
    expect(auditEvents.every((event) => /^0x[a-f0-9]{64}$/.test(event.ipHash))).toBe(true);
    expect(auditEvents.every((event) => event.userAgentHash !== testAgent)).toBe(true);
  });

  it("rejects duplicate email and records invalid enrollment audit failures", async () => {
    const registration = await registerUser("enroll-failure");

    const duplicate = await postJson("/v1/auth/register", requestIdFor("enroll-failure:duplicate"), {
      displayName: "Duplicate",
      email: registration.user.email.toUpperCase(),
      password: "DemoPass123!"
    }).expect(409);
    expect(duplicate.body.error.code).toBe("email_already_registered");

    const invalidEnrollment = await postJson("/v1/auth/mfa/enroll/confirm", requestIdFor("enroll-failure:confirm"), {
      userId: registration.user.id,
      factorId: registration.factorId,
      token: invalidTokenFor(registration.manualSecret)
    }).expect(401);
    expect(invalidEnrollment.body.error.code).toBe("invalid_enrollment_token");

    const factor = await prisma.factor.findUniqueOrThrow({ where: { id: registration.factorId } });
    expect(factor.status).toBe("pending");

    const audit = await prisma.authEvent.findFirstOrThrow({
      where: {
        actorUserId: registration.user.id,
        eventType: "factor.totp.enroll.confirm",
        outcome: "failure",
        reason: "invalid-enrollment-token"
      }
    });
    expect(audit.eventHash).toMatch(/^0x[a-f0-9]{64}$/);
  });

  it("audits password failures and locks a challenge after five invalid TOTP attempts", async () => {
    const registration = await registerUser("lockout");
    await confirmRegistration("lockout", registration);

    const passwordFailure = await postJson("/v1/auth/login", requestIdFor("lockout:bad-password"), {
      email: registration.user.email,
      password: "WrongPass123!"
    }).expect(401);
    expect(passwordFailure.body.error.code).toBe("invalid_primary_factor");

    const passwordAudit = await prisma.authEvent.findFirstOrThrow({
      where: {
        actorUserId: registration.user.id,
        eventType: "auth.password.login",
        outcome: "failure",
        reason: "invalid-primary-factor"
      }
    });
    expect(passwordAudit.requestId).toBe(requestIdFor("lockout:bad-password"));

    const login = await loginPassword("lockout", registration.user.email);
    const invalidToken = invalidTokenFor(registration.manualSecret);

    for (let attempt = 1; attempt <= 5; attempt += 1) {
      const response = await postJson("/v1/auth/mfa/verify", requestIdFor(`lockout:bad-totp:${attempt}`), {
        challengeId: login.challengeId,
        token: invalidToken
      }).expect(attempt === 5 ? 429 : 401);

      expect(response.body.error.code).toBe(attempt === 5 ? "mfa_locked" : "invalid_totp_token");
    }

    const challenge = await prisma.mfaChallenge.findUniqueOrThrow({ where: { id: login.challengeId } });
    expect(challenge.status).toBe("failed");
    expect(challenge.attempts).toBe(5);

    const mfaFailures = await prisma.authEvent.count({
      where: {
        actorUserId: registration.user.id,
        eventType: "auth.mfa.totp.verify",
        outcome: "failure",
        reason: "invalid-totp-token"
      }
    });
    expect(mfaFailures).toBeGreaterThanOrEqual(5);
  });

  it("marks expired challenges before rejecting MFA verification", async () => {
    const registration = await registerUser("expired");
    await confirmRegistration("expired", registration);
    const login = await loginPassword("expired", registration.user.email);

    await prisma.mfaChallenge.update({
      where: { id: login.challengeId },
      data: { expiresAt: new Date(Date.now() - 1000) }
    });

    const response = await postJson("/v1/auth/mfa/verify", requestIdFor("expired:verify"), {
      challengeId: login.challengeId,
      token: authenticator.generate(registration.manualSecret)
    }).expect(410);
    expect(response.body.error.code).toBe("challenge_expired");

    const challenge = await prisma.mfaChallenge.findUniqueOrThrow({ where: { id: login.challengeId } });
    expect(challenge.status).toBe("expired");
  });
});
