import { prisma } from "../src/db/prisma.js";
import { config } from "../src/config.js";
import {
  createRecoveryCodeHash,
  createRecoveryCodes,
  createTotpSecret,
  encryptSecret,
  hashPassword,
  randomFieldElement,
  randomId,
  randomToken,
  sha256Hex
} from "../src/security.js";

const password = "DemoPass123!";

const userDefs = [
  {
    email: "demo@example.com",
    displayName: "Demo User",
    roles: ["owner"],
    factors: [{ type: "totp" as const, label: config.issuerName }]
  },
  {
    email: "admin@example.com",
    displayName: "Admin User",
    roles: ["admin"],
    factors: [
      { type: "totp" as const, label: config.issuerName },
      { type: "zk_passwordless" as const, label: "ZKPass Passwordless" }
    ]
  },
  {
    email: "alice@example.com",
    displayName: "Alice Nguyen",
    roles: ["member"],
    factors: [{ type: "totp" as const, label: config.issuerName }]
  },
  {
    email: "bob@example.com",
    displayName: "Bob Tran",
    roles: ["member"],
    factors: [{ type: "zk_passwordless" as const, label: "ZKPass Passwordless" }]
  },
  {
    email: "charlie@example.com",
    displayName: "Charlie Le",
    roles: ["viewer"],
    factors: [{ type: "totp" as const, label: config.issuerName }]
  }
];

async function createUser(def: (typeof userDefs)[number]) {
  const existing = await prisma.user.findUnique({ where: { email: def.email } });
  if (existing) return existing;

  const passwordHash = await hashPassword(password);
  const recoveryCodes = createRecoveryCodes();

  const factorsData = def.factors.map((f) => {
    if (f.type === "totp") {
      const totpSecret = createTotpSecret();
      const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);
      return {
        type: "totp" as const,
        status: "active" as const,
        label: f.label,
        secretCiphertext: encrypted.ciphertext,
        secretIv: encrypted.iv,
        secretTag: encrypted.tag,
        confirmedAt: new Date()
      };
    }
    return {
      type: "zk_passwordless" as const,
      status: "active" as const,
      label: f.label,
      confirmedAt: new Date()
    };
  });

  return prisma.user.create({
    data: {
      email: def.email,
      displayName: def.displayName,
      roles: def.roles as any,
      credentials: { create: { type: "password", passwordHash } },
      factors: { create: factorsData },
      recoveryCodes: {
        create: recoveryCodes.map((code) => ({
          codeHash: createRecoveryCodeHash(code, config.appEncryptionKey)
        }))
      }
    }
  });
}

function makeHash(): string {
  return `0x${randomToken(32)}`;
}

function makeTimestamp(dayOffset: number, hour: number, minute: number): Date {
  const now = new Date();
  const base = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  return new Date(base.getTime() - dayOffset * 86400000 + hour * 3600000 + minute * 60000);
}

type CreatedUser = { id: string; email: string };

async function createAuditEvents(users: CreatedUser[]) {
  const userMap = new Map(users.map((u) => [u.email, u.id]));

  const specs: Array<{
    email: string;
    type: string;
    outcome: "success" | "failure";
    anchor: "queued" | "anchored" | "simulated" | "failed";
    day: number;
    h: number;
    m: number;
    reason?: string;
  }> = [
    // Day 6 — enrollments
    { email: "demo@example.com", type: "factor.totp.enroll", outcome: "success", anchor: "simulated", day: 6, h: 10, m: 0 },
    { email: "admin@example.com", type: "factor.totp.enroll", outcome: "success", anchor: "simulated", day: 6, h: 10, m: 15 },
    { email: "admin@example.com", type: "factor.zkpass.enroll", outcome: "success", anchor: "simulated", day: 6, h: 10, m: 30 },
    { email: "alice@example.com", type: "factor.totp.enroll", outcome: "success", anchor: "simulated", day: 6, h: 11, m: 0 },
    { email: "bob@example.com", type: "factor.zkpass.enroll", outcome: "success", anchor: "simulated", day: 6, h: 11, m: 30 },
    { email: "charlie@example.com", type: "factor.totp.enroll", outcome: "success", anchor: "simulated", day: 6, h: 12, m: 0 },
    // Day 5
    { email: "demo@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 5, h: 8, m: 30 },
    { email: "admin@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 5, h: 9, m: 0 },
    { email: "alice@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 5, h: 9, m: 15 },
    { email: "demo@example.com", type: "auth.login.failure", outcome: "failure", anchor: "queued", day: 5, h: 14, m: 0, reason: "invalid_password" },
    // Day 4
    { email: "demo@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 4, h: 8, m: 0 },
    { email: "admin@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 4, h: 9, m: 30 },
    { email: "bob@example.com", type: "auth.zkpass.verify", outcome: "success", anchor: "simulated", day: 4, h: 10, m: 0 },
    { email: "alice@example.com", type: "auth.login.failure", outcome: "failure", anchor: "queued", day: 4, h: 15, m: 0, reason: "invalid_totp_token" },
    // Day 3
    { email: "demo@example.com", type: "auth.login.success", outcome: "success", anchor: "anchored", day: 3, h: 8, m: 15 },
    { email: "admin@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 3, h: 9, m: 0 },
    { email: "charlie@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 3, h: 10, m: 30 },
    { email: "bob@example.com", type: "auth.login.failure", outcome: "failure", anchor: "queued", day: 3, h: 14, m: 30, reason: "invalid_password" },
    // Day 2
    { email: "demo@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 2, h: 8, m: 0 },
    { email: "admin@example.com", type: "auth.zkpass.verify", outcome: "success", anchor: "anchored", day: 2, h: 9, m: 45 },
    { email: "alice@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 2, h: 10, m: 0 },
    { email: "demo@example.com", type: "auth.login.failure", outcome: "failure", anchor: "failed", day: 2, h: 16, m: 0, reason: "rate_limited" },
    // Day 1
    { email: "demo@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 1, h: 8, m: 30 },
    { email: "admin@example.com", type: "auth.login.success", outcome: "success", anchor: "simulated", day: 1, h: 9, m: 0 },
    { email: "bob@example.com", type: "auth.zkpass.verify", outcome: "success", anchor: "anchored", day: 1, h: 11, m: 0 },
    { email: "alice@example.com", type: "auth.login.failure", outcome: "failure", anchor: "queued", day: 1, h: 15, m: 30, reason: "invalid_password" },
    // Day 0 (today)
    { email: "demo@example.com", type: "auth.login.success", outcome: "success", anchor: "queued", day: 0, h: 8, m: 0 },
    { email: "admin@example.com", type: "auth.login.success", outcome: "success", anchor: "queued", day: 0, h: 8, m: 30 },
    { email: "alice@example.com", type: "auth.login.success", outcome: "success", anchor: "queued", day: 0, h: 9, m: 0 },
    { email: "charlie@example.com", type: "auth.login.failure", outcome: "failure", anchor: "queued", day: 0, h: 10, m: 0, reason: "invalid_totp_token" }
  ];

  const anchoredHashes: string[] = [];

  const events = specs.map((s) => {
    const eventHash = makeHash();
    if (s.anchor === "anchored") anchoredHashes.push(eventHash);
    return {
      actorUserId: userMap.get(s.email)!,
      eventType: s.type,
      outcome: s.outcome,
      reason: s.reason ?? null,
      eventHash,
      userCommitment: randomFieldElement(),
      factorCommitment: randomFieldElement(),
      requestCommitment: randomFieldElement(),
      requestId: randomId(),
      ipHash: sha256Hex(`192.168.1.${Math.floor(Math.random() * 255)}`),
      userAgentHash: sha256Hex("Mozilla/5.0 seed-agent"),
      anchorStatus: s.anchor,
      txHash: s.anchor === "anchored" ? makeHash() : null,
      blockNumber: s.anchor === "anchored" ? 10000 + Math.floor(Math.random() * 5000) : null,
      createdAt: makeTimestamp(s.day, s.h, s.m)
    };
  });

  await prisma.authEvent.createMany({ data: events });

  if (anchoredHashes.length > 0) {
    const anchored = await prisma.authEvent.findMany({
      where: { eventHash: { in: anchoredHashes } }
    });
    for (const ev of anchored) {
      await prisma.auditAnchor.create({
        data: {
          authEventId: ev.id,
          mode: "evm",
          txHash: ev.txHash!,
          blockNumber: ev.blockNumber
        }
      });
    }
  }
}

async function main() {
  const existing = await prisma.user.findUnique({ where: { email: "demo@example.com" } });
  if (existing) {
    console.log("Seed data already exists, skipping.");
    return;
  }

  console.log("Creating users...");
  const createdUsers: CreatedUser[] = [];
  for (const def of userDefs) {
    const user = await createUser(def);
    createdUsers.push(user);
    console.log(`  ${def.email} (${def.displayName})`);
  }

  console.log("Creating audit events...");
  await createAuditEvents(createdUsers);

  console.log("\nSeed complete. Credentials:");
  for (const def of userDefs) {
    console.log(`  ${def.email} / ${password}`);
  }
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
