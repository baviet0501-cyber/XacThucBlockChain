import { Router } from "express";
import { z } from "zod";
import { AppError, FactorStatus, FactorType } from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import { clearRefreshCookie, setRefreshCookie } from "../refresh-cookie.js";
import {
  createRecoveryCodeHash,
  createRecoveryCodes,
  randomId,
  randomToken,
  sha256Hex,
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyPassword,
  verifyRecoveryCode,
} from "../security.js";
import { getStore } from "../store.js";
import {
  mintRecoveryToken,
  verifyWalletEnrollmentToken,
  verifyRecoveryToken,
  verifyWalletProof,
  walletEnrollmentStoreKey,
  walletProofStoreKey,
  walletRecoveryStoreKey,
} from "../wallet-tokens.js";
import { verifyZKPassProof } from "../zkp/passwordless.js";
import {
  normalizeZkAuthPublicSignals,
  verifyZkAuthGroth16Proof,
} from "../zkp/zkauth-proof.js";
import { chainClient } from "./chain/client.js";

const FLOW_TTL_MS = 10 * 60_000;
const ENROLL_TTL_MS = 10 * 60_000;
const MAX_CIPHERTEXT_BYTES = 1024 * 1024;
const TX_HASH_PATTERN = /^0x[0-9a-fA-F]{64}$/;
const FIELD_PATTERN = /^(0|[1-9][0-9]{0,76})$/;
const RECOVERY_RETRY_DELAY_MS = 60_000;

const proofSchema = z.object({
  pi_a: z.tuple([z.string(), z.string()]),
  pi_b: z.tuple([z.tuple([z.string(), z.string()]), z.tuple([z.string(), z.string()])]),
  pi_c: z.tuple([z.string(), z.string()]),
  pub_signals: z.array(z.string()).min(2).max(8),
}).strict();

const proofTokenSchema = z.object({
  walletProofToken: z.string().min(1).max(4096),
  recoveryToken: z.string().min(1).max(4096).optional(),
}).strict();
const prepareSchema = z.object({
  enrollmentId: z.string().uuid(),
  walletProofToken: z.string().min(1).max(4096),
  ciphertext: z.string().min(1).max(MAX_CIPHERTEXT_BYTES),
  commitment: z.string().regex(FIELD_PATTERN),
  merkleRoot: z.string().regex(FIELD_PATTERN),
  baseStep: z.number().int().nonnegative(),
  zkauthTimestep: z.number().int().nonnegative(),
  zkpassProof: proofSchema,
  zkauthProof: proofSchema,
  zkpassCircuitVersion: z.literal("v1.0.0"),
  zkauthCircuitVersion: z.literal("v1.0.0"),
  recoveryToken: z.string().min(1).max(4096).optional(),
}).strict();
const completeSchema = z.object({
  enrollmentId: z.string().uuid(),
  commitmentTxHash: z.string().regex(TX_HASH_PATTERN).optional(),
  rootTxHash: z.string().regex(TX_HASH_PATTERN).optional(),
  recoveryToken: z.string().min(1).max(4096).optional(),
}).strict();
const flowProofSchema = z.object({ flowId: z.string().uuid(), proof: proofSchema }).strict();
const recoveryStartSchema = z.object({
  email: z.string().email().max(320),
  password: z.string().min(1).max(256),
  recoveryCode: z.string().min(8).max(64),
}).strict();
const recoveryRebindSchema = z.object({
  recoveryToken: z.string().min(1).max(4096),
  walletProofToken: z.string().min(1).max(4096),
}).strict();

interface EnrollmentChallenge {
  enrollmentId: string;
  userId: string;
  address: string;
  uid: string;
  zkpassNonce: string;
  zkauthNonce: string;
  ipHash: string;
  userAgentHash: string;
}

interface WalletLoginFlow {
  flowId: string;
  stage: "awaiting_zkpass" | "awaiting_zkauth";
  userId: string;
  address: string;
  uid: string;
  commitment: string;
  merkleRoot: string;
  zkpassNonce: string;
  zkauthNonce: string;
  timestep: number;
  mfaChallengeId?: string;
  ipHash: string;
  userAgentHash: string;
}

type WalletEnrollmentBinding = {
  id: string;
  userId: string;
  address: string;
  status: string;
  recoveryCodesIssuedAt?: Date | null;
  factors: Array<{
    id: string;
    type: FactorType | string;
    status: FactorStatus | string;
    walletBindingId?: string | null;
    commitment?: string | null;
    merkleRoot?: string | null;
    chainTxHash?: string | null;
  }>;
};

function sameAddress(left: string | null | undefined, right: string | null | undefined) {
  return Boolean(left && right && left.toLowerCase() === right.toLowerCase());
}

async function exactWalletChainState(binding: WalletEnrollmentBinding) {
  const zkp = binding.factors.find((factor) => factor.type === FactorType.ZkPasswordless);
  const zkauth = binding.factors.find((factor) => factor.type === FactorType.ZkTotp);
  if (!zkp?.commitment || !zkauth?.merkleRoot) return false;
  const [commitmentActive, rootActive] = await Promise.all([
    chainClient.commitmentRegistry.verify(zkp.commitment, binding.address),
    chainClient.merkleRootRegistry.verifyActiveRoot(zkauth.merkleRoot, binding.address),
  ]);
  return commitmentActive === true && rootActive === true;
}

async function exactWalletChainInactive(binding: WalletEnrollmentBinding) {
  const zkp = binding.factors.find((factor) => factor.type === FactorType.ZkPasswordless);
  const zkauth = binding.factors.find((factor) => factor.type === FactorType.ZkTotp);
  if (!zkp?.commitment || !zkauth?.merkleRoot) return false;
  const [commitmentActive, rootActive] = await Promise.all([
    chainClient.commitmentRegistry.verify(zkp.commitment, binding.address),
    chainClient.merkleRootRegistry.verifyActiveRoot(zkauth.merkleRoot, binding.address),
  ]);
  return commitmentActive === false && rootActive === false;
}

async function receiptsMatchEnrollment(binding: WalletEnrollmentBinding) {
  const zkp = binding.factors.find((factor) => factor.type === FactorType.ZkPasswordless);
  const zkauth = binding.factors.find((factor) => factor.type === FactorType.ZkTotp);
  if (!zkp?.chainTxHash || !zkauth?.chainTxHash) return false;
  const [commitmentReceipt, rootReceipt] = await Promise.all([
    chainClient.waitForTx(zkp.chainTxHash as `0x${string}`),
    chainClient.waitForTx(zkauth.chainTxHash as `0x${string}`),
  ]);
  const valid = (receipt: Awaited<ReturnType<typeof chainClient.waitForTx>>, from: string, to: string | null) =>
    receipt === null || (
      receipt.status === "success" &&
      sameAddress(receipt.from, from) &&
      sameAddress(receipt.to, to)
    );
  return valid(commitmentReceipt, binding.address, chainClient.registryAddresses.commitment) &&
    valid(rootReceipt, binding.address, chainClient.registryAddresses.merkleRoot);
}

async function activateWalletEnrollment(binding: WalletEnrollmentBinding) {
  const now = new Date();
  await prisma.$transaction(async (tx) => {
    await tx.factor.updateMany({
      where: {
        walletBindingId: binding.id,
        type: { in: [FactorType.ZkPasswordless, FactorType.ZkTotp] },
        status: FactorStatus.PendingChainConfirm,
      },
      data: { status: FactorStatus.Active, confirmedAt: now },
    });
    await tx.walletBinding.update({
      where: { id: binding.id },
      data: { status: "active", confirmedAt: now },
    });
  });
}

export async function reconcileWalletMfaEnrollments(limit = 25) {
  const safeLimit = Math.max(1, Math.min(limit, 100));
  if (!chainClient.enabled) return { scanned: 0, activated: 0, pending: 0, recoveriesReady: 0 };
  const bindings = await prisma.walletBinding.findMany({
    where: {
      status: { in: ["pending", "recovery_pending"] },
      factors: {
        some: {
          status: FactorStatus.PendingChainConfirm,
          chainTxHash: { not: null },
        },
      },
    },
    include: { factors: true },
    orderBy: { updatedAt: "asc" },
    take: safeLimit,
  });
  let activated = 0;
  for (const binding of bindings as WalletEnrollmentBinding[]) {
    const receiptsValidOrTimedOut = await receiptsMatchEnrollment(binding);
    if (receiptsValidOrTimedOut && await exactWalletChainState(binding)) {
      await activateWalletEnrollment(binding);
      activated += 1;
    }
  }
  const recoveries = await prisma.walletBinding.findMany({
    where: {
      status: "recovery_pending",
      recoveryJti: { not: null },
      recoveryChainConfirmedAt: null,
    },
    include: { factors: true },
    orderBy: { updatedAt: "asc" },
    take: safeLimit,
  });
  let recoveriesReady = 0;
  for (const binding of recoveries as WalletEnrollmentBinding[]) {
    if (await exactWalletChainInactive(binding)) {
      await prisma.walletBinding.update({
        where: { id: binding.id },
        data: { recoveryChainConfirmedAt: new Date() },
      });
      recoveriesReady += 1;
    }
  }
  return { scanned: bindings.length, activated, pending: bindings.length - activated, recoveriesReady };
}

function enrollmentKey(id: string) {
  return `wallet:mfa:enroll:${id}`;
}

function flowKey(id: string) {
  return `wallet:mfa:login:${id}`;
}

function parseCiphertextEnvelope(ciphertext: string) {
  if (Buffer.byteLength(ciphertext, "utf8") > MAX_CIPHERTEXT_BYTES) {
    throw new AppError("AUTH_004", 413, "Encrypted credential bundle is too large");
  }
  try {
    const parsed = JSON.parse(ciphertext) as Record<string, unknown>;
    const keys = Object.keys(parsed).sort().join(",");
    if (
      keys !== "ciphertext,ephemPublicKey,nonce,version" ||
      parsed.version !== "x25519-xsalsa20-poly1305" ||
      typeof parsed.nonce !== "string" || Buffer.from(parsed.nonce, "base64").length !== 24 ||
      typeof parsed.ephemPublicKey !== "string" || Buffer.from(parsed.ephemPublicKey, "base64").length !== 32 ||
      typeof parsed.ciphertext !== "string" || parsed.ciphertext.length < 4
    ) throw new Error("invalid envelope");
  } catch {
    throw new AppError("AUTH_004", 422, "Invalid encrypted credential bundle");
  }
}

function requestContext(req: { ip?: string; get(name: string): string | undefined }) {
  return {
    ipHash: sha256Hex(req.ip ?? ""),
    userAgentHash: sha256Hex(req.get("user-agent") ?? ""),
  };
}

function requireWalletProof(token: string, purpose: "bind" | "login" | "rebind", req?: { ip?: string; get(name: string): string | undefined }) {
  try {
    const proof = verifyWalletProof(token, purpose);
    if (req) {
      const context = requestContext(req);
      if (proof.ipHash !== context.ipHash || proof.userAgentHash !== context.userAgentHash) {
        throw new AppError("AUTH_004", 403, "Wallet proof request context mismatch");
      }
    }
    return proof;
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw new AppError("AUTH_001", 401, `Valid ${purpose} wallet proof required`);
  }
}

async function consumeWalletProof(token: string, purpose: "bind" | "login" | "rebind", req: { ip?: string; get(name: string): string | undefined }) {
  const proof = requireWalletProof(token, purpose, req);
  const active = await getStore().take(walletProofStoreKey(proof.jti));
  if (!active) throw new AppError("AUTH_001", 401, "Wallet proof expired or consumed");
  return proof;
}

async function enrollmentUser(req: any, recoveryToken?: string): Promise<string> {
  if (recoveryToken) {
    try {
      try {
        const enrollment = verifyWalletEnrollmentToken(recoveryToken);
        if (!await getStore().get(walletEnrollmentStoreKey(enrollment.jti))) throw new Error("enrollment expired");
        return enrollment.userId;
      } catch {
        const recovery = verifyRecoveryToken(recoveryToken);
        if (!await getStore().get(walletRecoveryStoreKey(recovery.jti, "setup"))) throw new Error("setup expired");
        return recovery.userId;
      }
    } catch {
      throw new AppError("AUTH_001", 401, "Valid wallet setup token required");
    }
  }
  const header = req.get("authorization");
  if (!header?.startsWith("Bearer ")) throw new AppError("AUTH_001", 401, "Valid access session required");
  try {
    const payload = verifyAccessToken(header.slice(7));
    const session = await prisma.session.findFirst({
      where: {
        id: payload.sessionId,
        userId: payload.userId,
        revokedAt: null,
        expiresAt: { gt: new Date() },
        factorsUsed: 2,
        factorsRequired: 2,
      },
    });
    if (!session) throw new Error("session unavailable");
    return payload.userId;
  } catch {
    throw new AppError("AUTH_001", 401, "Valid access session required");
  }
}

async function requireSetupContext(setupToken: string) {
  try {
    try {
      const enrollment = verifyWalletEnrollmentToken(setupToken);
      const key = walletEnrollmentStoreKey(enrollment.jti);
      const raw = await getStore().get(key);
      if (!raw) throw new Error("enrollment expired");
      const context = JSON.parse(raw) as { userId: string; bindingId?: string; address?: string; challengeId?: string; enrollmentId?: string };
      if (context.userId !== enrollment.userId) {
        throw new Error("enrollment context mismatch");
      }
      return { token: enrollment, compactToken: setupToken, context, key, raw, kind: "registration" as const };
    } catch {
      const recovery = verifyRecoveryToken(setupToken);
      const key = walletRecoveryStoreKey(recovery.jti, "setup");
      const raw = await getStore().get(key);
      if (!raw) throw new Error("setup expired");
      const context = JSON.parse(raw) as { userId: string; bindingId: string; address: string; challengeId?: string; enrollmentId?: string };
      if (context.userId !== recovery.userId) {
        throw new Error("setup context mismatch");
      }
      return { token: recovery, compactToken: setupToken, context, key, raw, kind: "recovery" as const };
    }
  } catch {
    throw new AppError("AUTH_001", 401, "Valid wallet setup token required");
  }
}

type SetupGrant = Awaited<ReturnType<typeof requireSetupContext>>;

async function claimSetupContext(
  setup: SetupGrant,
  address: string,
  challengeId: string,
  bindingId?: string
): Promise<SetupGrant> {
  if (setup.context.address && !sameAddress(setup.context.address, address)) {
    throw new AppError("AUTH_004", 409, "Wallet setup token is bound to a different wallet");
  }
  if (setup.context.challengeId && setup.context.challengeId !== challengeId) {
    throw new AppError("AUTH_004", 409, "Wallet setup token is bound to a different enrollment");
  }
  if (bindingId && setup.context.bindingId && setup.context.bindingId !== bindingId) {
    throw new AppError("AUTH_004", 409, "Wallet setup token is bound to a different binding");
  }
  const context = { ...setup.context, address, challengeId, ...(bindingId ? { bindingId } : {}) };
  const nextRaw = JSON.stringify(context);
  if (nextRaw === setup.raw) return setup;
  if (!await getStore().compareAndSet(setup.key, setup.raw, nextRaw, FLOW_TTL_MS)) {
    const current = await requireSetupContext(
      // Both token kinds carry the original compact JWT in this call site.
      setup.compactToken
    );
    if (
      !sameAddress(current.context.address, address) ||
      current.context.challengeId !== challengeId ||
      (bindingId && current.context.bindingId !== bindingId)
    ) throw new AppError("AUTH_004", 409, "Wallet setup token was claimed by another flow");
    return current;
  }
  return { ...setup, context, raw: nextRaw } as SetupGrant;
}

async function issueRecoveryCodesOnce(binding: WalletEnrollmentBinding): Promise<string[]> {
  if (binding.recoveryCodesIssuedAt) return [];
  const recoveryCodes = createRecoveryCodes();
  const codeHashes = await Promise.all(recoveryCodes.map(createRecoveryCodeHash));
  let issued = false;
  await prisma.$transaction(async (tx) => {
    const claimed = await tx.walletBinding.updateMany({
      where: { id: binding.id, recoveryCodesIssuedAt: null },
      data: { recoveryCodesIssuedAt: new Date() },
    });
    if (claimed.count !== 1) return;
    await tx.recoveryCode.deleteMany({ where: { userId: binding.userId, factorId: null } });
    await tx.recoveryCode.createMany({ data: codeHashes.map((codeHash) => ({ userId: binding.userId, factorId: null, codeHash })) });
    issued = true;
  });
  return issued ? recoveryCodes : [];
}

async function assertLegacyFactorsMigrated(
  userId: string,
  targetBindingId: string,
  targetAddress: string,
  commitment: string,
  merkleRoot: string,
  existingBinding: { id: string; address: string } | null
) {
  const factors = await prisma.factor.findMany({
    where: { userId, type: { in: [FactorType.ZkPasswordless, FactorType.ZkTotp] } },
  });
  for (const factor of factors) {
    const targetValue = factor.type === FactorType.ZkPasswordless ? commitment : merkleRoot;
    const oldValue = factor.type === FactorType.ZkPasswordless ? factor.commitment : factor.merkleRoot;
    const sameEnrollment = factor.walletBindingId === targetBindingId && oldValue === targetValue;
    if (sameEnrollment) continue;
    if (factor.status !== FactorStatus.Revoked) {
      throw new AppError("AUTH_004", 409, "migration_required: revoke legacy wallet factors before enrollment");
    }
    if (!chainClient.enabled) continue;
    if (!oldValue || !factor.walletBindingId || factor.walletBindingId !== existingBinding?.id) {
      throw new AppError("AUTH_004", 409, "migration_required: legacy chain ownership cannot be proven inactive");
    }
    const owner = existingBinding.address || targetAddress;
    const inactive = factor.type === FactorType.ZkPasswordless
      ? await chainClient.commitmentRegistry.verify(oldValue, owner) === false
      : await chainClient.merkleRootRegistry.verifyActiveRoot(oldValue, owner) === false;
    if (!inactive) {
      throw new AppError("AUTH_004", 409, "migration_required: legacy wallet factor is still active on-chain");
    }
  }
}

function assertWalletLoginBinding(binding: WalletEnrollmentBinding | null, flow: WalletLoginFlow) {
  if (
    !binding || binding.userId !== flow.userId || binding.status !== "active" ||
    !sameAddress(binding.address, flow.address)
  ) throw new AppError("AUTH_004", 409, "Wallet MFA state changed during authentication");
  const zkp = binding.factors.find((factor) => factor.type === FactorType.ZkPasswordless);
  const zkauth = binding.factors.find((factor) => factor.type === FactorType.ZkTotp);
  if (
    !zkp || !zkauth || zkp.status !== FactorStatus.Active || zkauth.status !== FactorStatus.Active ||
    zkp.walletBindingId !== binding.id || zkauth.walletBindingId !== binding.id ||
    zkp.commitment !== flow.commitment || zkauth.merkleRoot !== flow.merkleRoot
  ) throw new AppError("AUTH_004", 409, "Wallet MFA factors changed during authentication");
  return binding;
}

async function issueVerifiedWalletSession(flow: WalletLoginFlow, user: any, ip: string, userAgent: string) {
  const current = assertWalletLoginBinding(await prisma.walletBinding.findUnique({
    where: { userId: flow.userId },
    include: { factors: true },
  }) as WalletEnrollmentBinding | null, flow);
  if (chainClient.enabled && !(await exactWalletChainState(current))) {
    throw new AppError("BLOCKCHAIN_002", 409, "Wallet MFA is not active on-chain");
  }
  return prisma.$transaction(async (tx) => {
    assertWalletLoginBinding(await tx.walletBinding.findUnique({
      where: { userId: flow.userId },
      include: { factors: true },
    }) as WalletEnrollmentBinding | null, flow);
    if (flow.mfaChallengeId) {
      const consumed = await tx.mfaChallenge.updateMany({
        where: { id: flow.mfaChallengeId, userId: flow.userId, status: "pending", expiresAt: { gt: new Date() } },
        data: { status: "verified" },
      });
      if (consumed.count !== 1) throw new AppError("AUTH_004", 409, "Password login challenge is no longer pending");
    }
    const sessionId = randomId();
    const payload = { userId: user.id, email: user.email, roles: user.roles, sessionId };
    const accessToken = signAccessToken(payload);
    const refreshToken = signRefreshToken(payload);
    await tx.session.create({
      data: {
        id: sessionId,
        userId: user.id,
        tokenHash: sha256Hex(refreshToken),
        factorsUsed: 2,
        factorsRequired: 2,
        ipHash: sha256Hex(ip || "unknown"),
        userAgentHash: sha256Hex(userAgent || "unknown"),
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      },
    });
    await tx.user.update({ where: { id: user.id }, data: { lastLoginAt: new Date() } });
    return { accessToken, refreshToken };
  }, { isolationLevel: "Serializable" });
}

export function registerWalletMfaRoutes(router: Router): Router {
  router.post(
    "/factors/wallet-mfa/enroll/challenge",
    wrap(async (req, res) => {
      const { walletProofToken, recoveryToken } = proofTokenSchema.parse(req.body);
      const userId = await enrollmentUser(req, recoveryToken);
      let setup = recoveryToken ? await requireSetupContext(recoveryToken) : null;
      const wallet = requireWalletProof(walletProofToken, "bind", req);
      if (!await getStore().get(walletProofStoreKey(wallet.jti))) {
        throw new AppError("AUTH_001", 401, "Wallet proof expired or consumed");
      }
      if (wallet.userId !== userId) throw new AppError("AUTH_001", 401, "Wallet proof user mismatch");
      const user = await prisma.user.findUnique({ where: { id: userId } });
      if (!user) throw new AppError("AUTH_002", 404, "User not found");
      const enrollmentId = setup?.context.challengeId ?? randomId();
      if (setup) setup = await claimSetupContext(setup, wallet.address, enrollmentId);
      if (!await getStore().take(walletProofStoreKey(wallet.jti))) {
        throw new AppError("AUTH_001", 401, "Wallet proof expired or consumed");
      }
      const enrollment: EnrollmentChallenge = {
        enrollmentId,
        userId: user.id,
        address: wallet.address,
        uid: user.email.trim().toLowerCase(),
        zkpassNonce: BigInt(`0x${randomToken(16)}`).toString(),
        zkauthNonce: BigInt(`0x${randomToken(16)}`).toString(),
        ...requestContext(req),
      };
      await getStore().set(enrollmentKey(enrollment.enrollmentId), JSON.stringify(enrollment), ENROLL_TTL_MS);
      res.status(201).json(enrollment);
    })
  );

  router.post(
    "/factors/wallet-mfa/enroll/prepare",
    wrap(async (req, res) => {
      const input = prepareSchema.parse(req.body);
      const userId = await enrollmentUser(req, input.recoveryToken);
      let setup = input.recoveryToken ? await requireSetupContext(input.recoveryToken) : null;
      const wallet = requireWalletProof(input.walletProofToken, "bind", req);
      if (wallet.userId !== userId) throw new AppError("AUTH_001", 401, "Wallet proof user mismatch");
      if (setup && !sameAddress(setup.context.address, wallet.address)) {
        throw new AppError("AUTH_004", 409, "Wallet setup token is bound to a different wallet");
      }
      const existingUserBinding = await prisma.walletBinding.findUnique({ where: { userId } });
      const targetBindingId = existingUserBinding?.id ?? setup?.context.bindingId ?? randomId();
      if (setup) setup = await claimSetupContext(setup, wallet.address, input.enrollmentId, targetBindingId);
      const existingByAddress = await prisma.walletBinding.findUnique({ where: { address: wallet.address } });
      if (existingByAddress && existingByAddress.userId !== userId) {
        throw new AppError("AUTH_004", 409, "Wallet is already bound to another account");
      }
      await assertLegacyFactorsMigrated(
        userId,
        targetBindingId,
        wallet.address,
        input.commitment,
        input.merkleRoot,
        existingUserBinding
      );
      const raw = await getStore().take(enrollmentKey(input.enrollmentId));
      if (!raw) throw new AppError("AUTH_007", 410, "Wallet enrollment challenge expired or consumed");
      const enrollment = JSON.parse(raw) as EnrollmentChallenge;
      if (enrollment.userId !== userId || enrollment.address !== wallet.address) {
        throw new AppError("AUTH_004", 403, "Wallet enrollment context mismatch");
      }
      parseCiphertextEnvelope(input.ciphertext);
      const zkpassValid = await verifyZKPassProof(
        input.zkpassProof,
        enrollment.uid,
        enrollment.zkpassNonce,
        input.commitment
      );
      const signals = normalizeZkAuthPublicSignals(input.zkauthProof.pub_signals);
      const timestepInTree = input.zkauthTimestep >= input.baseStep &&
        input.zkauthTimestep <= input.baseStep + 255;
      if (
        !zkpassValid || !signals || signals.root !== input.merkleRoot ||
        !timestepInTree || signals.nonce !== enrollment.zkauthNonce ||
        Number(signals.timestep) !== input.zkauthTimestep ||
        !(await verifyZkAuthGroth16Proof(
          input.zkauthProof,
          input.merkleRoot,
          input.zkauthTimestep,
          enrollment.zkauthNonce
        ))
      ) {
        throw new AppError("ZK_002", 401, "Invalid wallet MFA enrollment proof");
      }

      const uidHash = sha256Hex(enrollment.uid);
      const initialStatus = chainClient.enabled ? FactorStatus.PendingChainConfirm : FactorStatus.Pending;
      const binding = await prisma.$transaction(async (tx) => {
        const nextBinding = await tx.walletBinding.upsert({
          where: { userId },
          update: { address: wallet.address, chainId: 300, status: "pending", confirmedAt: null, revokedAt: null },
          create: {
            ...(setup ? { id: targetBindingId } : {}),
            userId,
            address: wallet.address,
            chainId: 300,
            status: "pending",
          },
        });
        await tx.walletCredentialBundle.upsert({
          where: { bindingId: nextBinding.id },
          update: { ciphertext: input.ciphertext, scheme: "x25519-xsalsa20-poly1305", version: 1 },
          create: { bindingId: nextBinding.id, ciphertext: input.ciphertext, scheme: "x25519-xsalsa20-poly1305", version: 1 },
        });
        await tx.factor.upsert({
          where: { userId_type: { userId, type: FactorType.ZkPasswordless } },
          update: { status: initialStatus, commitment: input.commitment, label: enrollment.uid, circuitVersion: input.zkpassCircuitVersion, walletBindingId: nextBinding.id, chainTxHash: null, revokedAt: null, confirmedAt: null },
          create: { userId, type: FactorType.ZkPasswordless, status: initialStatus, commitment: input.commitment, label: enrollment.uid, circuitVersion: input.zkpassCircuitVersion, walletBindingId: nextBinding.id },
        });
        await tx.factor.upsert({
          where: { userId_type: { userId, type: FactorType.ZkTotp } },
          update: { status: initialStatus, merkleRoot: input.merkleRoot, label: "zkAuth-300", circuitVersion: input.zkauthCircuitVersion, walletBindingId: nextBinding.id, chainTxHash: null, revokedAt: null, confirmedAt: null, lastUsedStep: null },
          create: { userId, type: FactorType.ZkTotp, status: initialStatus, merkleRoot: input.merkleRoot, label: "zkAuth-300", circuitVersion: input.zkauthCircuitVersion, walletBindingId: nextBinding.id },
        });
        return nextBinding;
      });
      res.status(201).json({
        enrollmentId: binding.id,
        walletAddress: wallet.address,
        chainId: 300,
        requiresTransactions: chainClient.enabled,
        commitment: input.commitment,
        uidHash: `0x${uidHash}`,
        merkleRoot: input.merkleRoot,
        commitmentRegistryAddress: config.commitmentRegistryAddress,
        merkleRootRegistryAddress: config.merkleRootRegistryAddress,
      });
    })
  );

  router.post(
    "/factors/wallet-mfa/enroll/complete",
    wrap(async (req, res) => {
      const input = completeSchema.parse(req.body);
      const userId = await enrollmentUser(req, input.recoveryToken);
      const setup = input.recoveryToken
        ? await requireSetupContext(input.recoveryToken)
        : null;
      if (setup?.context.bindingId !== undefined && setup.context.bindingId !== input.enrollmentId) {
        throw new AppError("AUTH_004", 409, "Wallet setup token is bound to a different enrollment");
      }
      const binding = await prisma.walletBinding.findUnique({
        where: { id: input.enrollmentId },
        include: { factors: true },
      });
      if (!binding || binding.userId !== userId) throw new AppError("AUTH_004", 404, "Wallet enrollment not found");
      if (setup && (setup.context.bindingId !== binding.id || !sameAddress(setup.context.address, binding.address))) {
        throw new AppError("AUTH_004", 403, "Wallet setup enrollment mismatch");
      }
      const zkp = binding.factors.find((factor: any) => factor.type === FactorType.ZkPasswordless);
      const zkauth = binding.factors.find((factor: any) => factor.type === FactorType.ZkTotp);
      if (!zkp?.commitment || !zkauth?.merkleRoot) throw new AppError("FACTOR_001", 409, "Wallet MFA enrollment is incomplete");
      if (binding.status === "active" && zkp.status === "active" && zkauth.status === "active") {
        const recoveryCodes = await issueRecoveryCodesOnce(binding as WalletEnrollmentBinding);
        if (setup) await getStore().del(setup.key);
        res.json({ status: "active", recoveryCodes });
        return;
      }
      if (chainClient.enabled) {
        if (!input.commitmentTxHash || !input.rootTxHash) throw new AppError("BLOCKCHAIN_001", 422, "Both transaction hashes are required");
        await prisma.$transaction(async (tx) => {
          await tx.factor.updateMany({ where: { id: zkp.id }, data: { chainTxHash: input.commitmentTxHash } });
          await tx.factor.updateMany({ where: { id: zkauth.id }, data: { chainTxHash: input.rootTxHash } });
        });
        zkp.chainTxHash = input.commitmentTxHash;
        zkauth.chainTxHash = input.rootTxHash;
        const stateConfirmed = await exactWalletChainState(binding as WalletEnrollmentBinding);
        const receiptsConfirmed = await receiptsMatchEnrollment(binding as WalletEnrollmentBinding);
        if (!stateConfirmed || !receiptsConfirmed) {
          throw new AppError(
            "BLOCKCHAIN_002",
            409,
            stateConfirmed ? "Wallet transaction receipt is invalid" : "Wallet transaction state is not confirmed"
          );
        }
      }
      await prisma.$transaction(async (tx) => {
        await tx.factor.updateMany({
          where: { walletBindingId: binding.id, type: { in: [FactorType.ZkPasswordless, FactorType.ZkTotp] } },
          data: { status: FactorStatus.Active, confirmedAt: new Date() },
        });
        await tx.walletBinding.update({ where: { id: binding.id }, data: { status: "active", confirmedAt: new Date() } });
      });
      const recoveryCodes = await issueRecoveryCodesOnce(binding as WalletEnrollmentBinding);
      if (setup) await getStore().del(setup.key);
      res.json({ status: "active", recoveryCodes });
    })
  );

  router.post("/auth/wallet/start", wrap(async (req, res) => {
    const { walletProofToken } = proofTokenSchema.parse(req.body);
    const wallet = await consumeWalletProof(walletProofToken, "login", req);
    const binding = await prisma.walletBinding.findUnique({
      where: { address: wallet.address },
      include: { credentialBundle: true, factors: true, user: true },
    });
    if (!binding || binding.userId !== wallet.userId || binding.status !== "active" || !binding.credentialBundle) {
      throw new AppError("AUTH_001", 401, "Active wallet MFA binding not found");
    }
    const zkp = binding.factors.find((factor: any) => factor.type === FactorType.ZkPasswordless && factor.status === FactorStatus.Active);
    const zkauth = binding.factors.find((factor: any) => factor.type === FactorType.ZkTotp && factor.status === FactorStatus.Active);
    if (!zkp?.commitment || !zkauth?.merkleRoot) throw new AppError("FACTOR_001", 409, "Both wallet MFA factors must be active");
    const flow: WalletLoginFlow = {
      flowId: randomId(),
      stage: "awaiting_zkpass",
      userId: binding.userId,
      address: binding.address,
      uid: binding.user.email.trim().toLowerCase(),
      commitment: zkp.commitment,
      merkleRoot: zkauth.merkleRoot,
      zkpassNonce: BigInt(`0x${randomToken(16)}`).toString(),
      zkauthNonce: BigInt(`0x${randomToken(16)}`).toString(),
      timestep: Math.floor(Date.now() / 30_000),
      mfaChallengeId: wallet.mfaChallengeId,
      ...requestContext(req),
    };
    await getStore().set(flowKey(flow.flowId), JSON.stringify(flow), FLOW_TTL_MS);
    res.status(201).json({
      flowId: flow.flowId,
      encryptedBundle: binding.credentialBundle.ciphertext,
      scheme: binding.credentialBundle.scheme,
      version: binding.credentialBundle.version,
      zkpass: { uid: flow.uid, nonce: flow.zkpassNonce, commitment: flow.commitment },
      zkauth: { nonce: flow.zkauthNonce, merkleRoot: flow.merkleRoot, timestep: flow.timestep },
    });
  }));

  router.post("/auth/wallet/verify-zkpass", wrap(async (req, res) => {
    const input = flowProofSchema.parse(req.body);
    const raw = await getStore().take(flowKey(input.flowId));
    if (!raw) throw new AppError("AUTH_007", 410, "Wallet login flow expired or consumed");
    const flow = JSON.parse(raw) as WalletLoginFlow;
    const context = requestContext(req);
    if (flow.ipHash !== context.ipHash || flow.userAgentHash !== context.userAgentHash) throw new AppError("AUTH_004", 403, "Wallet login context mismatch");
    if (flow.stage !== "awaiting_zkpass") throw new AppError("AUTH_004", 409, "ZKPass proof is not expected");
    if (!(await verifyZKPassProof(input.proof, flow.uid, flow.zkpassNonce, flow.commitment))) {
      throw new AppError("AUTH_005", 401, "Invalid ZKPass proof");
    }
    flow.stage = "awaiting_zkauth";
    flow.timestep = Math.floor(Date.now() / 30_000);
    await getStore().set(flowKey(flow.flowId), JSON.stringify(flow), FLOW_TTL_MS);
    res.json({ status: "requires_zkauth", timestep: flow.timestep, nonce: flow.zkauthNonce, merkleRoot: flow.merkleRoot });
  }));

  router.post("/auth/wallet/verify-zkauth", wrap(async (req, res) => {
    const input = flowProofSchema.parse(req.body);
    const raw = await getStore().take(flowKey(input.flowId));
    if (!raw) throw new AppError("AUTH_007", 410, "Wallet login flow expired or consumed");
    const flow = JSON.parse(raw) as WalletLoginFlow;
    const context = requestContext(req);
    if (flow.ipHash !== context.ipHash || flow.userAgentHash !== context.userAgentHash) throw new AppError("AUTH_004", 403, "Wallet login context mismatch");
    if (flow.stage !== "awaiting_zkauth") throw new AppError("AUTH_004", 409, "zkAuth proof cannot be used before ZKPass");
    const signals = normalizeZkAuthPublicSignals(input.proof.pub_signals);
    const proofTimestep = signals ? Number(signals.timestep) : NaN;
    const timestepInWindow = Number.isSafeInteger(proofTimestep) &&
      Math.abs(proofTimestep - flow.timestep) <= 1;
    if (
      !signals || signals.root !== flow.merkleRoot || signals.nonce !== flow.zkauthNonce ||
      !timestepInWindow ||
      !(await verifyZkAuthGroth16Proof(input.proof, flow.merkleRoot, proofTimestep, flow.zkauthNonce))
    ) throw new AppError("AUTH_005", 401, "Invalid zkAuth proof");
    const user = await prisma.user.findUnique({ where: { id: flow.userId } });
    if (!user) throw new AppError("AUTH_002", 404, "User not found");
    const tokens = await issueVerifiedWalletSession(
      flow,
      user,
      req.ip ?? "unknown",
      req.get("user-agent") ?? "unknown"
    );
    setRefreshCookie(res, tokens.refreshToken);
    res.json({ accessToken: tokens.accessToken, user: { id: user.id, email: user.email, displayName: user.displayName, roles: user.roles } });
  }));

  router.post("/auth/recovery/start", wrap(async (req, res) => {
    const input = recoveryStartSchema.parse(req.body);
    const email = input.email.trim().toLowerCase();
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) throw new AppError("AUTH_001", 401, "Invalid recovery credentials");
    const credential = await prisma.credential.findFirst({ where: { userId: user.id, type: "password" } });
    if (!credential?.passwordHash || !(await verifyPassword(input.password, credential.passwordHash))) {
      throw new AppError("AUTH_001", 401, "Invalid recovery credentials");
    }
    const codes = await prisma.recoveryCode.findMany({ where: { userId: user.id, factorId: null, usedAt: null } });
    let matched: { id: string } | null = null;
    for (const code of codes) {
      if (await verifyRecoveryCode(input.recoveryCode.toUpperCase(), code.codeHash)) {
        matched = code;
        break;
      }
    }
    if (!matched) throw new AppError("AUTH_001", 401, "Invalid recovery credentials");
    const recoveryToken = mintRecoveryToken({ userId: user.id });
    const recovery = verifyRecoveryToken(recoveryToken);
    await getStore().set(walletRecoveryStoreKey(recovery.jti, "rebind"), "1", FLOW_TTL_MS);
    try {
      await prisma.$transaction(async (tx) => {
        const consumed = await tx.recoveryCode.updateMany({
          where: { id: matched.id, usedAt: null },
          data: { usedAt: new Date() },
        });
        if (consumed.count !== 1) throw new AppError("AUTH_001", 401, "Recovery code already used");
        const transitioned = await tx.walletBinding.updateMany({
          where: { userId: user.id, status: "active" },
          data: {
            status: "recovery_pending",
            pendingAddress: null,
            recoveryJti: null,
            recoveryWalletProofJti: null,
            commitmentRevokeTxHash: null,
            rootRevokeTxHash: null,
            commitmentRevokeAttemptedAt: null,
            rootRevokeAttemptedAt: null,
            commitmentRevokeAttempts: 0,
            rootRevokeAttempts: 0,
            recoveryChainConfirmedAt: null,
          },
        });
        if (transitioned.count !== 1) {
          throw new AppError("AUTH_004", 409, "Wallet binding is not active or recovery is already pending");
        }
        await tx.session.updateMany({
          where: { userId: user.id, revokedAt: null },
          data: { revokedAt: new Date() },
        });
      }, { isolationLevel: "Serializable" });
    } catch (error) {
      await getStore().del(walletRecoveryStoreKey(recovery.jti, "rebind"));
      throw error;
    }
    clearRefreshCookie(res);
    res.json({ recoveryToken, scope: "wallet:rebind" });
  }));

  router.post("/auth/recovery/rebind", wrap(async (req, res) => {
    const input = recoveryRebindSchema.parse(req.body);
    let recovery;
    try {
      recovery = verifyRecoveryToken(input.recoveryToken);
    } catch {
      throw new AppError("AUTH_001", 401, "Invalid wallet recovery token");
    }
    if (!await getStore().get(walletRecoveryStoreKey(recovery.jti, "rebind"))) {
      throw new AppError("AUTH_001", 401, "Wallet recovery token expired or consumed");
    }
    const wallet = requireWalletProof(input.walletProofToken, "rebind", req);
    if (!await getStore().get(walletProofStoreKey(wallet.jti))) {
      throw new AppError("AUTH_001", 401, "Wallet proof expired or consumed");
    }
    if (wallet.userId !== recovery.userId) throw new AppError("AUTH_004", 403, "Recovery wallet user mismatch");
    const existingWallet = await prisma.walletBinding.findFirst({ where: { address: wallet.address } });
    if (existingWallet && existingWallet.userId !== recovery.userId) {
      throw new AppError("AUTH_004", 409, "Recovery wallet is already bound to another account");
    }
    const binding = await prisma.walletBinding.findUnique({
      where: { userId: recovery.userId },
      include: { factors: true },
    });
    if (!binding || binding.status !== "recovery_pending") throw new AppError("AUTH_004", 409, "Wallet binding is not recoverable");
    if (
      (binding.recoveryJti && binding.recoveryJti !== recovery.jti) ||
      (binding.recoveryWalletProofJti && binding.recoveryWalletProofJti !== wallet.jti) ||
      (binding.pendingAddress && !sameAddress(binding.pendingAddress, wallet.address))
    ) throw new AppError("AUTH_004", 409, "A different wallet recovery operation is already pending");
    if (!binding.recoveryJti) {
      await prisma.walletBinding.update({
        where: { id: binding.id },
        data: {
          pendingAddress: wallet.address,
          recoveryJti: recovery.jti,
          recoveryWalletProofJti: wallet.jti,
          recoveryChainConfirmedAt: null,
        },
      });
      binding.pendingAddress = wallet.address;
      binding.recoveryJti = recovery.jti;
      binding.recoveryWalletProofJti = wallet.jti;
    }
    const zkp = binding.factors.find((factor: any) => factor.type === FactorType.ZkPasswordless);
    const zkauth = binding.factors.find((factor: any) => factor.type === FactorType.ZkTotp);
    if (chainClient.enabled) {
      if (zkp?.commitment && await chainClient.commitmentRegistry.verify(zkp.commitment, binding.address) === true) {
        const receipt = binding.commitmentRevokeTxHash
          ? await chainClient.waitForTx(binding.commitmentRevokeTxHash as `0x${string}`)
          : null;
        if (binding.commitmentRevokeTxHash && receipt === null && !binding.commitmentRevokeAttemptedAt) {
          binding.commitmentRevokeAttemptedAt = new Date();
          await prisma.walletBinding.update({
            where: { id: binding.id },
            data: { commitmentRevokeAttemptedAt: binding.commitmentRevokeAttemptedAt },
          });
        }
        const shouldRetry = !binding.commitmentRevokeTxHash || receipt !== null || Boolean(
          binding.commitmentRevokeAttemptedAt &&
          Date.now() - new Date(binding.commitmentRevokeAttemptedAt).getTime() >= RECOVERY_RETRY_DELAY_MS
        );
        if (shouldRetry) {
          const hash = await chainClient.commitmentRegistry.revoke(zkp.commitment, binding.address);
          if (hash) {
            await prisma.walletBinding.update({
              where: { id: binding.id },
              data: {
                commitmentRevokeTxHash: hash,
                commitmentRevokeAttemptedAt: new Date(),
                commitmentRevokeAttempts: { increment: 1 },
              },
            });
            binding.commitmentRevokeTxHash = hash;
          }
        }
      }
      if (zkauth?.merkleRoot && await chainClient.merkleRootRegistry.verifyActiveRoot(zkauth.merkleRoot, binding.address) === true) {
        const receipt = binding.rootRevokeTxHash
          ? await chainClient.waitForTx(binding.rootRevokeTxHash as `0x${string}`)
          : null;
        if (binding.rootRevokeTxHash && receipt === null && !binding.rootRevokeAttemptedAt) {
          binding.rootRevokeAttemptedAt = new Date();
          await prisma.walletBinding.update({
            where: { id: binding.id },
            data: { rootRevokeAttemptedAt: binding.rootRevokeAttemptedAt },
          });
        }
        const shouldRetry = !binding.rootRevokeTxHash || receipt !== null || Boolean(
          binding.rootRevokeAttemptedAt &&
          Date.now() - new Date(binding.rootRevokeAttemptedAt).getTime() >= RECOVERY_RETRY_DELAY_MS
        );
        if (shouldRetry) {
          const hash = await chainClient.merkleRootRegistry.revokeRoot(zkauth.merkleRoot, binding.address);
          if (hash) {
            await prisma.walletBinding.update({
              where: { id: binding.id },
              data: {
                rootRevokeTxHash: hash,
                rootRevokeAttemptedAt: new Date(),
                rootRevokeAttempts: { increment: 1 },
              },
            });
            binding.rootRevokeTxHash = hash;
          }
        }
      }
      if (
        (zkp?.commitment && await chainClient.commitmentRegistry.verify(zkp.commitment, binding.address) !== false) ||
        (zkauth?.merkleRoot && await chainClient.merkleRootRegistry.verifyActiveRoot(zkauth.merkleRoot, binding.address) !== false)
      ) throw new AppError("BLOCKCHAIN_002", 409, "Old wallet factors are still active on-chain");
    }
    await prisma.$transaction(async (tx) => {
      await tx.walletCredentialBundle.delete({ where: { bindingId: binding.id } });
      await tx.factor.updateMany({
        where: { walletBindingId: binding.id, type: { in: [FactorType.ZkPasswordless, FactorType.ZkTotp] } },
        data: { status: FactorStatus.Revoked, revokedAt: new Date(), confirmedAt: null },
      });
      await tx.walletBinding.update({
        where: { id: binding.id },
        data: {
          address: wallet.address,
          status: "pending",
          confirmedAt: null,
          revokedAt: null,
          pendingAddress: null,
          recoveryJti: null,
          recoveryWalletProofJti: null,
          commitmentRevokeTxHash: null,
          rootRevokeTxHash: null,
          commitmentRevokeAttemptedAt: null,
          rootRevokeAttemptedAt: null,
          commitmentRevokeAttempts: 0,
          rootRevokeAttempts: 0,
          recoveryChainConfirmedAt: null,
          recoveryCodesIssuedAt: null,
        },
      });
    });
    await getStore().del(walletRecoveryStoreKey(recovery.jti, "rebind"));
    await getStore().del(walletProofStoreKey(wallet.jti));
    const setupToken = mintRecoveryToken({ userId: recovery.userId });
    const setup = verifyRecoveryToken(setupToken);
    await getStore().set(
      walletRecoveryStoreKey(setup.jti, "setup"),
      JSON.stringify({ userId: recovery.userId, bindingId: binding.id, address: wallet.address }),
      FLOW_TTL_MS
    );
    res.json({ status: "requires_enrollment", setupToken, walletAddress: wallet.address });
  }));

  return router;
}
