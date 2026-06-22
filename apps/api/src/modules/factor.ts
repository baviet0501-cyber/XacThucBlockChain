import { Router, Request, Response, NextFunction } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { chainClient } from "./chain/client.js";
import {
  createTotpSecret,
  encryptSecret,
  decryptSecret,
  generateTotpQrUrl,
  verifyTotpToken,
  createRecoveryCodes,
  createRecoveryCodeHash,
} from "../security.js";
import { config } from "../config.js";
import {
  AppError,
  FactorType,
  FactorStatus,
} from "@blockchain-mfa/shared";

/** Fire-and-forget: log warning on failure, never reject. */
function warnOnChain(label: string, err: unknown) {
  console.warn(`[chain] ${label} failed (off-chain state unaffected):`, err instanceof Error ? err.message : err);
}

/** Render a string (e.g. an otpauth:// URI) as a base64 PNG data URL. */
async function toQrDataUrl(text: string): Promise<string> {
  const qrModule = await import("qrcode");
  return qrModule.default.toDataURL(text);
}

const wrap =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>) =>
  (req: Request, res: Response, next: NextFunction) =>
    fn(req, res, next).catch(next);

const totpEnrollSchema = z.object({
  label: z.string().max(50).optional(),
});

const totpConfirmSchema = z.object({
  factorId: z.string().uuid(),
  token: z.string().length(6),
});

const revokeFactorSchema = z.object({
  id: z.string().uuid(),
});

const zkpassEnrollSchema = z.object({
  uid: z.string().min(3).max(100),
  commitment: z.string(),
  publicKey: z.string().optional(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
});

const zkauthEnrollSchema = z.object({
  merkleRoot: z.string(),
  treeStorageUri: z.string(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
  totpSecret: z.string(),
  otpauthUri: z.string(),
  chainId: z.number(),
});

const zkauthConfirmSchema = z.object({
  factorId: z.string().uuid(),
  token: z.string().length(6),
});

export function registerFactorRoutes(router: Router): Router {
  // ── List factors ─────────────────────────────────
  router.get(
    "/factors",
    authGuard,
    wrap(async (req, res) => {
      const factors = await prisma.factor.findMany({
        where: {
          userId: req.user!.userId,
          status: { in: [FactorStatus.Active, FactorStatus.Pending] },
        },
        orderBy: { createdAt: "desc" },
      });

      res.json({
        factors: factors.map((f) => ({
          id: f.id,
          type: f.type,
          status: f.status,
          label: f.label,
          confirmedAt: f.confirmedAt?.toISOString() ?? null,
          createdAt: f.createdAt.toISOString(),
        })),
        mfaRequired: factors.some((f) => f.status === "active"),
      });
    })
  );

  // ── TOTP Enroll ──────────────────────────────────
  router.post(
    "/factors/totp/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { label } = totpEnrollSchema.parse(req.body);
      const user = await prisma.user.findUnique({
        where: { id: req.user!.userId },
      });
      if (!user) throw new AppError("AUTH_001", 404, "User not found");

      const existing = await prisma.factor.findFirst({
        where: { userId: user.id, type: FactorType.Totp },
      });

      const totpSecret = createTotpSecret();
      const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);

      if (existing) {
        // Block re-enrollment while the factor is active — the user must revoke first.
        if (existing.status === FactorStatus.Active) {
          throw new AppError(
            "FACTOR_008",
            409,
            "Active TOTP factor already exists — revoke it first"
          );
        }
        // Otherwise (pending/revoked) reset the existing row to pending with a fresh secret.
        await prisma.factor.update({
          where: { id: existing.id },
          data: {
            status: FactorStatus.Pending,
            revokedAt: null,
            confirmedAt: null,
            label: label ?? config.issuerName,
            secretCiphertext: encrypted.ciphertext,
            secretIv: encrypted.iv,
            secretTag: encrypted.tag,
            keySalt: encrypted.salt,
          },
        });
        const factor = { ...existing, status: FactorStatus.Pending };

        const qrUrl = generateTotpQrUrl(totpSecret, user.email);
        const qrCode = await toQrDataUrl(qrUrl);

        res.status(201).json({
          factorId: factor.id,
          secret: totpSecret,
          qrCode,
        });
        return;
      }

      const factor = await prisma.factor.create({
        data: {
          userId: user.id,
          type: FactorType.Totp,
          status: FactorStatus.Pending,
          label: label ?? config.issuerName,
          secretCiphertext: encrypted.ciphertext,
          secretIv: encrypted.iv,
          secretTag: encrypted.tag,
          keySalt: encrypted.salt,
        },
      });

      const qrUrl = generateTotpQrUrl(totpSecret, user.email);
      const qrCode = await toQrDataUrl(qrUrl);

      res.status(201).json({
        factorId: factor.id,
        secret: totpSecret,
        qrCode,
      });
    })
  );

  // ── TOTP Confirm ─────────────────────────────────
  router.post(
    "/factors/totp/confirm",
    authGuard,
    wrap(async (req, res) => {
      const { factorId, token } = totpConfirmSchema.parse(req.body);

      const factor = await prisma.factor.findUnique({
        where: { id: factorId },
      });

      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId)
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");
      if (factor.status !== "pending")
        throw new AppError("FACTOR_002", 400, "Factor already confirmed");

      const secret = decryptSecret(
        {
          ciphertext: factor.secretCiphertext!,
          iv: factor.secretIv!,
          tag: factor.secretTag!,
          salt: factor.keySalt ?? undefined,
        },
        config.appEncryptionKey
      );

      if (!verifyTotpToken(token, secret)) {
        throw new AppError("FACTOR_004", 401, "Invalid TOTP token");
      }

      await prisma.factor.update({
        where: { id: factorId },
        data: {
          status: FactorStatus.Active,
          confirmedAt: new Date(),
        },
      });

      // Generate recovery codes
      const recoveryCodes = createRecoveryCodes();
      await prisma.recoveryCode.createMany({
        data: await Promise.all(
          recoveryCodes.map(async (code) => ({
            userId: req.user!.userId,
            factorId,
            codeHash: await createRecoveryCodeHash(code),
          }))
        ),
      });

      res.json({
        status: "active",
        recoveryCodes,
      });
    })
  );

  // ── ZKPass Enroll ────────────────────────────────
  router.post(
    "/factors/zkpass/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { uid, commitment, publicKey, circuitVersion, verifierAddress } =
        zkpassEnrollSchema.parse(req.body);

      // Check UID uniqueness (global — a given commitment may only be enrolled once)
      const conflict = await prisma.factor.findFirst({
        where: { commitment, type: FactorType.ZkPasswordless },
      });
      if (conflict) throw new AppError("ZK_004", 409, "UID already registered");

      const existing = await prisma.factor.findFirst({
        where: { userId: req.user!.userId, type: FactorType.ZkPasswordless },
      });
      if (existing) {
        if (existing.status === FactorStatus.Active) {
          throw new AppError(
            "FACTOR_008",
            409,
            "Active ZKPass factor already exists — revoke it first"
          );
        }
        // pending/revoked → reset row and activate with new commitment.
        await prisma.factor.update({
          where: { id: existing.id },
          data: {
            status: FactorStatus.Active,
            confirmedAt: new Date(),
            revokedAt: null,
            label: uid,
            commitment,
            publicKey: publicKey ?? null,
            circuitVersion,
            verifierContract: verifierAddress,
          },
        });
        // Anchor commitment on-chain (best-effort; DB write is authoritative).
        chainClient.commitmentRegistry
          .register({ commitment, uidHash: uid })
          .catch((err) => warnOnChain("commitmentRegistry.register", err));
        res.status(201).json({ factorId: existing.id, status: "active" });
        return;
      }

      const factor = await prisma.factor.create({
        data: {
          userId: req.user!.userId,
          type: FactorType.ZkPasswordless,
          status: FactorStatus.Active,
          confirmedAt: new Date(),
          label: uid,
          commitment,
          publicKey,
          circuitVersion,
          verifierContract: verifierAddress,
        },
      });

      // Anchor commitment on-chain (best-effort; DB write is authoritative).
      chainClient.commitmentRegistry
        .register({ commitment, uidHash: uid })
        .catch((err) => warnOnChain("commitmentRegistry.register", err));

      res.status(201).json({
        factorId: factor.id,
        status: "active",
      });
    })
  );

  // ── zkAuth Enroll ────────────────────────────────
  router.post(
    "/factors/zkauth/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { merkleRoot, treeStorageUri, circuitVersion, verifierAddress, totpSecret, otpauthUri, chainId } =
        zkauthEnrollSchema.parse(req.body);

      const existing = await prisma.factor.findFirst({
        where: { userId: req.user!.userId, type: FactorType.ZkTotp },
      });

      const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);

      if (existing) {
        if (existing.status === FactorStatus.Active) {
          throw new AppError(
            "FACTOR_008",
            409,
            "Active zkAuth factor already exists — revoke it first"
          );
        }
        await prisma.factor.update({
          where: { id: existing.id },
          data: {
            status: FactorStatus.Pending,
            confirmedAt: null,
            revokedAt: null,
            label: `zkAuth-${chainId}`,
            merkleRoot,
            treeStorageUri,
            circuitVersion,
            verifierContract: verifierAddress,
            secretCiphertext: encrypted.ciphertext,
            secretIv: encrypted.iv,
            secretTag: encrypted.tag,
            keySalt: encrypted.salt,
          },
        });
        await prisma.merkleTreeCache.upsert({
          where: { factorId: existing.id },
          update: { root: merkleRoot, storageUri: treeStorageUri },
          create: {
            factorId: existing.id,
            root: merkleRoot,
            treeJson: "{}",
            storageUri: treeStorageUri,
          },
        });
        // Anchor Merkle root on-chain (best-effort; DB is authoritative).
        chainClient.merkleRootRegistry
          .setRoot({ root: merkleRoot })
          .catch((err) => warnOnChain("merkleRootRegistry.setRoot", err));
        const qrCode = await toQrDataUrl(otpauthUri);
        res.status(201).json({
          factorId: existing.id,
          status: "pending",
          otpauthUri,
          qrCode,
        });
        return;
      }

      const factor = await prisma.factor.create({
        data: {
          userId: req.user!.userId,
          type: FactorType.ZkTotp,
          status: FactorStatus.Pending,
          label: `zkAuth-${chainId}`,
          merkleRoot,
          treeStorageUri,
          circuitVersion,
          verifierContract: verifierAddress,
          secretCiphertext: encrypted.ciphertext,
          secretIv: encrypted.iv,
          secretTag: encrypted.tag,
          keySalt: encrypted.salt,
        },
      });

      await prisma.merkleTreeCache.upsert({
        where: { factorId: factor.id },
        update: { root: merkleRoot, storageUri: treeStorageUri },
        create: {
          factorId: factor.id,
          root: merkleRoot,
          treeJson: "{}",
          storageUri: treeStorageUri,
        },
      });

      // Anchor Merkle root on-chain (best-effort; DB is authoritative).
      chainClient.merkleRootRegistry
        .setRoot({ root: merkleRoot })
        .catch((err) => warnOnChain("merkleRootRegistry.setRoot", err));

      const qrCode = await toQrDataUrl(otpauthUri);

      res.status(201).json({
        factorId: factor.id,
        status: "pending",
        otpauthUri,
        qrCode,
      });
    })
  );

  // ── zkAuth Confirm ───────────────────────────────
  router.post(
    "/factors/zkauth/confirm",
    authGuard,
    wrap(async (req, res) => {
      const { factorId, token } = zkauthConfirmSchema.parse(req.body);

      const factor = await prisma.factor.findUnique({ where: { id: factorId } });
      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId)
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");
      if (factor.status !== "pending")
        throw new AppError("FACTOR_002", 400, "Factor already confirmed");
      if (!factor.secretCiphertext)
        throw new AppError("FACTOR_004", 400, "Factor has no stored secret");

      const secret = decryptSecret(
        { ciphertext: factor.secretCiphertext, iv: factor.secretIv!, tag: factor.secretTag!, salt: factor.keySalt ?? undefined },
        config.appEncryptionKey
      );

      if (!verifyTotpToken(token, secret)) {
        throw new AppError("FACTOR_004", 401, "Invalid TOTP token");
      }

      await prisma.factor.update({
        where: { id: factorId },
        data: {
          status: FactorStatus.Active,
          confirmedAt: new Date(),
        },
      });

      const recoveryCodes = createRecoveryCodes();
      await prisma.recoveryCode.createMany({
        data: await Promise.all(
          recoveryCodes.map(async (code) => ({
            userId: req.user!.userId,
            factorId,
            codeHash: await createRecoveryCodeHash(code),
          }))
        ),
      });

      res.json({
        status: "active",
        recoveryCodes,
      });
    })
  );

  // ── Revoke factor ────────────────────────────────
  router.delete(
    "/factors/:id",
    authGuard,
    wrap(async (req, res) => {
      const id = req.params.id as string;

      const factor = await prisma.factor.findUnique({ where: { id } });
      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId)
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");

      await prisma.factor.update({
        where: { id },
        data: {
          status: FactorStatus.Revoked,
          revokedAt: new Date(),
        },
      });

      // Revoke on-chain (best-effort; DB status is authoritative).
      if (factor.type === FactorType.ZkPasswordless && factor.commitment) {
        chainClient.commitmentRegistry
          .revoke(factor.commitment)
          .catch((err) => warnOnChain("commitmentRegistry.revoke", err));
      } else if (factor.type === FactorType.ZkTotp && factor.merkleRoot) {
        chainClient.merkleRootRegistry
          .revokeRoot(factor.merkleRoot)
          .catch((err) => warnOnChain("merkleRootRegistry.revokeRoot", err));
      }

      res.json({ message: "factor_revoked" });
    })
  );

  return router;
}
