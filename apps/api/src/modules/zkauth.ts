import { Router } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import { config } from "../config.js";
import { wrap } from "../middleware/async.js";
import { getStore } from "../store.js";
import { chainClient } from "./chain/client.js";
import { AppError, FactorType, FactorStatus } from "@blockchain-mfa/shared";
import { createZkAuthChallenge } from "../zkp/zkauth.js";
import { normalizeZkAuthPublicSignals, verifyZkAuthGroth16Proof } from "../zkp/zkauth-proof.js";

const challengeSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
});

const proofSchema = z.object({
  pi_a: z.tuple([z.string(), z.string()]),
  pi_b: z.tuple([z.tuple([z.string(), z.string()]), z.tuple([z.string(), z.string()])]),
  pi_c: z.tuple([z.string(), z.string()]),
  pub_signals: z.array(z.string()),
});

const verifyProofSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  timestep: z.number().int(),
  proof: proofSchema,
});

export function registerZkAuthRoutes(router: Router): Router {
  router.post("/zkauth/challenge", wrap(async () => {
    throw new AppError("AUTH_005", 410, "Legacy zkAuth authentication is disabled; use ordered wallet MFA");
  }));
  router.post("/zkauth/verify", wrap(async () => {
    throw new AppError("AUTH_005", 410, "Legacy zkAuth authentication is disabled; use ordered wallet MFA");
  }));

  // ── Create zkAuth Challenge ──────────────────────
  router.post(
    "/zkauth/challenge",
    wrap(async (req, res) => {
      const { challengeId, factorId } = challengeSchema.parse(req.body);

      const challenge = await prisma.mfaChallenge.findUnique({
        where: { id: challengeId },
      });
      if (!challenge) throw new AppError("AUTH_004", 404, "Challenge not found");

      const factor = await prisma.factor.findFirst({
        where: {
          userId: challenge.userId,
          id: factorId,
          type: FactorType.ZkTotp,
          status: FactorStatus.Active,
        },
      });
      if (!factor || !factor.merkleRoot) {
        throw new AppError("FACTOR_001", 404, "zkAuth factor not found");
      }

      const { nonce, timestep } = createZkAuthChallenge();

      const store = getStore();
      await store.set(
        `zkauth:challenge:${challengeId}`,
        JSON.stringify({ nonce, timestep, merkleRoot: factor.merkleRoot }),
        5 * 60 * 1000
      );

      res.json({
        nonce,
        timestep,
        merkleRoot: factor.merkleRoot,
        expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      });
    })
  );

  // ── Verify zkAuth Proof ──────────────────────────
  router.post(
    "/zkauth/verify",
    wrap(async (req, res) => {
      const { challengeId, factorId, timestep, proof } = verifyProofSchema.parse(req.body);

      const challenge = await prisma.mfaChallenge.findUnique({
        where: { id: challengeId },
      });
      if (!challenge) {
        throw new AppError("AUTH_004", 404, "Challenge not found");
      }

      const store = getStore();
      const challengeData = await store.get(`zkauth:challenge:${challengeId}`);
      if (!challengeData) {
        throw new AppError("AUTH_007", 410, "Challenge expired or not found");
      }

      const { nonce, timestep: challengeStep, merkleRoot } = JSON.parse(challengeData);
      const signals = normalizeZkAuthPublicSignals(proof.pub_signals);
      if (!signals || signals.nonce !== nonce || Number(signals.timestep) !== timestep) {
        throw new AppError("FACTOR_005", 401, "zkAuth proof challenge mismatch");
      }
      if (![challengeStep - 1, challengeStep, challengeStep + 1].includes(timestep)) {
        throw new AppError("FACTOR_005", 401, "zkAuth proof timestep is outside challenge window");
      }

      const factor = await prisma.factor.findUnique({ where: { id: factorId } });
      if (
        !factor ||
        factor.type !== FactorType.ZkTotp ||
        factor.userId !== challenge.userId ||
        factor.status !== FactorStatus.Active ||
        !factor.merkleRoot ||
        factor.merkleRoot !== merkleRoot
      ) {
        throw new AppError("FACTOR_003", 403, "Invalid factor");
      }

      const chainActive = await chainClient.merkleRootRegistry.verifyActiveRoot(factor.merkleRoot);
      if (chainActive === false) {
        throw new AppError("FACTOR_003", 403, "zkAuth factor has been revoked on-chain");
      }
      if (chainActive === null && config.isStrictBlockchainMode) {
        throw new AppError("BLOCKCHAIN_003", 503, "Chain state unavailable for zkAuth verification");
      }

      const isValid = await verifyZkAuthGroth16Proof(proof, merkleRoot, timestep, nonce);
      if (!isValid) {
        throw new AppError("FACTOR_005", 401, "Invalid zkAuth proof");
      }

      await store.del(`zkauth:challenge:${challengeId}`);
      await store.set(
        `zkauth:verified:${challengeId}:${factorId}`,
        JSON.stringify({ timestep, merkleRoot, nonce, nullifier: signals.nullifier }),
        5 * 60 * 1000
      );
      await prisma.factor.update({
        where: { id: factorId },
        data: { lastUsedStep: timestep },
      });

      res.json({
        status: "verified",
        merkleRoot,
        timestep,
        nullifier: signals.nullifier,
      });
    })
  );

  return router;
}
