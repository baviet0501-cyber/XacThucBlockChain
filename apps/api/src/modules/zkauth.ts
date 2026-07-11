import { Router } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import { sha256Hex } from "../security.js";
import { getStore } from "../store.js";
import { AppError, ChallengeStatus, FactorType, FactorStatus } from "@blockchain-mfa/shared";
import { createZkAuthChallenge } from "../zkp/zkauth.js";
import { normalizeZkAuthPublicSignals, verifyZkAuthGroth16Proof } from "../zkp/zkauth-proof.js";
import { beginMfaProofAttempt, completeMfaChallenge } from "./mfa-completion.js";
import { consumeLoginWalletProof } from "./mfa-wallet.js";

const challengeSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  walletProofToken: z.string().min(1).max(4096),
}).strict();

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
  // ── Create zkAuth Challenge ──────────────────────
  router.post(
    "/zkauth/challenge",
    wrap(async (req, res) => {
      const { challengeId, factorId, walletProofToken } = challengeSchema.parse(req.body);

      const challenge = await prisma.mfaChallenge.findUnique({
        where: { id: challengeId },
      });
      if (!challenge) throw new AppError("AUTH_004", 404, "Challenge not found");
      if (challenge.status !== ChallengeStatus.Pending) {
        throw new AppError("AUTH_004", 400, "Challenge already consumed");
      }
      if (new Date() > challenge.expiresAt) {
        await prisma.mfaChallenge.updateMany({
          where: {
            id: challengeId,
            status: ChallengeStatus.Pending,
          },
          data: { status: ChallengeStatus.Expired },
        });
        throw new AppError("AUTH_007", 410, "Challenge expired");
      }
      const ipHash = sha256Hex(req.ip ?? "unknown");
      const userAgentHash = sha256Hex(req.get("user-agent") ?? "unknown");
      if (challenge.ipHash !== ipHash || challenge.userAgentHash !== userAgentHash) {
        throw new AppError("AUTH_004", 403, "Challenge context mismatch");
      }

      const factor = await prisma.factor.findFirst({
        where: {
          userId: challenge.userId,
          id: factorId,
          type: FactorType.ZkTotp,
          status: FactorStatus.Active,
        },
        include: { credentialEnvelope: true },
      });
      if (!factor || !factor.merkleRoot || factor.zkAuthBaseStep === null || !factor.credentialEnvelope) {
        throw new AppError("FACTOR_001", 404, "zkAuth factor not found");
      }
      await consumeLoginWalletProof({
        token: walletProofToken,
        challengeId,
        userId: challenge.userId,
        walletBindingId: factor.walletBindingId,
        req,
      });

      const { nonce, timestep } = createZkAuthChallenge();

      const store = getStore();
      await store.set(
        `zkauth:challenge:${challengeId}`,
        JSON.stringify({ nonce, timestep, merkleRoot: factor.merkleRoot, factorId: factor.id }),
        5 * 60 * 1000
      );

      res.json({
        nonce,
        timestep,
        merkleRoot: factor.merkleRoot,
        baseStep: factor.zkAuthBaseStep,
        credentialEnvelope: {
          ciphertext: factor.credentialEnvelope.ciphertext,
          scheme: factor.credentialEnvelope.scheme,
          version: factor.credentialEnvelope.version,
        },
        expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      });
    })
  );

  // ── Verify zkAuth Proof ──────────────────────────
  router.post(
    "/zkauth/verify",
    wrap(async (req, res) => {
      const { challengeId, factorId, timestep, proof } = verifyProofSchema.parse(req.body);

      const attempt = await beginMfaProofAttempt({
        challengeId,
        factorId,
        factorType: FactorType.ZkTotp,
        req,
      });

      const store = getStore();
      const challengeData = await store.get(`zkauth:challenge:${challengeId}`);
      if (!challengeData) {
        throw new AppError("AUTH_007", 410, "Challenge expired or not found");
      }

      const { nonce, timestep: challengeStep, merkleRoot, factorId: cachedFactorId } = JSON.parse(challengeData);
      if (cachedFactorId !== factorId) {
        throw new AppError("FACTOR_003", 403, "Challenge factor mismatch");
      }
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
        !factor.merkleRoot ||
        factor.merkleRoot !== merkleRoot
      ) {
        throw new AppError("FACTOR_003", 403, "Invalid factor");
      }

      const isValid = await verifyZkAuthGroth16Proof(proof, merkleRoot, timestep, nonce);
      if (!isValid) {
        throw new AppError("FACTOR_005", 401, "Invalid zkAuth proof");
      }

      const completion = await completeMfaChallenge(attempt, req, res);
      await store.del(`zkauth:challenge:${challengeId}`);
      await prisma.factor.update({
        where: { id: factorId },
        data: { lastUsedStep: timestep },
      });

      res.json({
        status: "authenticated",
        accessToken: completion.accessToken,
        user: completion.user,
      });
    })
  );

  return router;
}
