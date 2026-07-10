import { Router } from "express";
import { z } from "zod";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { getStore } from "../store.js";
import { chainClient } from "./chain/client.js";
import {
  AppError,
  ChallengeStatus,
  FactorType,
  FactorStatus,
} from "@blockchain-mfa/shared";
import {
  generateNonce,
  verifyZKPassProof,
  derivePrivateKey,
  computeCommitment,
  generateStubProof,
  type ZKPassProof,
} from "../zkp/passwordless.js";

const challengeSchema = z.object({
  uid: z.string(),
  challengeId: z.string().uuid(),
});

const verifyProofSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  proof: z.object({
    pi_a: z.tuple([z.string(), z.string()]),
    pi_b: z.tuple([
      z.tuple([z.string(), z.string()]),
      z.tuple([z.string(), z.string()]),
    ]),
    pi_c: z.tuple([z.string(), z.string()]),
    pub_signals: z.array(z.string()),
  }),
});

export function registerZKPassRoutes(router: Router): Router {
  router.post("/zkpass/challenge", wrap(async () => {
    throw new AppError("AUTH_005", 410, "Legacy ZKPass authentication is disabled; use ordered wallet MFA");
  }));
  router.post("/zkpass/verify", wrap(async () => {
    throw new AppError("AUTH_005", 410, "Legacy ZKPass authentication is disabled; use ordered wallet MFA");
  }));
  router.post("/zkpass/stub-proof", wrap(async () => {
    throw new AppError("AUTH_005", 410, "ZKPass stub proofs are disabled; use real ordered wallet MFA proofs");
  }));

  // ── Create ZKPass Challenge ──────────────────────
  router.post(
    "/zkpass/challenge",
    wrap(async (req, res) => {
      const { uid, challengeId } = challengeSchema.parse(req.body);

      // Verify the challenge exists
      const challenge = await prisma.mfaChallenge.findUnique({
        where: { id: challengeId },
      });

      if (!challenge) {
        throw new AppError("AUTH_004", 404, "Challenge not found");
      }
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

      // Find the ZKPass factor
      const factor = await prisma.factor.findFirst({
        where: {
          userId: challenge.userId,
          type: FactorType.ZkPasswordless,
          status: FactorStatus.Active,
        },
      });

      if (!factor || !factor.commitment) {
        throw new AppError("FACTOR_001", 404, "ZKPass factor not found");
      }

      const canonicalUid = factor.label || uid.trim().toLowerCase();

      // Generate a fresh nonce
      const nonce = generateNonce();

      // Store nonce in challenge metadata
      const store = getStore();
      await store.set(
        `zkpass:challenge:${challengeId}`,
        JSON.stringify({ nonce, uid: canonicalUid, commitment: factor.commitment }),
        5 * 60 * 1000 // 5 minutes
      );

      res.json({
        nonce,
        uid: canonicalUid,
        provingKeyURI: "/zkp/passwordless_final.zkey",
        circuitWasmURI: "/zkp/passwordless.wasm",
        expiresAt: new Date(
          Date.now() + 5 * 60 * 1000
        ).toISOString(),
      });
    })
  );

  // ── Verify ZKPass Proof ──────────────────────────
  router.post(
    "/zkpass/verify",
    wrap(async (req, res) => {
      const { challengeId, factorId, proof } = verifyProofSchema.parse(req.body);

      const challenge = await prisma.mfaChallenge.findUnique({
        where: { id: challengeId },
      });
      if (!challenge) {
        throw new AppError("AUTH_004", 404, "Challenge not found");
      }

      // Retrieve challenge data
      const store = getStore();
      const challengeData = await store.get(
        `zkpass:challenge:${challengeId}`
      );

      if (!challengeData) {
        throw new AppError("AUTH_007", 410, "Challenge expired or not found");
      }

      const { nonce, uid, commitment: storedCommitment } = JSON.parse(challengeData);

      // Find factor
      const factor = await prisma.factor.findUnique({
        where: { id: factorId },
      });

      if (
        !factor ||
        factor.type !== FactorType.ZkPasswordless ||
        factor.userId !== challenge.userId
      ) {
        throw new AppError("FACTOR_003", 403, "Invalid factor");
      }

      const chainActive = factor.commitment
        ? await chainClient.commitmentRegistry.verify(factor.commitment)
        : null;
      if (chainActive === false) {
        throw new AppError("FACTOR_003", 403, "ZKPass factor has been revoked on-chain");
      }
      if (chainActive === null && config.isStrictBlockchainMode) {
        throw new AppError("BLOCKCHAIN_003", 503, "Chain state unavailable for ZKPass verification");
      }

      // Verify the ZK proof against the commitment registered on the factor
      const isValid = await verifyZKPassProof(proof, uid, nonce, factor.commitment ?? storedCommitment);

      if (!isValid) {
        throw new AppError("ZK_002", 401, "ZK proof verification failed");
      }

      // Clean up
      await store.del(`zkpass:challenge:${challengeId}`);

      res.json({
        status: "verified",
        uid,
        commitment: storedCommitment,
      });
    })
  );

  // ── Generate stub proof (development only) ───────
  router.post(
    "/zkpass/stub-proof",
    authGuard,
    wrap(async (req, res) => {
      if (!config.allowDevStubs || config.isStrictBlockchainMode) {
        throw new AppError("ZK_002", 403, "Stub proofs are disabled outside development");
      }

      const uid = req.body.uid || "dev-user";

      // Find the user's ZKPass factor
      const factor = await prisma.factor.findFirst({
        where: {
          userId: req.user!.userId,
          type: FactorType.ZkPasswordless,
          status: FactorStatus.Active,
        },
      });

      if (!factor || !factor.commitment) {
        throw new AppError("FACTOR_001", 404, "ZKPass factor not found. Enroll first.");
      }

      const nonce = generateNonce();
      const proof = generateStubProof(uid, nonce);

      res.json({
        proof,
        nonce,
        uid,
      });
    })
  );

  return router;
}
