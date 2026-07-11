import { Router } from "express";
import { z } from "zod";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { sha256Hex } from "../security.js";
import { getStore } from "../store.js";
import { beginMfaProofAttempt, completeMfaChallenge } from "./mfa-completion.js";
import { consumeLoginWalletProof } from "./mfa-wallet.js";
import {
  AppError,
  ChallengeStatus,
  FactorType,
  FactorStatus,
} from "@blockchain-mfa/shared";
import {
  generateNonce,
  verifyZKPassProof,
  generateStubProof,
} from "../zkp/passwordless.js";

const challengeSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  walletProofToken: z.string().min(1).max(4096),
}).strict();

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
  // ── Create ZKPass Challenge ──────────────────────
  router.post(
    "/zkpass/challenge",
    wrap(async (req, res) => {
      const { challengeId, factorId, walletProofToken } = challengeSchema.parse(req.body);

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
      const ipHash = sha256Hex(req.ip ?? "unknown");
      const userAgentHash = sha256Hex(req.get("user-agent") ?? "unknown");
      if (challenge.ipHash !== ipHash || challenge.userAgentHash !== userAgentHash) {
        throw new AppError("AUTH_004", 403, "Challenge context mismatch");
      }

      // Find the ZKPass factor
      const factor = await prisma.factor.findFirst({
        where: {
          userId: challenge.userId,
          id: factorId,
          type: FactorType.ZkPasswordless,
          status: FactorStatus.Active,
        },
        include: { credentialEnvelope: true },
      });

      if (!factor || !factor.commitment || !factor.zkPassUid || !factor.credentialEnvelope) {
        throw new AppError("FACTOR_001", 404, "ZKPass factor not found");
      }
      await consumeLoginWalletProof({
        token: walletProofToken,
        challengeId,
        userId: challenge.userId,
        walletBindingId: factor.walletBindingId,
        req,
      });

      const canonicalUid = factor.zkPassUid;

      // Generate a fresh nonce
      const nonce = generateNonce();

      // Store nonce in challenge metadata
      const store = getStore();
      await store.set(
        `zkpass:challenge:${challengeId}`,
        JSON.stringify({ nonce, uid: canonicalUid, commitment: factor.commitment, factorId: factor.id }),
        5 * 60 * 1000 // 5 minutes
      );

      res.json({
        nonce,
        uid: canonicalUid,
        commitment: factor.commitment,
        credentialEnvelope: {
          ciphertext: factor.credentialEnvelope.ciphertext,
          scheme: factor.credentialEnvelope.scheme,
          version: factor.credentialEnvelope.version,
        },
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

      const attempt = await beginMfaProofAttempt({
        challengeId,
        factorId,
        factorType: FactorType.ZkPasswordless,
        req,
      });

      // Retrieve challenge data
      const store = getStore();
      const challengeData = await store.get(
        `zkpass:challenge:${challengeId}`
      );

      if (!challengeData) {
        throw new AppError("AUTH_007", 410, "Challenge expired or not found");
      }

      const { nonce, uid, commitment: storedCommitment, factorId: cachedFactorId } = JSON.parse(challengeData);
      if (cachedFactorId !== factorId) {
        throw new AppError("FACTOR_003", 403, "Challenge factor mismatch");
      }

      const factor = await prisma.factor.findUnique({
        where: { id: factorId },
      });
      if (!factor?.commitment) throw new AppError("FACTOR_003", 403, "Invalid factor");

      // Verify the ZK proof against the commitment registered on the factor
      const isValid = await verifyZKPassProof(proof, uid, nonce, factor.commitment ?? storedCommitment);

      if (!isValid) {
        throw new AppError("ZK_002", 401, "ZK proof verification failed");
      }

      const completion = await completeMfaChallenge(attempt, req, res);
      await store.del(`zkpass:challenge:${challengeId}`);

      res.json({
        status: "authenticated",
        accessToken: completion.accessToken,
        user: completion.user,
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
