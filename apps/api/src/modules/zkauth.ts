import { Router } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import { sha256Hex } from "../security.js";
import { getStore } from "../store.js";
import { AppError, ChallengeStatus, FactorType, FactorStatus, ZK_TOTP_SKEW_STEPS, isCanonicalFieldElement } from "@blockchain-mfa/shared";
import { createZkAuthChallenge } from "../zkp/zkauth.js";
import { normalizeZkAuthPublicSignals, verifyZkAuthGroth16Proof } from "../zkp/zkauth-proof.js";
import { beginMfaProofAttempt, completeMfaChallenge } from "./mfa-completion.js";
import { burnLoginWalletProof, verifyLoginWalletProof } from "./mfa-wallet.js";
import {
  applyZkAuthRotation,
  createZkAuthRotationChallenge,
  currentZkAuthTimestep,
  isZkAuthExpired,
} from "./zkauth-rotation.js";

/**
 * How long a successfully used (factor, root, timestep) triple stays blocked.
 * Comfortably beyond the accepted skew window; upstream zkAuth enforces
 * monotonic timesteps on-chain — this store key is the off-chain answer.
 */
const USED_CODE_TTL_MS = 10 * 60_000;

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
}).strict();

const encryptedEnvelopeSchema = z.object({
  ciphertext: z.string().min(1),
  scheme: z.literal("x25519-xsalsa20-poly1305"),
  version: z.literal(1),
}).strict();

const rotateAndVerifySchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  rotationChallengeId: z.string().uuid(),
  newRoot: z.string().refine(isCanonicalFieldElement, "newRoot must be a canonical BN254 field element"),
  newBaseStep: z.number().int().nonnegative(),
  newEpoch: z.number().int().nonnegative(),
  timestep: z.number().int().nonnegative(),
  proof: proofSchema,
  continuityProof: proofSchema,
  credentialEnvelope: encryptedEnvelopeSchema,
}).strict();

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
      const walletProof = await verifyLoginWalletProof({
        token: walletProofToken,
        challengeId,
        userId: challenge.userId,
        walletBindingId: factor.walletBindingId,
        req,
      });

      // Refuse before spending the signature: an expired legacy factor can never
      // rotate, so burning the proof here would cost the user a fresh MetaMask
      // signature on every attempt and on every other factor they then pick.
      if (isZkAuthExpired(factor.zkAuthBaseStep) && (factor.zkAuthPayloadVersion ?? 1) !== 2) {
        throw new AppError(
          "FACTOR_010",
          409,
          "This zkAuth factor predates epoch rotation and must be reset before it can be used again"
        );
      }
      await burnLoginWalletProof(walletProof.jti);

      if (isZkAuthExpired(factor.zkAuthBaseStep)) {
        const rotation = await createZkAuthRotationChallenge({
          userId: challenge.userId,
          factorId: factor.id,
          flow: "login",
          mfaChallengeId: challengeId,
          req,
        });
        res.json(rotation);
        return;
      }

      const { nonce, timestep } = createZkAuthChallenge();
      const store = getStore();
      await store.set(
        `zkauth:challenge:${challengeId}`,
        JSON.stringify({ nonce, timestep, merkleRoot: factor.merkleRoot, factorId: factor.id }),
        5 * 60 * 1000
      );

      res.json({
        mode: "verify",
        nonce,
        timestep,
        merkleRoot: factor.merkleRoot,
        baseStep: factor.zkAuthBaseStep,
        epoch: factor.zkAuthEpoch ?? 0,
        payloadVersion: factor.zkAuthPayloadVersion ?? 1,
        credentialEnvelope: {
          ciphertext: factor.credentialEnvelope.ciphertext,
          scheme: factor.credentialEnvelope.scheme,
          version: factor.credentialEnvelope.version,
        },
        expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
        serverTime: new Date().toISOString(),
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

      const { nonce, merkleRoot, factorId: cachedFactorId } = JSON.parse(challengeData);
      if (cachedFactorId !== factorId) {
        throw new AppError("FACTOR_003", 403, "Challenge factor mismatch");
      }
      const signals = normalizeZkAuthPublicSignals(proof.pub_signals);
      if (!signals || signals.nonce !== nonce || Number(signals.timestep) !== timestep) {
        throw new AppError("FACTOR_005", 401, "zkAuth proof challenge mismatch");
      }
      // Anchored to the verifier's clock at submit time rather than the moment
      // the challenge was issued — the single-use nonce carries freshness, so
      // this window only absorbs clock skew and slow wallet prompts.
      if (Math.abs(timestep - currentZkAuthTimestep()) > ZK_TOTP_SKEW_STEPS) {
        throw new AppError("FACTOR_005", 401, "The sign-in took longer than this code window — enter the code currently showing and try again");
      }

      const factor = await prisma.factor.findUnique({ where: { id: factorId } });
      const acceptsCurrentRoot = factor?.merkleRoot === merkleRoot;
      const acceptsPreviousRoot = Boolean(
        factor &&
        factor.zkAuthPreviousRoot === merkleRoot &&
        factor.zkAuthPreviousValidUntil !== null &&
        factor.zkAuthPreviousValidUntil > new Date()
      );
      if (!factor || !factor.merkleRoot || (!acceptsCurrentRoot && !acceptsPreviousRoot)) {
        throw new AppError("FACTOR_003", 403, "This zkAuth epoch has been replaced by a newer one — start the sign-in again to use the current epoch");
      }

      // One session per (factor, root, code window): a code that already
      // completed a login cannot complete another one, even under a fresh
      // challenge. Checked before the expensive proof verification; only
      // MARKED after it succeeds, so a failed attempt does not burn the code.
      // The store has no set-if-absent primitive, so two perfectly concurrent
      // verifies could both pass — an accepted prototype limitation.
      const usedCodeKey = `zkauth:used:${factorId}:${merkleRoot}:${timestep}`;
      if (await store.get(usedCodeKey)) {
        throw new AppError("FACTOR_005", 401, "This authenticator code was already used to sign in — wait for the next code and try again");
      }

      const isValid = await verifyZkAuthGroth16Proof(proof, merkleRoot, timestep, nonce);
      if (!isValid) {
        throw new AppError("FACTOR_005", 401, "Invalid zkAuth proof");
      }
      await store.set(usedCodeKey, "1", USED_CODE_TTL_MS);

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

  router.post(
    "/zkauth/rotate-and-verify",
    wrap(async (req, res) => {
      const { challengeId, ...submission } = rotateAndVerifySchema.parse(req.body);
      const attempt = await beginMfaProofAttempt({
        challengeId,
        factorId: submission.factorId,
        factorType: FactorType.ZkTotp,
        req,
      });

      await applyZkAuthRotation({
        userId: attempt.userId,
        flow: "login",
        mfaChallengeId: challengeId,
        submission,
        req,
      });

      const completion = await completeMfaChallenge(attempt, req, res);
      await getStore().del(`zkauth:challenge:${challengeId}`);
      res.json({
        status: "authenticated",
        accessToken: completion.accessToken,
        user: completion.user,
      });
    })
  );

  return router;
}
