import { Router, Request, Response, NextFunction } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { getStore } from "../store.js";
import { AppError, FactorType, FactorStatus } from "@blockchain-mfa/shared";
import { createZkAuthChallenge, verifyZkAuthProof, createZkAuthEnrollment, generateStubMerkleProof } from "../zkp/zkauth.js";

const wrap =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>) =>
  (req: Request, res: Response, next: NextFunction) =>
    fn(req, res, next).catch(next);

const challengeSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
});

const verifyProofSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  token: z.string().length(6),
  merkleProof: z.object({
    leafHash: z.string(),
    branchHashes: z.array(z.string()),
    pathIndices: z.array(z.number()),
    root: z.string(),
  }),
});

export function registerZkAuthRoutes(router: Router): Router {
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
      const { challengeId, factorId, token, merkleProof } = verifyProofSchema.parse(req.body);

      const store = getStore();
      const challengeData = await store.get(`zkauth:challenge:${challengeId}`);
      if (!challengeData) {
        throw new AppError("AUTH_007", 410, "Challenge expired or not found");
      }

      const { timestep, merkleRoot } = JSON.parse(challengeData);

      const factor = await prisma.factor.findUnique({ where: { id: factorId } });
      if (!factor || factor.type !== FactorType.ZkTotp) {
        throw new AppError("FACTOR_003", 403, "Invalid factor");
      }

      // Verify Merkle proof
      const isValid = verifyZkAuthProof(merkleProof, merkleRoot, token, timestep);

      if (!isValid) {
        throw new AppError("FACTOR_006", 401, "Invalid Merkle proof or TOTP code");
      }

      await store.del(`zkauth:challenge:${challengeId}`);

      // Update last used timestep
      await prisma.factor.update({
        where: { id: factorId },
        data: { lastUsedStep: timestep },
      });

      res.json({
        status: "verified",
        merkleRoot,
        timestep,
      });
    })
  );

  // ── Generate zkAuth Enroll Data (dev helper) ─────
  router.post(
    "/zkauth/enroll-data",
    authGuard,
    wrap(async (_req, res) => {
      const enrollment = await createZkAuthEnrollment();
      res.json(enrollment);
    })
  );

  return router;
}
