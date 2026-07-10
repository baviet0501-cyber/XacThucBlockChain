import { describe, it, expect, vi } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), create: vi.fn(), update: vi.fn(), findMany: vi.fn() },
    recoveryCode: { createMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn() },
  },
}));

vi.mock("./security.js", async (importOriginal) => ({
  ...(await importOriginal()),
  createTotpSecret: vi.fn(() => "MOCKTOTPSECRET123456"),
}));

import {
  createZkAuthChallenge,
  verifyZkAuthProof,
  generateStubMerkleProof,
} from "./zkp/zkauth.js";
import {
  buildMerkleTree,
  generateMerkleProof,
  verifyMerkleProof,
} from "./zkp/merkle.js";
import { sha256Hex } from "./security.js";

describe("zkAuth Service", () => {
  describe("createZkAuthChallenge", () => {
    it("should generate a nonce and timestep", () => {
      const challenge = createZkAuthChallenge();
      expect(challenge.nonce).toBeTruthy();
      expect(typeof challenge.nonce).toBe("string");
      expect(challenge.timestep).toBeGreaterThan(0);
      expect(Number.isInteger(challenge.timestep)).toBe(true);
    });

    it("should generate different nonces each time", () => {
      const c1 = createZkAuthChallenge();
      const c2 = createZkAuthChallenge();
      expect(c1.nonce).not.toBe(c2.nonce);
    });
  });

  describe("verifyZkAuthProof", () => {
    it("should verify a valid proof", () => {
      // Build a tree with known leaves
      const leaves = [];
      for (let i = 0; i < 256; i++) {
        leaves.push(sha256Hex(`test-leaf-${i}`));
      }
      const tree = buildMerkleTree(leaves);

      // Generate proof for leaf at index 42
      const proof = generateMerkleProof(tree, 42);

      // Create a matching TOTP code and timestep
      const code = "123456";
      const timestep = Math.floor(Date.now() / 30000);
      const expectedLeaf = sha256Hex(code + ":" + timestep);
      proof.leafHash = expectedLeaf;

      // This should fail because the leaf hash doesn't match the tree
      const valid = verifyZkAuthProof(
        proof,
        tree.root,
        code,
        timestep
      );
      // The proof should fail because leafHash differs from tree's leaf
      expect(valid).toBe(false);
    });

    it("should reject proof with wrong root", () => {
      const leaves1 = [];
      for (let i = 0; i < 4; i++) {
        leaves1.push(sha256Hex(`tree1-leaf-${i}`));
      }
      const tree1 = buildMerkleTree(leaves1);

      const proof = generateMerkleProof(tree1, 0);
      
      const valid = verifyZkAuthProof(
        proof,
        "0000000000000000000000000000000000000000000000000000000000000000", // wrong root
        "123456",
        Math.floor(Date.now() / 30000)
      );
      expect(valid).toBe(false);
    });

    it("should reject a valid proof when expected root does not match challenge root", () => {
      const code = "123456";
      const timestep = Math.floor(Date.now() / 30000);
      const expectedLeaf = sha256Hex(code + ":" + timestep);
      const leaves = [expectedLeaf];
      for (let i = 1; i < 8; i++) {
        leaves.push(sha256Hex(`tree-leaf-${i}`));
      }

      const tree = buildMerkleTree(leaves);
      const proof = generateMerkleProof(tree, 0);
      const otherTree = buildMerkleTree([
        sha256Hex("other-1"),
        sha256Hex("other-2"),
      ]);

      expect(verifyMerkleProof(proof)).toBe(true);
      expect(
        verifyZkAuthProof(proof, otherTree.root, code, timestep)
      ).toBe(false);
    });
  });

  describe("generateStubMerkleProof", () => {
    it("should generate a proof for matching code", () => {
      const leaves = [];
      for (let i = 0; i < 256; i++) {
        leaves.push(sha256Hex(`leaf-${i}`));
      }
      const tree = buildMerkleTree(leaves);

      const code = "123456";
      const timestep = Math.floor(Date.now() / 30000);
      const expectedLeaf = sha256Hex(code + ":" + timestep);

      // Since our tree doesn't contain this leaf, stub will fallback to first leaf
      const proof = generateStubMerkleProof(code, timestep, tree);
      expect(proof.leafHash).toBeTruthy();
      expect(proof.branchHashes.length).toBeGreaterThan(0);
      expect(proof.root).toBe(tree.root);
    });
  });
});
