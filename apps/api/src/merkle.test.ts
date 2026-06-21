import { describe, it, expect } from "vitest";
import { sha256Hex } from "./security.js";
import {
  buildMerkleTree,
  generateMerkleProof,
  verifyMerkleProof,
  merkleNodeHash,
  MERKLE_TREE_DEPTH,
  MERKLE_TREE_LEAF_COUNT,
  type MerkleTreeData,
} from "./zkp/merkle.js";

describe("Merkle Tree", () => {
  it("should build a tree from leaves", () => {
    const leaves = [sha256Hex("a"), sha256Hex("b"), sha256Hex("c"), sha256Hex("d")];
    const tree = buildMerkleTree(leaves);

    expect(tree.root).toBeTruthy();
    expect(tree.leaves.length).toBe(MERKLE_TREE_LEAF_COUNT); // Padded to 256
    expect(tree.depth).toBe(MERKLE_TREE_DEPTH);
    expect(tree.layers.length).toBe(MERKLE_TREE_DEPTH + 1); // Leaves + internal + root
  });

  it("should compute consistent node hashes", () => {
    const hash1 = merkleNodeHash("abc", "def");
    const hash2 = merkleNodeHash("def", "abc"); // Should be same (sorted)
    expect(hash1).toBe(hash2);
  });

  it("should generate a valid Merkle proof", () => {
    const leaves = [];
    for (let i = 0; i < 4; i++) {
      leaves.push(sha256Hex(`leaf-${i}`));
    }
    const tree = buildMerkleTree(leaves);

    const proof = generateMerkleProof(tree, 0);
    expect(proof.leafHash).toBe(tree.leaves[0]);
    expect(proof.branchHashes.length).toBeGreaterThan(0);
    expect(proof.pathIndices.length).toBeGreaterThan(0);
    expect(proof.root).toBe(tree.root);
  });

  it("should verify a valid Merkle proof", () => {
    const leaves = [];
    for (let i = 0; i < 8; i++) {
      leaves.push(sha256Hex(`leaf-${i}`));
    }
    const tree = buildMerkleTree(leaves);

    // Generate proof for leaf at index 3
    const proof = generateMerkleProof(tree, 3);
    const valid = verifyMerkleProof(proof);
    expect(valid).toBe(true);
  });

  it("should verify proofs for all leaf positions", () => {
    const leaves = [];
    for (let i = 0; i < 256; i++) {
      leaves.push(sha256Hex(`leaf-${i}`));
    }
    const tree = buildMerkleTree(leaves);

    // Test a few positions
    for (const idx of [0, 1, 127, 128, 255]) {
      const proof = generateMerkleProof(tree, idx);
      expect(verifyMerkleProof(proof)).toBe(true);
    }
  });

  it("should reject a tampered proof", () => {
    const leaves = [];
    for (let i = 0; i < 4; i++) {
      leaves.push(sha256Hex(`leaf-${i}`));
    }
    const tree = buildMerkleTree(leaves);

    const proof = generateMerkleProof(tree, 0);
    // Tamper with the leaf hash
    proof.leafHash = sha256Hex("tampered");
    const valid = verifyMerkleProof(proof);
    expect(valid).toBe(false);
  });

  it("should reject proof with wrong root", () => {
    const leaves = [sha256Hex("a"), sha256Hex("b")];
    const tree = buildMerkleTree(leaves);
    const tree2 = buildMerkleTree([sha256Hex("x"), sha256Hex("y")]);

    const proof = generateMerkleProof(tree, 0);
    // Use wrong root
    proof.root = tree2.root;
    const valid = verifyMerkleProof(proof);
    expect(valid).toBe(false);
  });

  it("should handle empty leaves error", () => {
    expect(() => buildMerkleTree([])).toThrow("Cannot build tree from empty leaves");
  });

  it("should produce same root for same data", () => {
    const leaves1 = [sha256Hex("data1"), sha256Hex("data2")];
    const leaves2 = [sha256Hex("data1"), sha256Hex("data2")];

    const tree1 = buildMerkleTree(leaves1);
    const tree2 = buildMerkleTree(leaves2);

    expect(tree1.root).toBe(tree2.root);
  });
});
