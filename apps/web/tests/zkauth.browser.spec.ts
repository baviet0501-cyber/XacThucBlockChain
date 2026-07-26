import { expect, test } from "@playwright/test";

test("builds deterministic zkAuth epochs from the same secret", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const modulePath = "/src/zkp/zkauth.ts";
    const { createZkAuthEpoch } = await import(modulePath);
    const secret = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const first = await createZkAuthEpoch(secret, 1000, 0);
    const repeated = await createZkAuthEpoch(secret, 1000, 0);
    const next = await createZkAuthEpoch(secret, 1256, 1);
    return {
      deterministic: first.merkleRoot === repeated.merkleRoot && first.treeJson === repeated.treeJson,
      nextDiffers: first.merkleRoot !== next.merkleRoot,
      firstEpoch: first.epoch,
      nextEpoch: next.epoch,
      firstBaseStep: first.baseStep,
      nextBaseStep: next.baseStep,
    };
  });

  expect(result).toEqual({
    deterministic: true,
    nextDiffers: true,
    firstEpoch: 0,
    nextEpoch: 1,
    firstBaseStep: 1000,
    nextBaseStep: 1256,
  });
});

test("loads zkAuth Poseidon hashing through Vite in Chromium", async ({ page }) => {
  await page.goto("/");

  const result = await page.evaluate(async () => {
    const modulePath = "/src/zkp/zkauth.ts";
    const { buildMerkleTree } = await import(modulePath);
    const tree = await buildMerkleTree(["1"]);

    return {
      depth: tree.depth,
      leafCount: tree.leaves.length,
      root: tree.root,
    };
  });

  expect(result.depth).toBe(8);
  expect(result.leafCount).toBe(256);
  expect(result.root).toBe(
    "7477219268711653787825746101392282595702270981227997583593154901906560281149"
  );
});
