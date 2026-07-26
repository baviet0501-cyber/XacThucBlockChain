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

test("opens a server-sampled leaf of an expired epoch from the stored secret", async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const modulePath = "/src/zkp/zkauth.ts";
    const { createZkAuthEpoch, proveZkAuthSampledLeaf } = await import(modulePath);
    const secret = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const baseStep = 1000;
    const nonce = "424242";
    const epoch = await createZkAuthEpoch(secret, baseStep, 0);

    // The server may name any leaf of the enrolled window. The browser must be
    // able to reopen it from the stored secret alone, long after those codes
    // stopped being current — that is what proves possession of the epoch a
    // rotation is retiring.
    const sampledStep = baseStep + 137;
    const opened = await proveZkAuthSampledLeaf(
      epoch.treeJson, secret, sampledStep, epoch.merkleRoot, nonce
    );
    const outsideEpoch = await proveZkAuthSampledLeaf(
      epoch.treeJson, secret, baseStep + 999, epoch.merkleRoot, nonce
    );

    return {
      timestep: opened?.timestep ?? null,
      signals: opened?.proof.pub_signals ?? null,
      root: epoch.merkleRoot,
      refusedOutsideEpoch: outsideEpoch === null,
    };
  });

  expect(result.timestep).toBe(1137);
  expect(result.signals?.[1]).toBe(result.root);
  expect(result.signals?.[2]).toBe("1137");
  expect(result.signals?.[3]).toBe("424242");
  expect(result.refusedOutsideEpoch).toBe(true);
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
