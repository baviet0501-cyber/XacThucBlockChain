import { expect, test } from "@playwright/test";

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
