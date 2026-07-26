import { expect, test } from "@playwright/test";

test("encrypts and decrypts a strict wallet-bound ZKPass envelope", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const {
      decryptZkPassEnvelope,
      encryptFactorPayload,
      getEncryptionPublicKey,
    } = await import("/src/wallet/factorEnvelope.ts");
    const publicKey = btoa(String.fromCharCode(...new Uint8Array(32).fill(1)));
    const walletAddress = "0x1111111111111111111111111111111111111111";
    const payload = {
      version: 1 as const,
      factorType: "zk_passwordless" as const,
      walletAddress,
      uid: "550e8400-e29b-41d4-a716-446655440099",
      secret: "1",
      commitment: "2",
    };
    const methods: string[] = [];
    const provider = {
      request: async ({ method }: { method: string }) => {
        methods.push(method);
        if (method === "eth_getEncryptionPublicKey") return publicKey;
        if (method === "eth_decrypt") return JSON.stringify(payload);
        throw new Error(`unexpected ${method}`);
      },
    };
    const encryptionKey = await getEncryptionPublicKey(provider, walletAddress);
    const ciphertext = encryptFactorPayload(encryptionKey, payload);
    const decrypted = await decryptZkPassEnvelope(provider, walletAddress, ciphertext);
    return { methods, decrypted, envelope: JSON.parse(ciphertext) };
  });

  expect(result.methods).toEqual(["eth_getEncryptionPublicKey", "eth_decrypt"]);
  expect(result.decrypted.uid).toBe("550e8400-e29b-41d4-a716-446655440099");
  expect(Object.keys(result.envelope).sort()).toEqual(["ciphertext", "ephemPublicKey", "nonce", "version"]);
});

test("accepts strict legacy and rotatable zkAuth payloads", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const { validateZkAuthPayload, isRotatableZkAuthPayload } = await import("/src/wallet/factorEnvelope.ts");
    const walletAddress = "0x1111111111111111111111111111111111111111";
    const tree = {
      root: "1",
      leaves: Array(256).fill("0"),
      layers: Array.from({ length: 9 }, (_, index) => Array(256 >> index).fill("0")),
      depth: 8,
      baseStep: 100,
    };
    tree.layers[0] = tree.leaves;
    tree.layers[8] = [tree.root];
    const treeJson = JSON.stringify(tree);
    const legacy = validateZkAuthPayload({
      version: 1,
      factorType: "zk_totp",
      walletAddress,
      merkleRoot: "1",
      baseStep: 100,
      treeJson,
    });
    const rotatable = validateZkAuthPayload({
      version: 2,
      factorType: "zk_totp",
      walletAddress,
      merkleRoot: "1",
      baseStep: 100,
      treeJson,
      totpSecret: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
      epoch: 3,
    });
    // New envelopes omit the tree entirely; the secret regenerates it.
    const treeless = validateZkAuthPayload({
      version: 2,
      factorType: "zk_totp",
      walletAddress,
      merkleRoot: "1",
      baseStep: 100,
      totpSecret: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
      epoch: 3,
    });
    let rejectedExtraKey = false;
    try {
      validateZkAuthPayload({ ...rotatable, plaintext: "leak" });
    } catch {
      rejectedExtraKey = true;
    }
    let rejectedTreelessExtraKey = false;
    try {
      validateZkAuthPayload({ ...treeless, plaintext: "leak" });
    } catch {
      rejectedTreelessExtraKey = true;
    }
    let rejectedTreelessV1 = false;
    try {
      validateZkAuthPayload({
        version: 1,
        factorType: "zk_totp",
        walletAddress,
        merkleRoot: "1",
        baseStep: 100,
      });
    } catch {
      rejectedTreelessV1 = true;
    }
    return {
      legacyRotatable: isRotatableZkAuthPayload(legacy),
      v2Rotatable: isRotatableZkAuthPayload(rotatable),
      treelessRotatable: isRotatableZkAuthPayload(treeless),
      epoch: rotatable.version === 2 ? rotatable.epoch : -1,
      rejectedExtraKey,
      rejectedTreelessExtraKey,
      rejectedTreelessV1,
    };
  });

  expect(result).toEqual({
    legacyRotatable: false,
    v2Rotatable: true,
    treelessRotatable: true,
    epoch: 3,
    rejectedExtraKey: true,
    rejectedTreelessExtraKey: true,
    rejectedTreelessV1: true,
  });
});

test("rejects malformed factor payloads and purges legacy plaintext trees", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const { validateZkPassPayload, purgeLegacyZkAuthTrees } = await import("/src/wallet/factorEnvelope.ts");
    localStorage.setItem("blockmfa:zkauth-tree:root", "plaintext-tree");
    localStorage.setItem("keep", "value");
    let rejected = false;
    try {
      validateZkPassPayload({
        version: 1,
        factorType: "zk_passwordless",
        walletAddress: "0x1111111111111111111111111111111111111111",
        uid: "550e8400-e29b-41d4-a716-446655440099",
        secret: "1",
        commitment: "2",
        plaintext: "leak",
      });
    } catch {
      rejected = true;
    }
    purgeLegacyZkAuthTrees();
    return {
      rejected,
      legacy: localStorage.getItem("blockmfa:zkauth-tree:root"),
      keep: localStorage.getItem("keep"),
    };
  });

  expect(result).toEqual({ rejected: true, legacy: null, keep: "value" });
});
