import { expect, test } from "@playwright/test";
import nacl from "tweetnacl";

const BN254_FIELD = BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");
const ADDRESS = "0x1234567890abcdef1234567890abcdef12345678";
const BASE_STEP = 123456;

test.beforeEach(async ({ page }) => {
  await page.route("**/v1/**", (route) => route.fulfill({
    status: 401,
    contentType: "application/json",
    body: "{}",
  }));
});

const leaves = Array.from({ length: 256 }, (_, index) => String(index + 1));
const layers: string[][] = [leaves];
for (let length = 128; length >= 1; length /= 2) {
  layers.push(Array.from({ length }, () => length === 1 ? "99" : "1"));
}
const tree = { root: "99", leaves, layers, depth: 8, baseStep: BASE_STEP };

const bundle = {
  version: 1 as const,
  walletAddress: ADDRESS,
  zkPassSecret: "42",
  zkAuth: {
    treeJson: JSON.stringify(tree),
    root: "99",
    baseStep: BASE_STEP,
  },
};

test("connects MetaMask and switches to chain 300", async ({ page }) => {
  await page.goto("/");

  const result = await page.evaluate(async ({ address }) => {
    const modulePath = "/src/wallet/metamask.ts";
    const { connectMetaMask } = await import(modulePath);
    const calls: Array<{ method: string; params?: unknown }> = [];
    let chainId = "0x1";
    const provider = {
      async request(args: { method: string; params?: unknown }) {
        calls.push(args);
        if (args.method === "eth_requestAccounts" || args.method === "eth_accounts") return [address];
        if (args.method === "eth_chainId") return chainId;
        if (args.method === "wallet_switchEthereumChain") {
          chainId = "0x12c";
          return null;
        }
        throw new Error(`unexpected method: ${args.method}`);
      },
    };

    return { session: await connectMetaMask(provider), calls };
  }, { address: ADDRESS });

  expect(result.session).toEqual({ account: ADDRESS, chainId: 300 });
  expect(result.calls).toContainEqual({
    method: "wallet_switchEthereumChain",
    params: [{ chainId: "0x12c" }],
  });
});

test("signs a human-readable chain-300 SIWE message with personal_sign", async ({ page }) => {
  await page.goto("/");

  const result = await page.evaluate(async ({ address }) => {
    const modulePath = "/src/wallet/metamask.ts";
    const { createSiweMessage, signSiweMessage } = await import(modulePath);
    let signedParams: unknown;
    const provider = {
      async request(args: { method: string; params?: unknown }) {
        if (args.method === "eth_accounts") return [address];
        if (args.method === "eth_chainId") return "0x12c";
        if (args.method === "personal_sign") {
          signedParams = args.params;
          return "0xsigned";
        }
        throw new Error(`unexpected method: ${args.method}`);
      },
    };
    const message = createSiweMessage({
      domain: "mfa.example",
      uri: "https://mfa.example/login",
      walletAddress: address,
      nonce: "abcdefgh",
      issuedAt: "2026-07-10T00:00:00.000Z",
    });
    const signature = await signSiweMessage(provider, address, message);
    return { message, signature, signedParams };
  }, { address: ADDRESS });

  expect(result.message).toContain("mfa.example wants you to sign in with your Ethereum account:");
  expect(result.message).toContain(`\n${ADDRESS}\n`);
  expect(result.message).toContain("Chain ID: 300");
  expect(result.message).toContain("Nonce: abcdefgh");
  expect(result.signature).toBe("0xsigned");
  expect(result.signedParams).toEqual([result.message, ADDRESS]);
});

test("rejects signing when the active account or chain does not match", async ({ page }) => {
  await page.goto("/");

  const errors = await page.evaluate(async ({ address }) => {
    const modulePath = "/src/wallet/metamask.ts";
    const { signSiweMessage } = await import(modulePath);
    const run = async (accounts: string[], chainId: string) => {
      const provider = {
        async request({ method }: { method: string }) {
          if (method === "eth_accounts") return accounts;
          if (method === "eth_chainId") return chainId;
          if (method === "personal_sign") return "must-not-sign";
          throw new Error(`unexpected method: ${method}`);
        },
      };
      try {
        await signSiweMessage(provider, address, "message");
        return "resolved";
      } catch (error) {
        return error instanceof Error ? error.message : String(error);
      }
    };
    return {
      account: await run(["0x0000000000000000000000000000000000000001"], "0x12c"),
      chain: await run([address], "0x1"),
    };
  }, { address: ADDRESS });

  expect(errors.account).toMatch(/account/i);
  expect(errors.chain).toMatch(/chain 300/i);
});

test("detects account and chain changes and can unsubscribe", async ({ page }) => {
  await page.goto("/");

  const events = await page.evaluate(async ({ address }) => {
    const modulePath = "/src/wallet/metamask.ts";
    const { observeMetaMask } = await import(modulePath);
    const listeners = new Map<string, (...args: unknown[]) => void>();
    const detected: unknown[] = [];
    const provider = {
      request: async () => null,
      on(event: string, listener: (...args: unknown[]) => void) {
        listeners.set(event, listener);
      },
      removeListener(event: string, listener: (...args: unknown[]) => void) {
        if (listeners.get(event) === listener) listeners.delete(event);
      },
    };
    const unsubscribe = observeMetaMask(provider, (change: unknown) => detected.push(change));
    listeners.get("accountsChanged")?.([address]);
    listeners.get("chainChanged")?.("0x1");
    unsubscribe();
    return { detected, remainingListeners: listeners.size };
  }, { address: ADDRESS });

  expect(events.detected).toEqual([
    { type: "accountsChanged", accounts: [ADDRESS] },
    { type: "chainChanged", chainId: 1, supported: false },
  ]);
  expect(events.remainingListeners).toBe(0);
});

test("encrypts a validated bundle in MetaMask x25519-xsalsa20-poly1305 format", async ({ page }) => {
  const keyPair = nacl.box.keyPair();
  const publicKey = Buffer.from(keyPair.publicKey).toString("base64");
  await page.goto("/");

  const encrypted = await page.evaluate(async ({ publicKey, bundle }) => {
    const modulePath = "/src/wallet/credentialBundle.ts";
    const { encryptCredentialBundle } = await import(modulePath);
    return encryptCredentialBundle(publicKey, bundle);
  }, { publicKey, bundle });

  const envelope = JSON.parse(encrypted) as {
    version: string;
    nonce: string;
    ephemPublicKey: string;
    ciphertext: string;
  };
  expect(envelope.version).toBe("x25519-xsalsa20-poly1305");
  const plaintext = nacl.box.open(
    Buffer.from(envelope.ciphertext, "base64"),
    Buffer.from(envelope.nonce, "base64"),
    Buffer.from(envelope.ephemPublicKey, "base64"),
    keyPair.secretKey
  );
  expect(plaintext).not.toBeNull();
  expect(JSON.parse(new TextDecoder().decode(plaintext!))).toEqual(bundle);
});

test("gets the encryption key and decrypts only through eth_decrypt", async ({ page }) => {
  await page.goto("/");

  const result = await page.evaluate(async ({ address, bundle }) => {
    const modulePath = "/src/wallet/credentialBundle.ts";
    const { getEncryptionPublicKey, decryptCredentialBundle } = await import(modulePath);
    const calls: Array<{ method: string; params?: unknown }> = [];
    const provider = {
      async request(args: { method: string; params?: unknown }) {
        calls.push(args);
        if (args.method === "eth_getEncryptionPublicKey") return btoa("x".repeat(32));
        if (args.method === "eth_decrypt") return JSON.stringify(bundle);
        throw new Error(`unexpected method: ${args.method}`);
      },
    };
    const publicKey = await getEncryptionPublicKey(provider, address);
    const decrypted = await decryptCredentialBundle(provider, address, "{\"encrypted\":true}");
    return { publicKey, decrypted, calls };
  }, { address: ADDRESS, bundle });

  expect(result.publicKey).toBe(Buffer.from("x".repeat(32)).toString("base64"));
  expect(result.decrypted).toEqual(bundle);
  expect(result.calls).toContainEqual({ method: "eth_getEncryptionPublicKey", params: [ADDRESS] });
  expect(result.calls).toContainEqual({ method: "eth_decrypt", params: ["{\"encrypted\":true}", ADDRESS] });
});

test("rejects malformed decryption results and bundles containing a TOTP generator secret", async ({ page }) => {
  await page.goto("/");

  const errors = await page.evaluate(async ({ address, bundle }) => {
    const modulePath = "/src/wallet/credentialBundle.ts";
    const { decryptCredentialBundle, parseCredentialBundle } = await import(modulePath);
    const provider = {
      request: async () => "not json",
    };
    const wrongWalletProvider = {
      request: async () => JSON.stringify({
        ...bundle,
        walletAddress: "0x0000000000000000000000000000000000000001",
      }),
    };
    const withTotpSecret = { ...bundle, zkAuth: { ...bundle.zkAuth, totpSecret: "NEVER-STORE" } };
    const capture = (fn: () => unknown | Promise<unknown>) => Promise.resolve()
      .then(fn)
      .then(() => "resolved", (error) => error instanceof Error ? error.message : String(error));
    return {
      malformed: await capture(() => decryptCredentialBundle(provider, address, "encrypted")),
      wrongWallet: await capture(() => decryptCredentialBundle(wrongWalletProvider, address, "encrypted")),
      secret: await capture(() => parseCredentialBundle(JSON.stringify(withTotpSecret))),
    };
  }, { address: ADDRESS, bundle });

  expect(errors.malformed).toMatch(/credential bundle/i);
  expect(errors.wrongWallet).toMatch(/wallet/i);
  expect(errors.secret).toMatch(/credential bundle/i);
});

test("strictly validates the embedded depth-8 zkAuth tree schema", async ({ page }) => {
  await page.goto("/");

  const errors = await page.evaluate(async ({ bundle, fieldModulus }) => {
    const modulePath = "/src/wallet/credentialBundle.ts";
    const { parseCredentialBundle } = await import(modulePath);
    const tree = JSON.parse(bundle.zkAuth.treeJson) as Record<string, unknown>;
    const capture = (changedTree: Record<string, unknown>, baseStep = bundle.zkAuth.baseStep) => {
      try {
        parseCredentialBundle(JSON.stringify({
          ...bundle,
          zkAuth: { ...bundle.zkAuth, baseStep, treeJson: JSON.stringify(changedTree) },
        }));
        return "resolved";
      } catch (error) {
        return error instanceof Error ? error.message : String(error);
      }
    };
    const { depth: _depth, ...withoutDepth } = tree;
    const shortLeaves = (tree.leaves as string[]).slice(0, 255);
    const shortLayers = (tree.layers as string[][]).slice(0, 8);
    const invalidFieldLayers = (tree.layers as string[][]).map((layer) => [...layer]);
    invalidFieldLayers[0][0] = fieldModulus;
    const wrongFinalRootLayers = (tree.layers as string[][]).map((layer) => [...layer]);
    wrongFinalRootLayers[8][0] = "100";

    return {
      embeddedSecret: capture({ ...tree, totpSecret: "NEVER-STORE" }),
      missingDepth: capture(withoutDepth),
      shortLeaves: capture({ ...tree, leaves: shortLeaves }),
      shortLayers: capture({ ...tree, layers: shortLayers }),
      invalidField: capture({ ...tree, layers: invalidFieldLayers }),
      finalRootMismatch: capture({ ...tree, layers: wrongFinalRootLayers }),
      baseStepMismatch: capture(tree, bundle.zkAuth.baseStep + 1),
    };
  }, { bundle, fieldModulus: BN254_FIELD.toString() });

  for (const result of Object.values(errors)) {
    expect(result).toMatch(/credential bundle/i);
  }
});

test("generates nonzero unbiased-domain BN254 field secrets", async ({ page }) => {
  await page.goto("/");

  const secrets = await page.evaluate(async () => {
    const modulePath = "/src/wallet/zkSecret.ts";
    const { generateZkSecret } = await import(modulePath);
    return Array.from({ length: 64 }, () => generateZkSecret());
  });

  expect(new Set(secrets).size).toBeGreaterThan(1);
  for (const secret of secrets) {
    expect(secret).toMatch(/^[1-9][0-9]*$/);
    expect(BigInt(secret)).toBeGreaterThan(0n);
    expect(BigInt(secret)).toBeLessThan(BN254_FIELD);
  }
});

test("retries deterministic zero and out-of-field random candidates", async ({ page }) => {
  await page.goto("/");

  const result = await page.evaluate(async () => {
    const modulePath = "/src/wallet/zkSecret.ts";
    const { BN254_FIELD_MODULUS, generateZkSecret } = await import(modulePath);
    const candidates = [0n, BN254_FIELD_MODULUS, 7n];
    let calls = 0;
    const randomSource = (bytes: Uint8Array) => {
      let candidate = candidates[calls++];
      for (let index = bytes.length - 1; index >= 0; index--) {
        bytes[index] = Number(candidate & 0xffn);
        candidate >>= 8n;
      }
      return bytes;
    };

    return { secret: generateZkSecret(randomSource), calls };
  });

  expect(result).toEqual({ secret: "7", calls: 3 });
});
