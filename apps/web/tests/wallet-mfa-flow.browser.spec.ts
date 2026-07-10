import { expect, test } from "@playwright/test";

const ADDRESS = "0x1234567890abcdef1234567890abcdef12345678";

test.beforeEach(async ({ page }) => {
  await page.route("**/v1/auth/refresh", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ accessToken: "test-access" }),
  }));
  await page.route("**/v1/auth/me", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      user: {
        id: "user-1",
        email: "user@example.test",
        displayName: "Test User",
        roles: ["member"],
        mfaEnabled: true,
        createdAt: "2026-07-10T00:00:00.000Z",
        lastLoginAt: null,
      },
      factors: [],
      activeSessions: 1,
    }),
  }));
  await page.route("**/v1/health", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ status: "ok" }),
  }));
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ factors: [], mfaRequired: false }),
  }));
});

test("wallet MFA API client uses the ordered enrollment and login endpoints", async ({ page }) => {
  const calls: Array<{ path: string; body: unknown }> = [];
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    calls.push({ path, body: request.postDataJSON() });
    const responses: Record<string, unknown> = {
      "/v1/wallet/challenges": { challengeId: "challenge", address: ADDRESS, purpose: "bind", message: "SIWE", expiresAt: "soon" },
      "/v1/wallet/challenges/verify": { walletProofToken: "proof-token", purpose: "bind", address: ADDRESS },
      "/v1/factors/wallet-mfa/enroll/challenge": { enrollmentId: "enrollment", userId: "user-1", address: ADDRESS, uid: "user@example.test", zkpassNonce: "11", zkauthNonce: "12" },
      "/v1/factors/wallet-mfa/enroll/prepare": { enrollmentId: "binding", walletAddress: ADDRESS, chainId: 300, requiresTransactions: false, commitment: "1", uidHash: `0x${"11".repeat(32)}`, merkleRoot: "2" },
      "/v1/factors/wallet-mfa/enroll/complete": { status: "active", recoveryCodes: Array.from({ length: 8 }, (_, i) => `code-${i}`) },
      "/v1/auth/wallet/start": { flowId: "flow", encryptedBundle: "cipher", scheme: "x25519-xsalsa20-poly1305", version: 1, zkpass: { uid: "user@example.test", nonce: "21", commitment: "1" }, zkauth: { nonce: "22", merkleRoot: "2", timestep: 3 } },
      "/v1/auth/wallet/verify-zkpass": { status: "requires_zkauth", timestep: 3, nonce: "22", merkleRoot: "2" },
      "/v1/auth/wallet/verify-zkauth": { accessToken: "access", user: { id: "user-1" } },
    };
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(responses[path]) });
  });
  await page.goto("/login");

  const result = await page.evaluate(async ({ address }) => {
    const modulePath = "/src/api.ts";
    const { walletMfaApi } = await import(modulePath);
    const proof = { pi_a: ["0", "0"], pi_b: [["0", "0"], ["0", "0"]], pi_c: ["0", "0"], pub_signals: ["1", "2"] };
    const challenge = await walletMfaApi.createChallenge({ address, purpose: "bind" });
    const verified = await walletMfaApi.verifyChallenge({ challengeId: challenge.challengeId, address, signature: `0x${"ab".repeat(65)}` });
    const enrollment = await walletMfaApi.enrollChallenge({ walletProofToken: verified.walletProofToken });
    const prepared = await walletMfaApi.prepare({
      enrollmentId: enrollment.enrollmentId,
      walletProofToken: verified.walletProofToken,
      ciphertext: "cipher",
      commitment: "1",
      merkleRoot: "2",
      baseStep: 3,
      zkauthTimestep: 4,
      zkpassProof: proof,
      zkauthProof: proof,
      zkpassCircuitVersion: "v1.0.0",
      zkauthCircuitVersion: "v1.0.0",
    });
    const completed = await walletMfaApi.complete({ enrollmentId: prepared.enrollmentId });
    const flow = await walletMfaApi.start({ walletProofToken: "login-proof" });
    await walletMfaApi.verifyZkpass({ flowId: flow.flowId, proof });
    await walletMfaApi.verifyZkauth({ flowId: flow.flowId, proof });
    return completed.recoveryCodes.length;
  }, { address: ADDRESS });

  expect(result).toBe(8);
  expect(calls.map((call) => call.path).filter((path) => path !== "/v1/auth/refresh")).toEqual([
    "/v1/wallet/challenges",
    "/v1/wallet/challenges/verify",
    "/v1/factors/wallet-mfa/enroll/challenge",
    "/v1/factors/wallet-mfa/enroll/prepare",
    "/v1/factors/wallet-mfa/enroll/complete",
    "/v1/auth/wallet/start",
    "/v1/auth/wallet/verify-zkpass",
    "/v1/auth/wallet/verify-zkauth",
  ]);
});

test("legacy ZK enrollment routes redirect to the unified wallet wizard", async ({ page }) => {
  for (const legacyPath of ["/enroll/totp", "/enroll/zkpass", "/enroll/zkauth", "/zkpass"]) {
    await page.goto(legacyPath);
    await expect(page).toHaveURL(/\/enroll\/wallet-mfa$/);
    await expect(page.getByRole("heading", { name: /wallet-bound mfa/i })).toBeVisible();
  }
});

test("submits and confirms both registry transactions only when required", async ({ page }) => {
  await page.goto("/login");

  const result = await page.evaluate(async ({ address }) => {
    const modulePath = "/src/wallet/mfaFlow.ts";
    const { registerWalletFactors } = await import(modulePath);
    const calls: Array<{ method: string; params?: unknown }> = [];
    const hashes = [`0x${"aa".repeat(32)}`, `0x${"bb".repeat(32)}`];
    const provider = {
      async request(args: { method: string; params?: unknown }) {
        calls.push(args);
        if (args.method === "eth_chainId") return "0x12c";
        if (args.method === "eth_sendTransaction") return hashes.shift();
        if (args.method === "eth_getTransactionReceipt") {
          const hash = (args.params as [string])[0];
          return {
            blockHash: `0x${"11".repeat(32)}`,
            blockNumber: "0x1",
            contractAddress: null,
            cumulativeGasUsed: "0x5208",
            effectiveGasPrice: "0x1",
            from: address,
            gasUsed: "0x5208",
            logs: [],
            logsBloom: `0x${"00".repeat(256)}`,
            status: "0x1",
            to: "0x0000000000000000000000000000000000000001",
            transactionHash: hash,
            transactionIndex: "0x0",
            type: "0x0",
          };
        }
        throw new Error(`unexpected method: ${args.method}`);
      },
    };
    const skipped = await registerWalletFactors(provider, address, {
      requiresTransactions: false,
      commitment: "1",
      uidHash: `0x${"22".repeat(32)}`,
      merkleRoot: "2",
    });
    const sent = await registerWalletFactors(provider, address, {
      requiresTransactions: true,
      commitment: "1",
      uidHash: `0x${"22".repeat(32)}`,
      merkleRoot: "2",
      commitmentRegistryAddress: "0x0000000000000000000000000000000000000001",
      merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
    });
    return { skipped, sent, calls };
  }, { address: ADDRESS });

  expect(result.skipped).toEqual({});
  expect(result.sent).toEqual({
    commitmentTxHash: `0x${"aa".repeat(32)}`,
    rootTxHash: `0x${"bb".repeat(32)}`,
  });
  expect(result.calls.filter((call) => call.method === "eth_sendTransaction")).toHaveLength(2);
  expect(result.calls.map((call) => call.method)).toEqual([
    "eth_chainId",
    "eth_sendTransaction",
    "eth_getTransactionReceipt",
    "eth_chainId",
    "eth_sendTransaction",
    "eth_getTransactionReceipt",
  ]);
});

test("preserves the first transaction hash when its receipt times out", async ({ page }) => {
  await page.goto("/login");

  const result = await page.evaluate(async ({ address }) => {
    const { registerWalletFactors, WalletFactorRegistrationError } = await import("/src/wallet/mfaFlow.ts");
    const commitmentHash = `0x${"aa".repeat(32)}`;
    const rootHash = `0x${"bb".repeat(32)}`;
    let sends = 0;
    let commitmentMined = false;
    const progress: Array<Record<string, string>> = [];
    const provider = {
      async request(args: { method: string; params?: unknown }) {
        if (args.method === "eth_chainId") return "0x12c";
        if (args.method === "eth_sendTransaction") { sends++; return sends === 1 ? commitmentHash : rootHash; }
        if (args.method === "eth_getTransactionReceipt") {
          const hash = (args.params as [string])[0];
          if (hash === commitmentHash && !commitmentMined) return null;
          return { status: "0x1" };
        }
        throw new Error(`unexpected method: ${args.method}`);
      },
    };
    try {
      await registerWalletFactors(provider, address, {
        requiresTransactions: true,
        commitment: "1",
        uidHash: `0x${"22".repeat(32)}`,
        merkleRoot: "2",
        commitmentRegistryAddress: "0x0000000000000000000000000000000000000001",
        merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
      }, { receiptAttempts: 1, receiptPollMs: 0, onProgress: (hashes) => progress.push({ ...hashes }) });
      return { kind: "resolved", sends, progress };
    } catch (error) {
      if (!(error instanceof WalletFactorRegistrationError)) throw error;
      commitmentMined = true;
      const retried = await registerWalletFactors(provider, address, {
        requiresTransactions: true,
        commitment: "1",
        uidHash: `0x${"22".repeat(32)}`,
        merkleRoot: "2",
        commitmentRegistryAddress: "0x0000000000000000000000000000000000000001",
        merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
      }, { txHashes: error.txHashes, receiptAttempts: 1, receiptPollMs: 0 });
      return {
        kind: "registration",
        hashes: error.txHashes,
        retried,
        sends,
        progress,
      };
    }
  }, { address: ADDRESS });

  expect(result).toEqual({
    kind: "registration",
    hashes: { commitmentTxHash: `0x${"aa".repeat(32)}` },
    retried: {
      commitmentTxHash: `0x${"aa".repeat(32)}`,
      rootTxHash: `0x${"bb".repeat(32)}`,
    },
    sends: 2,
    progress: [{ commitmentTxHash: `0x${"aa".repeat(32)}` }],
  });
});

test("retries only a reverted second transaction and never duplicates the successful first", async ({ page }) => {
  await page.goto("/login");

  const result = await page.evaluate(async ({ address }) => {
    const { registerWalletFactors, WalletFactorRegistrationError } = await import("/src/wallet/mfaFlow.ts");
    const commitmentHash = `0x${"aa".repeat(32)}`;
    const failedRootHash = `0x${"bb".repeat(32)}`;
    const retriedRootHash = `0x${"cc".repeat(32)}`;
    const sent = [commitmentHash, failedRootHash, retriedRootHash];
    const sendCalls: string[] = [];
    const provider = {
      async request(args: { method: string; params?: unknown }) {
        if (args.method === "eth_chainId") return "0x12c";
        if (args.method === "eth_sendTransaction") {
          const hash = sent.shift()!;
          sendCalls.push(hash);
          return hash;
        }
        if (args.method === "eth_getTransactionReceipt") {
          const hash = (args.params as [string])[0];
          return { status: hash === failedRootHash ? "0x0" : "0x1" };
        }
        throw new Error(`unexpected method: ${args.method}`);
      },
    };
    const prepared = {
      requiresTransactions: true,
      commitment: "1",
      uidHash: `0x${"22".repeat(32)}`,
      merkleRoot: "2",
      commitmentRegistryAddress: "0x0000000000000000000000000000000000000001",
      merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
    };
    let firstHashes = {};
    try {
      await registerWalletFactors(provider, address, prepared, { onProgress: (hashes) => { firstHashes = { ...hashes }; } });
    } catch (error) {
      if (!(error instanceof WalletFactorRegistrationError)) throw error;
      firstHashes = error.txHashes;
    }
    const completed = await registerWalletFactors(provider, address, prepared, { txHashes: firstHashes });
    return { sendCalls, firstHashes, completed };
  }, { address: ADDRESS });

  expect(result.sendCalls).toEqual([
    `0x${"aa".repeat(32)}`,
    `0x${"bb".repeat(32)}`,
    `0x${"cc".repeat(32)}`,
  ]);
  expect(result.firstHashes).toEqual({
    commitmentTxHash: `0x${"aa".repeat(32)}`,
    rootTxHash: `0x${"bb".repeat(32)}`,
  });
  expect(result.completed).toEqual({
    commitmentTxHash: `0x${"aa".repeat(32)}`,
    rootTxHash: `0x${"cc".repeat(32)}`,
  });
});

test("wallet operation generation aborts on provider events and fresh RPC mismatch", async ({ page }) => {
  await page.goto("/login");

  const result = await page.evaluate(async ({ address }) => {
    const modulePath = "/src/wallet/mfaFlow.ts";
    const { createWalletOperation } = await import(modulePath);
    const listeners = new Map<string, (...args: unknown[]) => void>();
    let account = address;
    let chainId = "0x12c";
    const provider = {
      async request({ method }: { method: string }) {
        if (method === "eth_accounts") return [account];
        if (method === "eth_chainId") return chainId;
        throw new Error(`unexpected method: ${method}`);
      },
      on: (event: string, listener: (...args: unknown[]) => void) => listeners.set(event, listener),
      removeListener: (event: string) => listeners.delete(event),
    };
    const operation = createWalletOperation(provider, address);
    await operation.checkpoint();
    listeners.get("accountsChanged")?.([address]);
    let eventError = "resolved";
    try { await operation.checkpoint(); } catch (error) { eventError = (error as Error).message; }
    operation.dispose();

    const mismatchOperation = createWalletOperation(provider, address);
    account = "0x0000000000000000000000000000000000000001";
    chainId = "0x1";
    let mismatchError = "resolved";
    try { await mismatchOperation.checkpoint(); } catch (error) { mismatchError = (error as Error).message; }
    mismatchOperation.dispose();
    account = address;
    chainId = "0x12c";
    const malformedOperation = createWalletOperation(provider, address);
    listeners.get("chainChanged")?.("not-hex");
    let malformedError = "resolved";
    try { await malformedOperation.checkpoint(); } catch (error) { malformedError = (error as Error).message; }
    malformedOperation.dispose();
    return { eventError, mismatchError, malformedError, remaining: listeners.size };
  }, { address: ADDRESS });

  expect(result.eventError).toMatch(/aborted/i);
  expect(result.mismatchError).toMatch(/account|chain/i);
  expect(result.malformedError).toMatch(/malformed|aborted/i);
  expect(result.remaining).toBe(0);
});
