import { expect, test } from "@playwright/test";

const ADDRESS = "0x1234567890abcdef1234567890abcdef12345678";

async function installApi(page: import("@playwright/test").Page, calls: string[]) {
  await page.route("**/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    calls.push(path);
    const responses: Record<string, unknown> = {
      "/v1/auth/refresh": {},
      "/v1/auth/login": {
        status: "requires_mfa",
        challengeId: "11111111-1111-4111-8111-111111111111",
        factors: [{ id: "factor-1", type: "zk_passwordless", status: "active" }],
        expiresAt: "2026-07-10T01:00:00.000Z",
      },
      "/v1/factors/wallet-mfa/enroll/challenge": {
        enrollmentId: "22222222-2222-4222-8222-222222222222",
        userId: "user-1",
        address: ADDRESS,
        uid: "user@example.test",
        zkpassNonce: "11",
        zkauthNonce: "12",
      },
      "/v1/factors/wallet-mfa/enroll/prepare": {
        enrollmentId: "binding-1",
        walletAddress: ADDRESS,
        chainId: 300,
        requiresTransactions: false,
        commitment: "1",
        uidHash: `0x${"11".repeat(32)}`,
        merkleRoot: "2",
      },
      "/v1/factors/wallet-mfa/enroll/complete": {
        status: "active",
        recoveryCodes: Array.from({ length: 8 }, (_, index) => `recovery-${index}`),
      },
      "/v1/auth/wallet/start": {
        flowId: "33333333-3333-4333-8333-333333333333",
        encryptedBundle: "cipher",
        scheme: "x25519-xsalsa20-poly1305",
        version: 1,
        zkpass: { uid: "user@example.test", nonce: "21", commitment: "1" },
        zkauth: { nonce: "22", merkleRoot: "2", timestep: 3 },
      },
      "/v1/auth/wallet/verify-zkpass": { status: "requires_zkauth", timestep: 5, nonce: "refreshed-22", merkleRoot: "2" },
      "/v1/auth/wallet/verify-zkauth": {
        accessToken: "access",
        user: { id: "user-1", email: "user@example.test", displayName: "User", roles: ["member"] },
      },
    };
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(responses[path] ?? {}) });
  });
}

async function enterOtp(page: import("@playwright/test").Page) {
  const inputs = page.locator('input[inputmode="numeric"]');
  await expect(inputs).toHaveCount(6);
  for (let index = 0; index < 6; index++) await inputs.nth(index).fill(String(index + 1));
}

test("mounted enrollment wizard sequences QR, proofs/encryption, prepare, and completion", async ({ page }) => {
  const apiCalls: string[] = [];
  await installApi(page, apiCalls);
  await page.goto("/");
  await page.evaluate(async () => {
    const harness = await import("/tests/wallet-mfa-harness.tsx");
    harness.mountEnrollment(false);
  });

  await page.getByRole("button", { name: /connect metamask/i }).click();
  await expect(page.getByAltText(/google authenticator qr/i)).toBeVisible();
  await page.locator('input[inputmode="numeric"]').fill("123456");
  await page.getByRole("button", { name: /create proofs/i }).click();
  await expect(page.getByText(/recovery-7/)).toBeVisible();

  const harness = await page.evaluate(() => window.__walletHarness!);
  expect(harness.calls).toEqual(["authorize-bind", "artifacts", "proofs-encrypt", "transactions"]);
  expect(apiCalls.filter((path) => path.includes("wallet-mfa"))).toEqual([
    "/v1/factors/wallet-mfa/enroll/challenge",
    "/v1/factors/wallet-mfa/enroll/prepare",
    "/v1/factors/wallet-mfa/enroll/complete",
  ]);
});

test("account change during enrollment prevents prepare and completion", async ({ page }) => {
  const apiCalls: string[] = [];
  await installApi(page, apiCalls);
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountEnrollment(true));
  await page.getByRole("button", { name: /connect metamask/i }).click();
  await page.locator('input[inputmode="numeric"]').fill("123456");
  await page.getByRole("button", { name: /create proofs/i }).click();
  await expect(page.getByRole("alert")).toContainText(/aborted|disposed/i);
  expect(apiCalls).not.toContain("/v1/factors/wallet-mfa/enroll/prepare");
  expect(apiCalls).not.toContain("/v1/factors/wallet-mfa/enroll/complete");
});

test("mounted login supports direct and password-context ordered wallet flows with one decrypt", async ({ page }) => {
  for (const mode of ["direct", "password"] as const) {
    const apiCalls: string[] = [];
    await page.unrouteAll({ behavior: "wait" });
    await installApi(page, apiCalls);
    await page.goto("/");
    await page.evaluate(async (selectedMode) => (await import("/tests/wallet-mfa-harness.tsx")).mountLogin(selectedMode), mode);
    if (mode === "password") {
      await page.getByLabel(/email/i).fill("user@example.test");
      await page.getByLabel(/^password/i).fill("password123");
      await page.getByRole("button", { name: /^sign in$/i }).click();
      await page.getByRole("button", { name: /continue this login/i }).click();
    } else {
      await page.getByRole("button", { name: /directly with metamask/i }).click();
    }
    await enterOtp(page);
    await page.getByRole("button", { name: /verify.*sign in/i }).click();
    await expect.poll(() => page.evaluate(() => window.__walletHarness!.loggedIn)).toBe(true);
    const harness = await page.evaluate(() => ({
      calls: window.__walletHarness!.calls,
      decryptCount: window.__walletHarness!.decryptCount,
      challenge: window.__walletHarness!.authorizedChallenge,
    }));
    expect(harness.decryptCount).toBe(1);
    expect(harness.calls).toEqual(["authorize-login", "decrypt", "zkpass-proof", "zkauth-proof:5:refreshed-22", "onLogin"]);
    expect(apiCalls.indexOf("/v1/auth/wallet/verify-zkpass")).toBeLessThan(apiCalls.indexOf("/v1/auth/wallet/verify-zkauth"));
    expect(harness.challenge).toBe(mode === "password" ? "11111111-1111-4111-8111-111111111111" : undefined);
  }
});

test("account change during zkAuth prevents final verification and session", async ({ page }) => {
  const apiCalls: string[] = [];
  await installApi(page, apiCalls);
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountLogin("direct", true));
  await page.getByRole("button", { name: /directly with metamask/i }).click();
  await enterOtp(page);
  await page.getByRole("button", { name: /verify.*sign in/i }).click();
  await expect.poll(() => page.evaluate(() => window.__walletHarness!.loggedIn)).toBe(false);
  expect(apiCalls).not.toContain("/v1/auth/wallet/verify-zkauth");
});

test("unmount during enrollment authorization aborts eventual work and removes listeners", async ({ page }) => {
  const apiCalls: string[] = [];
  await installApi(page, apiCalls);
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountEnrollment(false, "authorize"));
  await page.getByRole("button", { name: /connect metamask/i }).click();
  await expect.poll(() => page.evaluate(() => window.__walletHarness!.calls)).toContain("authorize-bind");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).unmountAndRelease());
  await page.waitForTimeout(50);
  expect(apiCalls).not.toContain("/v1/factors/wallet-mfa/enroll/challenge");
  expect(apiCalls).not.toContain("/v1/factors/wallet-mfa/enroll/prepare");
  expect(apiCalls).not.toContain("/v1/factors/wallet-mfa/enroll/complete");
  expect(await page.evaluate(() => window.__walletHarness!.provider.listeners.size)).toBe(0);
});

test("unmount during login proving blocks verification and session and removes listeners", async ({ page }) => {
  const apiCalls: string[] = [];
  await installApi(page, apiCalls);
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountLogin("direct", false, "proving"));
  await page.getByRole("button", { name: /directly with metamask/i }).click();
  await expect.poll(() => page.evaluate(() => window.__walletHarness!.calls)).toContain("zkpass-proof");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).unmountAndRelease());
  await page.waitForTimeout(50);
  expect(apiCalls).not.toContain("/v1/auth/wallet/verify-zkpass");
  expect(apiCalls).not.toContain("/v1/auth/wallet/verify-zkauth");
  expect(await page.evaluate(() => window.__walletHarness!.loggedIn)).toBe(false);
  expect(await page.evaluate(() => window.__walletHarness!.provider.listeners.size)).toBe(0);
});

test("unmount while wallet start is pending aborts before decrypt and verification", async ({ page }) => {
  const apiCalls: string[] = [];
  await installApi(page, apiCalls);
  let releaseStart!: () => void;
  let markStartSeen!: () => void;
  const startSeen = new Promise<void>((resolve) => { markStartSeen = resolve; });
  const startReleased = new Promise<void>((resolve) => { releaseStart = resolve; });
  await page.route("**/v1/auth/wallet/start", async (route) => {
    apiCalls.push("/v1/auth/wallet/start");
    markStartSeen();
    await startReleased;
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        flowId: "33333333-3333-4333-8333-333333333333",
        encryptedBundle: "cipher",
        scheme: "x25519-xsalsa20-poly1305",
        version: 1,
        zkpass: { uid: "user@example.test", nonce: "21", commitment: "1" },
        zkauth: { nonce: "22", merkleRoot: "2", timestep: 3 },
      }),
    });
  });
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountLogin("direct"));
  await page.getByRole("button", { name: /directly with metamask/i }).click();
  await startSeen;
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).unmountAndRelease());
  releaseStart();
  await page.waitForTimeout(50);
  const harness = await page.evaluate(() => window.__walletHarness!);
  expect(harness.decryptCount).toBe(0);
  expect(harness.loggedIn).toBe(false);
  expect(apiCalls).not.toContain("/v1/auth/wallet/verify-zkpass");
  expect(apiCalls).not.toContain("/v1/auth/wallet/verify-zkauth");
  expect(await page.evaluate(() => window.__walletHarness!.provider.listeners.size)).toBe(0);
});
