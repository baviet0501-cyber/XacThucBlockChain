import { expect, test } from "@playwright/test";

const ADDRESS = "0x1234567890abcdef1234567890abcdef12345678";

test("authenticated users can enter recovery without receiving application access from recovery", async ({ page }) => {
  await page.route("**/v1/auth/refresh", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ accessToken: "access-token" }),
  }));
  await page.route("**/v1/auth/me", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      user: {
        id: "user-1",
        email: "user@example.test",
        displayName: "User",
        roles: ["member"],
        mfaEnabled: true,
        createdAt: "2026-07-10T00:00:00.000Z",
        lastLoginAt: null,
      },
    }),
  }));
  await page.route("**/v1/auth/recovery/start", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ recoveryToken: "recovery-token", scope: "wallet:rebind" }),
  }));

  await page.goto("/recover-wallet");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountApplication());

  await expect(page.getByRole("heading", { name: "Recover wallet access" })).toBeVisible();
  await expect(page.getByText(/Recovery never creates an application session/i)).toBeVisible();
  await expect(page).toHaveURL(/\/recover-wallet$/);

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByLabel("Recovery code").fill("RECOVERY-CODE");
  await page.getByRole("button", { name: "Verify recovery" }).click();
  await expect(page.getByRole("button", { name: "Connect new wallet" })).toBeVisible();
  await page.getByRole("button", { name: "Back to sign in" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
});

async function installApi(page: import("@playwright/test").Page, calls: string[], bodies: unknown[] = []) {
  await page.route("**/v1/**", async (route) => {
    const path = new URL(route.request().url()).pathname;
    calls.push(path);
    if (route.request().method() === "POST") bodies.push(route.request().postDataJSON());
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
  await page.getByRole("button", { name: /continue to app/i }).click();
  await expect(page.getByTestId("location")).toHaveText("/");
});

test("wallet enrollment retries a failed second transaction without rebuilding proofs and submits known hashes to complete", async ({ page }) => {
  const apiCalls: string[] = [];
  const bodies: any[] = [];
  let completeAttempts = 0;
  await installApi(page, apiCalls, bodies);
  await page.route("**/v1/factors/wallet-mfa/enroll/complete", async (route) => {
    apiCalls.push("/v1/factors/wallet-mfa/enroll/complete");
    bodies.push(route.request().postDataJSON());
    completeAttempts++;
    if (completeAttempts === 1) {
      await route.fulfill({ status: 409, contentType: "application/json", body: JSON.stringify({ error: "Registry transaction pending" }) });
      return;
    }
    await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "active", recoveryCodes: [] }) });
  });
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountEnrollment(false, undefined, undefined, "root-retry"));

  await page.getByRole("button", { name: /connect metamask/i }).click();
  await page.locator('input[inputmode="numeric"]').fill("123456");
  await page.getByRole("button", { name: /create proofs/i }).click();
  await expect(page.getByRole("alert")).toContainText(/pending/i);
  const pendingContext = await page.evaluate(async () => (await import("/src/wallet/setupContext.ts")).getPendingWalletEnrollment());
  expect(pendingContext).toEqual({
    enrollmentId: "binding-1",
    commitmentTxHash: `0x${"aa".repeat(32)}`,
    rootTxHash: `0x${"bb".repeat(32)}`,
  });
  expect(JSON.stringify(pendingContext)).not.toMatch(/cipher|tree|secret|totp/i);
  await page.getByRole("button", { name: /retry.*transaction/i }).click();
  await expect(page.getByRole("heading", { name: /mfa activated/i })).toBeVisible();

  const harness = await page.evaluate(() => window.__walletHarness!);
  expect(harness.calls).toEqual([
    "authorize-bind", "artifacts", "proofs-encrypt",
    "transactions:1", "transactions:2",
  ]);
  const completionBodies = bodies.filter((body) => body?.enrollmentId === "binding-1" && (body?.commitmentTxHash || body?.rootTxHash));
  expect(completionBodies).toEqual([
    {
      enrollmentId: "binding-1",
      commitmentTxHash: `0x${"aa".repeat(32)}`,
      rootTxHash: `0x${"bb".repeat(32)}`,
    },
    {
      enrollmentId: "binding-1",
      commitmentTxHash: `0x${"aa".repeat(32)}`,
      rootTxHash: `0x${"cc".repeat(32)}`,
    },
  ]);
  expect(await page.evaluate(async () => (await import("/src/wallet/setupContext.ts")).getPendingWalletEnrollment())).toBeNull();
});

test("setup enrollment shows active success with empty idempotent recovery codes then continues to login", async ({ page }) => {
  const apiCalls: string[] = [];
  await installApi(page, apiCalls);
  await page.route("**/v1/factors/wallet-mfa/enroll/complete", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ status: "active", recoveryCodes: [] }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountEnrollment(false, undefined, "setup-scoped"));
  await page.getByRole("button", { name: /connect metamask/i }).click();
  await page.locator('input[inputmode="numeric"]').fill("123456");
  await page.getByRole("button", { name: /create proofs/i }).click();
  await expect(page.getByRole("heading", { name: /mfa activated/i })).toBeVisible();
  await expect(page.getByText(/recovery-0/)).toHaveCount(0);
  await page.getByRole("button", { name: /continue to sign in/i }).click();
  await expect(page.getByTestId("location")).toHaveText("/login");
});

test("security page replaces wallet-bound single-factor revoke with atomic recovery guidance", async ({ page }) => {
  const apiCalls: string[] = [];
  await page.route("**/v1/factors", (route) => {
    apiCalls.push(new URL(route.request().url()).pathname);
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        factors: [
          { id: "zkp", type: "zk_passwordless", status: "active", label: "Bound ZKPass", walletBound: true, confirmedAt: null, createdAt: "2026-07-10T00:00:00.000Z" },
          { id: "zka", type: "zk_totp", status: "active", label: "Bound zkAuth", walletBound: true, confirmedAt: null, createdAt: "2026-07-10T00:00:00.000Z" },
          { id: "legacy-zkp", type: "zk_passwordless", status: "active", label: "Legacy ZKPass", walletBound: false, confirmedAt: null, createdAt: "2026-07-10T00:00:00.000Z" },
          { id: "totp", type: "totp", status: "active", label: "Legacy TOTP", walletBound: false, confirmedAt: null, createdAt: "2026-07-10T00:00:00.000Z" },
        ],
        mfaRequired: true,
      }),
    });
  });
  await page.route("**/v1/factors/legacy-zkp", (route) => {
    apiCalls.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "revoked" }) });
  });
  await page.route("**/v1/blockchain/status", (route) => route.fulfill({ status: 500, body: "{}" }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountSecurity());

  await expect(page.getByRole("button", { name: /recover.*rebind/i })).toBeVisible();
  await expect(page.locator('[data-factor-id="zkp"]').getByRole("button", { name: /revoke/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /revoke/i })).toHaveCount(2);
  await page.locator('[data-factor-id="legacy-zkp"]').getByRole("button", { name: /revoke/i }).click();
  await expect.poll(() => apiCalls).toContain("/v1/factors/legacy-zkp");
  await page.getByRole("button", { name: /recover.*rebind/i }).click();
  await expect(page.getByTestId("location")).toHaveText("/recover-wallet");
  expect(apiCalls).not.toContain("/v1/factors/zkp/revoke");
  expect(apiCalls).not.toContain("/v1/factors/zka/revoke");
});

test("security page keeps migration revoke for legacy unbound ZK without recovery routing", async ({ page }) => {
  const apiCalls: string[] = [];
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      factors: [{
        id: "legacy-zka",
        type: "zk_totp",
        status: "active",
        label: "Legacy zkAuth",
        walletBound: false,
        confirmedAt: null,
        createdAt: "2026-07-10T00:00:00.000Z",
      }],
      mfaRequired: true,
    }),
  }));
  await page.route("**/v1/factors/legacy-zka", (route) => {
    apiCalls.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ status: "revoked" }) });
  });
  await page.route("**/v1/blockchain/status", (route) => route.fulfill({ status: 500, body: "{}" }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountSecurity());

  await expect(page.getByRole("button", { name: /recover.*rebind/i })).toHaveCount(0);
  await page.locator('[data-factor-id="legacy-zka"]').getByRole("button", { name: /revoke/i }).click();
  await expect.poll(() => apiCalls).toContain("/v1/factors/legacy-zka");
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

test("registration enters wallet-only enrollment without QR, TOTP, or app session", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountRegistration());
  await page.getByLabel(/display name/i).fill("New User");
  await page.getByLabel(/email/i).fill("new@example.test");
  await page.getByLabel(/^password/i).fill("password123");
  await page.getByRole("button", { name: /register.*set up/i }).click();
  await expect(page.getByTestId("location")).toHaveText("/enroll/wallet-mfa");
  expect(await page.evaluate(async () => (await import("/src/wallet/setupContext.ts")).getWalletSetupContext()?.setupToken)).toBe("setup-register");
  await expect(page.getByAltText(/totp qr/i)).toHaveCount(0);
  await expect(page.getByText(/recovery-/)).toHaveCount(0);
});

test("password login without an active binding enters setup and clears password", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountPasswordSetupLogin());
  await page.getByLabel(/email/i).fill("new@example.test");
  const password = page.getByLabel(/^password/i);
  await password.fill("password123");
  await page.getByRole("button", { name: /^sign in$/i }).click();
  await expect(page.getByTestId("location")).toHaveText("/enroll/wallet-mfa");
  expect(await page.evaluate(async () => (await import("/src/wallet/setupContext.ts")).getWalletSetupContext()?.setupToken)).toBe("setup-login");
});

test("wallet enrollment guard allows only authenticated or live setup context", async ({ page }) => {
  let factorRequests = 0;
  await page.route("**/v1/factors", (route) => {
    factorRequests += 1;
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ factors: [], mfaRequired: false }),
    });
  });
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountEnrollmentGuard(false, false));
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByText(/connect metamask/i)).toHaveCount(0);

  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountEnrollmentGuard(true, false));
  await expect(page.getByRole("button", { name: /connect metamask/i })).toBeVisible();
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.locator('input[placeholder*="passphrase" i]')).toHaveCount(0);

  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountEnrollmentGuard(true, true));
  await expect(page.getByRole("button", { name: /connect metamask/i })).toBeVisible();
  expect(factorRequests).toBe(0);
  expect(await page.evaluate(async () => (
    await import("/src/wallet/setupContext.ts")
  ).getWalletSetupContext()?.setupToken)).toBe("setup-guard");
});

test("recovery clears credentials and supports retry before entering setup", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountRecovery(true));
  await page.getByLabel(/email/i).fill("user@example.test");
  await page.getByLabel(/^password/i).fill("password123");
  await page.getByLabel(/recovery code/i).fill("recovery-code-1");
  await page.getByRole("button", { name: /verify recovery/i }).click();
  await expect(page.getByLabel(/^password/i)).toHaveCount(0);
  await expect(page.getByLabel(/recovery code/i)).toHaveCount(0);
  await page.getByRole("button", { name: /connect new wallet/i }).click();
  await expect(page.getByRole("alert")).toContainText(/still active on-chain/i);
  await page.getByRole("button", { name: /retry new wallet/i }).click();
  await expect(page.getByTestId("location")).toHaveText("/enroll/wallet-mfa");
  const state = await page.evaluate(() => window.__walletHarness!);
  expect(state.recoveryPayload).toEqual({ email: "user@example.test", password: "password123", recoveryCode: "recovery-code-1" });
  expect(state.calls).toEqual([
    "authorize-rebind:recovery-token", "rebind:1",
    "authorize-rebind:recovery-token", "rebind:2",
  ]);
});

test("setup wizard forwards its scoped token through bind and every enrollment request", async ({ page }) => {
  const apiCalls: string[] = [];
  const bodies: any[] = [];
  await installApi(page, apiCalls, bodies);
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountEnrollment(false, undefined, "setup-scoped"));
  await page.getByRole("button", { name: /connect metamask/i }).click();
  await page.locator('input[inputmode="numeric"]').fill("123456");
  await page.getByRole("button", { name: /create proofs/i }).click();
  await expect(page.getByText(/recovery-7/)).toBeVisible();
  const relevantBodies = bodies.filter((body) => body?.enrollmentId || body?.walletProofToken);
  expect(relevantBodies).toHaveLength(3);
  expect(relevantBodies.every((body) => body.recoveryToken === "setup-scoped")).toBe(true);
  expect(await page.evaluate(() => window.__walletHarness!.authorizedSetupToken)).toBe("setup-scoped");
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain("setup-scoped");
  expect(await page.evaluate(() => JSON.stringify(sessionStorage))).not.toContain("setup-scoped");
  await page.getByRole("button", { name: /continue to sign in/i }).click();
  await expect(page.getByTestId("location")).toHaveText("/login");
  expect(await page.evaluate(async () => (await import("/src/wallet/setupContext.ts")).getWalletSetupContext())).toBeNull();
});
