import { expect, test } from "@playwright/test";

test("a factor picker verifies ZKPass without invoking zkAuth", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin("both"));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "ZKPass", exact: true }).click();
  await page.getByRole("button", { name: "Verify with ZKPass" }).click();

  const calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toEqual([
    "wallet:login", "zkpass.challenge", "wallet:decrypt-zkpass",
    "zkpass.proof", "zkpass.verify", "wallet.dispose", "onLogin",
  ]);
});

test("a factor picker verifies zkAuth without invoking ZKPass", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin("both"));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "zkAuth" }).click();
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Verify with zkAuth" }).click();

  const calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toEqual([
    "wallet:login", "zkauth.challenge", "wallet:decrypt-zkauth",
    "zkauth.proof", "zkauth.verify", "wallet.dispose", "onLogin",
  ]);
});

test("an expired zkAuth epoch rotates before issuing the login session", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin("expired"));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Verify with zkAuth" }).click();

  const calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toEqual([
    "wallet:login", "zkauth.challenge", "zkauth.rotation",
    "zkauth.rotate-verify", "wallet.dispose", "onLogin",
  ]);
});

test("a recovery code removes ZK factors without minting a session", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin("both"));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "Can't use any of these factors?" }).click();
  await page.getByLabel("Recovery code").fill("abcd-1234");
  await page.getByRole("button", { name: "Remove factors and start over" }).click();

  await expect(page.getByRole("status")).toContainText("Your ZK factors were removed");
  await expect(page.getByLabel("Email")).toBeVisible();
  const state = await page.evaluate(() => window.__independentZkHarness!);
  expect(state.resets).toEqual([{ challengeId: "11111111-1111-4111-8111-111111111111", recoveryCode: "ABCD-1234" }]);
  expect(state.calls).toEqual(["recovery.reset"]);
});

test("a single active factor presents only that protocol", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin("zkpass"));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByText("ZKPass").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "zkAuth" })).toHaveCount(0);
});

test("Security exposes separate ZKPass and zkAuth enrollment actions", async ({ page }) => {
  const calls: string[] = [];
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ factors: [], mfaRequired: false }),
  }));
  await page.route("**/v1/blockchain/status", (route) => {
    calls.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 403, body: "{}" });
  });
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountSecurity());

  await page.getByRole("button", { name: "ZKPass", exact: true }).click();
  await expect(page.getByTestId("location")).toHaveText("/enroll/zkpass");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountSecurity());
  await page.getByRole("button", { name: "zkAuth", exact: true }).click();
  await expect(page.getByTestId("location")).toHaveText("/enroll/zkauth");
  expect(calls).not.toContain("/v1/blockchain/status");
});

test("Security fetches enrollment metadata before revoking a factor", async ({ page }) => {
  const metadataCalls: string[] = [];
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      factors: [{ id: "factor-1", type: "zk_passwordless", status: "active", label: "ZKPass", walletBound: true, confirmedAt: null, createdAt: "2026-07-11T00:00:00.000Z" }],
      mfaRequired: true,
    }),
  }));
  await page.route("**/v1/factors/enrollment/metadata", (route) => {
    metadataCalls.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ chainId: 1337, requiresClientTransactions: false }) });
  });
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountSecurity());

  await page.getByRole("button", { name: "Revoke" }).click();
  await expect.poll(() => metadataCalls).toEqual(["/v1/factors/enrollment/metadata"]);
});

test("Security blocks re-enrollment until a legacy factor is revoked", async ({ page }) => {
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      factors: [{ id: "legacy-zkpass", type: "zk_passwordless", status: "upgrade_required", label: "ZKPass", walletBound: true, confirmedAt: null, createdAt: "2026-07-11T00:00:00.000Z" }],
      mfaRequired: false,
    }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountSecurity());

  await expect(page.getByText("Security upgrade required")).toBeVisible();
  await expect(page.getByRole("button", { name: "Revoke legacy factor" })).toBeVisible();
  await expect(page.getByRole("button", { name: "ZKPass", exact: true })).toBeDisabled();
});

test("the api client adopts the server clock from any response that carries it", async ({ page }) => {
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      factors: [],
      mfaRequired: false,
      serverTime: new Date(Date.now() + 90_000).toISOString(),
    }),
  }));
  await page.goto("/");

  const result = await page.evaluate(async () => {
    const { factorApi } = await import("/src/api.ts");
    const clock = await import("/src/lib/serverClock.ts");
    await factorApi.list();
    return {
      skewMs: clock.serverSkewMs(),
      serverStep: clock.currentServerTimestep(),
      localStep: Math.floor(Date.now() / 30_000),
    };
  });

  expect(result.skewMs).toBeGreaterThan(85_000);
  expect(result.skewMs).toBeLessThan(95_000);
  const stepAhead = result.serverStep - result.localStep;
  expect(stepAhead).toBeGreaterThanOrEqual(2);
  expect(stepAhead).toBeLessThanOrEqual(3);
});

test("the Extend zkAuth control surfaces on its own as the epoch nears expiry", async ({ page }) => {
  await page.clock.install();
  const expiresAt = new Date(Date.now() + 16 * 60_000).toISOString();
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      factors: [{
        id: "factor-1",
        type: "zk_totp",
        status: "active",
        label: "zkAuth-300",
        walletBound: true,
        confirmedAt: null,
        createdAt: "2026-07-11T00:00:00.000Z",
        zkAuthEpoch: 1,
        zkAuthBaseStep: 100,
        zkAuthExpiresAt: expiresAt,
        zkAuthPayloadVersion: 2,
      }],
      mfaRequired: true,
    }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountSecurity());

  await expect(page.getByText(/expires in 1[56]m/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Extend zkAuth" })).toHaveCount(0);

  // Two minutes later the epoch is inside the 15-minute window; without the
  // 1-second tick the page would never re-evaluate the gate on its own.
  await page.clock.fastForward("02:00");
  await expect(page.getByRole("button", { name: "Extend zkAuth" })).toBeVisible();
  await expect(page.getByText(/expires in 1[34]m/)).toBeVisible();
});

test("active enrollment routes show status instead of enrollment controls", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ factorStatus: "active" }));
  const zkPassHeading = page.getByRole("heading", { name: "ZKPass is active" });
  await expect(zkPassHeading).toBeVisible();
  await expect(zkPassHeading).not.toBeFocused();
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toHaveCount(0);

  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ factorStatus: "active" }));
  const zkAuthHeading = page.getByRole("heading", { name: "zkAuth is active" });
  await expect(zkAuthHeading).toBeVisible();
  await expect(zkAuthHeading).not.toBeFocused();
  await expect(page.getByRole("button", { name: "Prepare zkAuth" })).toHaveCount(0);
});

test("retryable factor statuses restart failed ZKPass enrollment", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ factorStatus: "chain_failed" }));

  const heading = page.getByRole("heading", { name: "ZKPass blockchain enrollment failed" });
  await expect(heading).toBeVisible();
  await expect(heading).not.toBeFocused();
  await page.getByRole("button", { name: "Restart enrollment" }).click();
  const enrollButton = page.getByRole("button", { name: "Enroll ZKPass" });
  await expect(enrollButton).toBeVisible();
  await expect(enrollButton).toBeFocused();
});

test("retryable factor statuses restart pending zkAuth confirmation", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ factorStatus: "pending" }));

  await expect(page.getByRole("heading", { name: "zkAuth confirmation is pending" })).toBeVisible();
  await page.getByRole("button", { name: "Restart enrollment" }).click();
  const prepareButton = page.getByRole("button", { name: "Prepare zkAuth" });
  await expect(prepareButton).toBeVisible();
  await expect(prepareButton).toBeFocused();
});

test("retryable factor statuses reset zkAuth client state and dispose its wallet operation", async ({ page }) => {
  await page.route("**/v1/factors/enrollment/metadata", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ chainId: 300, requiresClientTransactions: false }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ confirmationMode: "retry" }));

  await page.getByRole("button", { name: "Prepare zkAuth" }).click();
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Confirm zkAuth" }).click();
  await expect(page.getByRole("alert")).toContainText("invalid confirmation");

  await page.evaluate(() => window.__independentZkHarness!.showEnrollmentFactorStatus!("pending"));
  await expect(page.getByRole("heading", { name: "zkAuth confirmation is pending" })).toBeVisible();
  await page.getByRole("button", { name: "Restart enrollment" }).click();

  const prepareButton = page.getByRole("button", { name: "Prepare zkAuth" });
  await expect(prepareButton).toBeVisible();
  await expect(prepareButton).toBeFocused();
  await expect(page.getByRole("alert")).toHaveCount(0);
  let calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls.filter((call) => call === "wallet.dispose")).toHaveLength(1);

  await prepareButton.click();
  await expect(page.getByAltText("zkAuth QR code")).toBeVisible();
  const token = page.getByLabel("Authenticator code");
  await expect(token).toHaveValue("");
  await token.fill("654321");
  await page.getByRole("button", { name: "Confirm zkAuth" }).click();
  await expect(page.getByRole("heading", { name: "zkAuth is active" })).toBeVisible();

  calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls.filter((call) => call === "wallet:encrypt-zkauth")).toHaveLength(2);
  expect(calls.filter((call) => call === "zkauth.transaction")).toHaveLength(2);
  expect(calls.filter((call) => call === "zkauth.enroll")).toHaveLength(2);
  expect(calls.filter((call) => call === "wallet.dispose")).toHaveLength(2);
});

test("pending blockchain confirmation reloads ZKPass status", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ factorStatus: "pending_chain_confirm" }));

  const heading = page.getByRole("heading", { name: "ZKPass is waiting for blockchain confirmation" });
  await expect(heading).toBeVisible();
  await expect(heading).not.toBeFocused();
  await page.getByRole("button", { name: "Reload status" }).click();
  await expect.poll(() => page.evaluate(() => window.__independentZkHarness!.calls
    .filter((call) => call === "factors.list").length)).toBe(2);
  await expect(heading).toBeFocused();
  const result = page.getByRole("status");
  await expect(result).toContainText("ZKPass is waiting for blockchain confirmation");
  await expect(result).toHaveAttribute("aria-live", "polite");
});

test("directs enrollment to Security for pending ZKPass revocation", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ factorStatus: "pending_revoke" }));

  await expect(page.getByRole("heading", { name: "ZKPass revocation is in progress" })).toBeVisible();
  await page.getByRole("button", { name: "Manage in Security" }).click();
  await expect(page.getByTestId("location")).toHaveText("/security");
});

test("directs enrollment to Security for pending zkAuth revocation", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ factorStatus: "pending_revoke" }));

  await expect(page.getByRole("heading", { name: "zkAuth revocation is in progress" })).toBeVisible();
  await page.getByRole("button", { name: "Manage in Security" }).click();
  await expect(page.getByTestId("location")).toHaveText("/security");
});

test("directs enrollment to Security for ZKPass security upgrades", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ factorStatus: "upgrade_required" }));

  await expect(page.getByRole("heading", { name: "ZKPass requires a security upgrade" })).toBeVisible();
  await page.getByRole("button", { name: "Manage in Security" }).click();
  await expect(page.getByTestId("location")).toHaveText("/security");
});

test("factor status load failures hide enrollment and can be retried", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ listFailures: 1 }));

  await expect(page.getByRole("alert")).toContainText("factor status unavailable");
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toHaveCount(0);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.__independentZkHarness!.calls
    .filter((call) => call === "factors.list").length)).toBe(2);

  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ listFailures: 1 }));
  await expect(page.getByRole("alert")).toContainText("factor status unavailable");
  await expect(page.getByRole("button", { name: "Prepare zkAuth" })).toHaveCount(0);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("button", { name: "Prepare zkAuth" })).toBeVisible();
});

test("factor loading stays fail-closed until the list request resolves", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ deferFirstList: true }));

  await expect.poll(() => page.evaluate(() => window.__independentZkHarness!.calls)).toEqual(["factors.list"]);
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toHaveCount(0);
  const loading = page.getByRole("status");
  await expect(loading).toContainText("Loading ZKPass status");
  await expect(loading).toHaveAttribute("aria-live", "polite");
  await expect(loading).toHaveAttribute("aria-busy", "true");

  await page.evaluate(() => window.__independentZkHarness!.resolveFactorList!());
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toBeVisible();
});

test("the newest factor response wins when list requests resolve out of order", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({
      deferFirstList: true,
      firstListStatus: "none",
      factorStatus: "active",
      strictMode: true,
    }));

  await expect.poll(() => page.evaluate(() => window.__independentZkHarness!.calls)).toEqual([
    "factors.list",
    "factors.list",
  ]);
  await expect(page.getByRole("heading", { name: "ZKPass is active" })).toBeVisible();

  await page.evaluate(async () => {
    window.__independentZkHarness!.resolveFactorList!();
    await new Promise(requestAnimationFrame);
    await new Promise(requestAnimationFrame);
  });
  await expect(page.getByRole("heading", { name: "ZKPass is active" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toHaveCount(0);
});

test("ZKPass enrollment sends only a ZKPass proof and its own registry receipt", async ({ page }) => {
  const apiCalls: string[] = [];
  await page.route("**/v1/factors/enrollment/metadata", (route) => {
    apiCalls.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      chainId: 300,
      requiresClientTransactions: true,
      commitmentRegistryAddress: "0x0000000000000000000000000000000000000001",
      merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
    }) });
  });
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountZkPassEnrollment());

  await page.getByRole("button", { name: "Enroll ZKPass" }).click();

  await expect.poll(() => page.evaluate(() => window.__independentZkHarness!.calls)).toEqual(
    ["factors.list", "enrollment.metadata", "wallet:enroll", "zkpass.enrollment-challenge", "zkpass.secret", "zkpass.proof", "wallet:encrypt-zkpass", "zkpass.transaction", "zkpass.enroll", "factors.list", "wallet.dispose"]
  );
  const activeHeading = page.getByRole("heading", { name: "ZKPass is active" });
  await expect(activeHeading).toBeVisible();
  await expect(activeHeading).toBeFocused();
  const state = await page.evaluate(() => window.__independentZkHarness!);
  expect(state.calls).toEqual(["factors.list", "enrollment.metadata", "wallet:enroll", "zkpass.enrollment-challenge", "zkpass.secret", "zkpass.proof", "wallet:encrypt-zkpass", "zkpass.transaction", "zkpass.enroll", "factors.list", "wallet.dispose"]);
  expect(state.enrollments).toEqual([expect.objectContaining({
    walletProofToken: "wallet-proof",
    chainTxHash: "0x" + "a".repeat(64),
    enrollmentId: "enrollment-challenge",
    proof: expect.any(Object),
  })]);
  expect(apiCalls).toEqual(["/v1/factors/enrollment/metadata"]);
});

test("zkAuth enrollment sends only a zkAuth proof and its own registry receipt", async ({ page }) => {
  const apiCalls: string[] = [];
  await page.route("**/v1/factors/enrollment/metadata", (route) => {
    apiCalls.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
      chainId: 300,
      requiresClientTransactions: true,
      commitmentRegistryAddress: "0x0000000000000000000000000000000000000001",
      merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
    }) });
  });
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountZkAuthEnrollment());

  await page.getByRole("button", { name: "Prepare zkAuth" }).click();
  await expect(page.getByAltText("zkAuth QR code")).toBeVisible();
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Confirm zkAuth" }).click();

  const activeHeading = page.getByRole("heading", { name: "zkAuth is active" });
  await expect(activeHeading).toBeVisible();
  await expect(activeHeading).toBeFocused();
  const state = await page.evaluate(() => window.__independentZkHarness!);
  expect(state.calls).toEqual(["factors.list", "enrollment.metadata", "wallet:enroll", "zkauth.artifacts", "wallet:encrypt-zkauth", "zkauth.transaction", "zkauth.enroll", "zkauth.proof", "zkauth.confirm:1", "wallet.dispose", "factors.list"]);
  expect(state.enrollments).toEqual([expect.objectContaining({ walletProofToken: "wallet-proof", chainTxHash: "0x" + "b".repeat(64) })]);
  expect(apiCalls).toEqual(["/v1/factors/enrollment/metadata"]);
});

test("zkAuth retries only the confirmation proof after an invalid confirmation", async ({ page }) => {
  await page.route("**/v1/factors/enrollment/metadata", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ chainId: 300, requiresClientTransactions: true, commitmentRegistryAddress: "0x0000000000000000000000000000000000000001", merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002" }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountZkAuthEnrollment({ confirmationMode: "retry" }));

  await page.getByRole("button", { name: "Prepare zkAuth" }).click();
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Confirm zkAuth" }).click();
  await expect(page.getByRole("alert")).toContainText("invalid confirmation");
  await expect.poll(() => page.evaluate(() => window.__independentZkHarness!.calls)).toEqual([
    "factors.list", "enrollment.metadata", "wallet:enroll", "zkauth.artifacts", "wallet:encrypt-zkauth", "zkauth.transaction", "zkauth.enroll",
    "zkauth.proof", "zkauth.confirm:1",
  ]);
  await page.getByRole("button", { name: "Confirm zkAuth" }).click();

  const state = await page.evaluate(() => window.__independentZkHarness!);
  expect(state.calls).toEqual([
    "factors.list", "enrollment.metadata", "wallet:enroll", "zkauth.artifacts", "wallet:encrypt-zkauth", "zkauth.transaction", "zkauth.enroll",
    "zkauth.proof", "zkauth.confirm:1", "zkauth.proof", "zkauth.confirm:2", "wallet.dispose", "factors.list",
  ]);
});

test("zkAuth enrollment releases the wallet, then holds the one-time recovery codes until acknowledged", async ({ page }) => {
  await page.route("**/v1/factors/enrollment/metadata", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ chainId: 300, requiresClientTransactions: true, commitmentRegistryAddress: "0x0000000000000000000000000000000000000001", merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002" }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ recoveryCodes: ["AAAA-1111", "BBBB-2222"] }));

  await page.getByRole("button", { name: "Prepare zkAuth" }).click();
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Confirm zkAuth" }).click();

  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  await expect(page.getByText("AAAA-1111")).toBeVisible();
  await expect(page.getByText("BBBB-2222")).toBeVisible();
  let calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toEqual(["factors.list", "enrollment.metadata", "wallet:enroll", "zkauth.artifacts", "wallet:encrypt-zkauth", "zkauth.transaction", "zkauth.enroll", "zkauth.proof", "zkauth.confirm:1", "wallet.dispose"]);

  await page.getByRole("button", { name: "I have saved these codes" }).click();
  const activeHeading = page.getByRole("heading", { name: "zkAuth is active" });
  await expect(activeHeading).toBeVisible();
  await expect(activeHeading).toBeFocused();
  calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toEqual(["factors.list", "enrollment.metadata", "wallet:enroll", "zkauth.artifacts", "wallet:encrypt-zkauth", "zkauth.transaction", "zkauth.enroll", "zkauth.proof", "zkauth.confirm:1", "wallet.dispose", "factors.list"]);
});

test("ZKPass enrollment recovers when its authoritative status reload fails", async ({ page }) => {
  await page.route("**/v1/factors/enrollment/metadata", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ chainId: 300, requiresClientTransactions: false }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ postSuccessListFailures: 1 }));

  await page.getByRole("button", { name: "Enroll ZKPass" }).click();

  const errorHeading = page.getByRole("heading", { name: "Unable to load ZKPass status" });
  await expect(errorHeading).toBeVisible();
  await expect(errorHeading).toBeFocused();
  await expect(page.getByRole("alert")).toContainText("factor status unavailable");
  let calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls.filter((call) => call === "zkpass.enroll")).toHaveLength(1);
  expect(calls.filter((call) => call === "wallet.dispose")).toHaveLength(1);

  await page.getByRole("button", { name: "Try again" }).click();
  const activeHeading = page.getByRole("heading", { name: "ZKPass is active" });
  await expect(activeHeading).toBeVisible();
  await expect(activeHeading).toBeFocused();
  calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls.filter((call) => call === "factors.list")).toHaveLength(3);
  expect(calls.filter((call) => call === "zkpass.enroll")).toHaveLength(1);
  expect(calls.filter((call) => call === "wallet.dispose")).toHaveLength(1);
});

test("zkAuth confirmation recovers when its authoritative status reload fails", async ({ page }) => {
  await page.route("**/v1/factors/enrollment/metadata", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ chainId: 300, requiresClientTransactions: false }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ postSuccessListFailures: 1 }));

  await page.getByRole("button", { name: "Prepare zkAuth" }).click();
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Confirm zkAuth" }).click();

  const errorHeading = page.getByRole("heading", { name: "Unable to load zkAuth status" });
  await expect(errorHeading).toBeVisible();
  await expect(errorHeading).toBeFocused();
  await expect(page.getByRole("alert")).toContainText("factor status unavailable");
  let calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls.filter((call) => call === "zkauth.enroll")).toHaveLength(1);
  expect(calls.filter((call) => call.startsWith("zkauth.confirm:"))).toHaveLength(1);
  expect(calls.filter((call) => call === "wallet.dispose")).toHaveLength(1);

  await page.getByRole("button", { name: "Try again" }).click();
  const activeHeading = page.getByRole("heading", { name: "zkAuth is active" });
  await expect(activeHeading).toBeVisible();
  await expect(activeHeading).toBeFocused();
  calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls.filter((call) => call === "factors.list")).toHaveLength(3);
  expect(calls.filter((call) => call === "zkauth.enroll")).toHaveLength(1);
  expect(calls.filter((call) => call.startsWith("zkauth.confirm:"))).toHaveLength(1);
  expect(calls.filter((call) => call === "wallet.dispose")).toHaveLength(1);
});

test("zkAuth disposes the pending wallet operation exactly once when unmounted", async ({ page }) => {
  await page.route("**/v1/factors/enrollment/metadata", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ chainId: 300, requiresClientTransactions: false }),
  }));
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountZkAuthEnrollment());
  await page.getByRole("button", { name: "Prepare zkAuth" }).click();
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).unmountHarness());

  const calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toEqual(["factors.list", "enrollment.metadata", "wallet:enroll", "zkauth.artifacts", "wallet.dispose"]);
  expect(calls.filter((call) => call === "wallet.dispose")).toHaveLength(1);
});

test("wallet operations and transaction configuration follow enrollment metadata chainId", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const { chainForEnrollmentMetadata, createWalletOperation } = await import("/src/wallet/mfaFlow.ts");
    const provider = {
      request: async ({ method }: { method: string }) => {
        if (method === "eth_accounts") return ["0x1111111111111111111111111111111111111111"];
        if (method === "eth_chainId") return "0x539";
        throw new Error(`unexpected ${method}`);
      },
      on() {},
      removeListener() {},
    };
    const metadata = { chainId: 1337, requiresClientTransactions: true };
    const operation = createWalletOperation(provider, "0x1111111111111111111111111111111111111111", metadata.chainId);
    await operation.checkpoint();
    operation.dispose();
    return chainForEnrollmentMetadata(metadata).id;
  });
  expect(result).toBe(1337);
});
