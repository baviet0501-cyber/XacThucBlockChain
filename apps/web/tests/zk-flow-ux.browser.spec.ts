import { expect, test } from "@playwright/test";

async function reachFactorPicker(page: import("@playwright/test").Page, mode: string) {
  await page.goto("/");
  await page.evaluate(
    async (m) => (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin(m as never),
    mode
  );
  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByRole("button", { name: "Sign in" }).click();
}

test("a short authenticator code is rejected before MetaMask is ever opened", async ({ page }) => {
  await reachFactorPicker(page, "stale-code");
  await page.getByLabel("Authenticator code").fill("123");
  await page.getByRole("button", { name: "Verify with zkAuth" }).click();

  await expect(page.getByRole("alert")).toContainText("six-digit");
  // The whole point: the six-digit check used to run after the SIWE signature,
  // so a typo cost the user a wallet prompt before being told the code was short.
  const calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toEqual([]);
});

test("a failed proof marks the proof step, not the wallet step", async ({ page }) => {
  await reachFactorPicker(page, "stale-code");
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Verify with zkAuth" }).click();

  await expect(page.getByRole("alert")).toContainText("does not match the current time window");

  // The list stays on screen after the failure so the user can see how far the
  // sign-in got. Steps before the failure are done; the failing one is red.
  const steps = await page.evaluate(() => {
    const items = Array.from(document.querySelectorAll("ol[aria-live] li"));
    return items.map((li) => ({
      label: li.querySelector("p")!.textContent!.trim(),
      failed: Boolean(li.querySelector("p")!.className.includes("text-danger-600")),
    }));
  });

  expect(steps.map((s) => s.failed)).toEqual([false, false, false, true, false]);
  expect(steps[3].label).toContain("zero-knowledge proof");
  const calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toEqual([
    "wallet:login", "zkauth.challenge", "wallet:decrypt-zkauth", "zkauth.proof", "wallet.dispose",
  ]);
});

test("the rotating epoch shows continuity steps instead of a plain proof step", async ({ page }) => {
  await reachFactorPicker(page, "expired");
  await page.getByLabel("Authenticator code").fill("123456");
  await page.getByRole("button", { name: "Verify with zkAuth" }).click();

  // Rotation succeeds and navigates away, so assert on what the harness saw:
  // the rotate path must not run the plain decrypt-then-prove pair.
  const calls = await page.evaluate(() => window.__independentZkHarness!.calls);
  expect(calls).toContain("zkauth.rotation");
  expect(calls).not.toContain("zkauth.proof");
});

test("the code window counts down as the authenticator window elapses", async ({ page }) => {
  // pauseAt, not install alone: install leaves the fake clock ticking with real
  // time, which makes every assertion below a race.
  await page.clock.install({ time: new Date("2026-07-26T10:00:00.000Z") });
  await page.clock.pauseAt(new Date("2026-07-26T10:00:12.000Z"));
  await reachFactorPicker(page, "stale-code");

  const meter = page.getByText(/changes in \d+s/);
  // 12s into a 30s RFC 6238 window.
  await expect(meter).toContainText("changes in 18s");

  await page.clock.fastForward("00:10");
  await expect(meter).toContainText("changes in 8s");
  // Under the threshold the advice appears: a code with seconds left will not
  // survive two MetaMask prompts and in-browser proving.
  await expect(page.getByText("Wait for the next code")).toBeVisible();
});

test("no code window is shown for ZKPass, which has no authenticator code", async ({ page }) => {
  await reachFactorPicker(page, "zkpass");
  await expect(page.getByText(/MetaMask will unlock the encrypted ZKPass secret/)).toBeVisible();
  await expect(page.getByText(/changes in \d+s/)).toHaveCount(0);
});

test("the prover is fetched when the factor is chosen, not when Verify is pressed", async ({ page }) => {
  await reachFactorPicker(page, "both");

  // Warming starts as soon as a factor is selected — a screen and six keystrokes
  // before the proving chunk is actually needed.
  expect(await page.evaluate(() => window.__independentZkHarness!.prefetched)).toEqual([
    "zk_passwordless",
  ]);
  expect(await page.evaluate(() => window.__independentZkHarness!.calls)).toEqual([]);

  await page.getByRole("button", { name: "zkAuth", exact: true }).click();
  expect(await page.evaluate(() => window.__independentZkHarness!.prefetched)).toEqual([
    "zk_passwordless",
    "zk_totp",
  ]);
});

test("the code window follows the server clock, not this device's", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-07-26T10:00:00.000Z") });
  await page.clock.pauseAt(new Date("2026-07-26T10:00:12.000Z"));
  await page.goto("/");

  // The API reports itself 10 seconds ahead of this device. Timesteps are
  // checked against the API's clock, so the countdown must move with it — a
  // device-clock countdown would read 18s here and disagree with what the
  // server will accept.
  await page.evaluate(async () => {
    const { noteServerTime } = await import("/src/lib/serverClock.ts");
    noteServerTime(new Date(Date.now() + 10_000).toISOString());
  });
  await page.evaluate(async () =>
    (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin("stale-code"));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByRole("button", { name: "Sign in" }).click();

  // 22s into the window on the server's clock, so 8s remain.
  await expect(page.getByText(/changes in \d+s/)).toContainText("changes in 8s");
});

test("the Vietnamese locale translates the factor picker, not just the password form", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => localStorage.setItem("blockmfa-locale", "vi"));
  await page.reload();
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin("both"));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Mật khẩu").fill("SecurePass123");
  await page.getByRole("button", { name: "Đăng nhập" }).click();

  // Every one of these was hardcoded English while a locale toggle sat on screen.
  await expect(page.getByRole("heading", { name: "Chọn cách xác thực" })).toBeVisible();
  await expect(page.getByText("Hoàn tất một giao thức ZK độc lập để đăng nhập.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Không dùng được factor nào ở trên?" })).toBeVisible();
  await page.getByRole("button", { name: "zkAuth", exact: true }).click();
  await expect(page.getByRole("button", { name: "Xác thực bằng zkAuth" })).toBeVisible();
  await expect(page.getByText(/đổi sau \d+ giây/)).toBeVisible();

  await page.evaluate(() => localStorage.removeItem("blockmfa-locale"));
});

test.afterEach(async ({ page }) => {
  await page.evaluate(() => localStorage.removeItem("blockmfa-locale")).catch(() => {});
});
