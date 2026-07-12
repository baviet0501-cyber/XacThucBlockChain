import { expect, test } from "@playwright/test";

test("password reset ignores a development OTP supplied at runtime", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountForgotPassword(true));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByRole("button", { name: "Request reset code" }).click();
  await expect(page.getByText(/Development OTP:/)).toHaveCount(0);
  await expect(page.getByLabel("One-time password")).toHaveValue("");
  await expect(page.locator("body")).not.toContainText("123456");
  await page.getByLabel("One-time password").fill("123456");
  await page.getByLabel("New password").fill("NewSecurePass123");
  await page.getByRole("button", { name: "Reset password" }).click();

  const state = await page.evaluate(() => window.__independentZkHarness!);
  expect(state.calls).toEqual(["password-reset.request", "password-reset.confirm"]);
  expect(state.resetConfirmation).toEqual({ email: "user@example.test", otp: "123456", password: "NewSecurePass123" });
});

test("password reset accepts a clean request response", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountForgotPassword(false));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByRole("button", { name: "Request reset code" }).click();
  await expect(page.getByLabel("One-time password")).toBeVisible();
  await expect(page.getByText(/Development OTP:/)).toHaveCount(0);
});

test("the application has no lost-wallet recovery route", async ({ page }) => {
  await page.route("**/v1/auth/refresh", (route) => route.fulfill({ status: 401, body: "{}" }));
  await page.goto("/recover-wallet");
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByText(/recover.*wallet/i)).toHaveCount(0);
});
