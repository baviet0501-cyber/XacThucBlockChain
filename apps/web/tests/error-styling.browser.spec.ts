import { expect, test } from "@playwright/test";

/**
 * Tailwind v4 emits nothing at all for a colour name that is not a theme token,
 * so a typo or a missing ramp degrades silently: the class stays in the markup,
 * the rule never exists, and the element inherits ordinary body text. Every
 * error affordance in the app used `danger-*` before that ramp was defined, so
 * form errors rendered in body colour and the SecurityPage warning cards lost
 * their tint and border. Nothing failed — it just stopped looking like an error.
 */

/** Every danger shade referenced anywhere in src/, as of this test. */
const USED_DANGER_SHADES = [50, 200, 500, 600];

test("the danger ramp resolves to real colours", async ({ page }) => {
  await page.goto("/");
  const resolved = await page.evaluate((shades) => {
    const root = getComputedStyle(document.documentElement);
    return shades.map((shade) => [shade, root.getPropertyValue(`--color-danger-${shade}`).trim()]);
  }, USED_DANGER_SHADES);

  for (const [shade, value] of resolved) {
    expect(value, `--color-danger-${shade} must be defined`).not.toBe("");
  }
});

test("a form error is rendered in the danger colour, not body text", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountLogin("both"));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByRole("button", { name: "zkAuth" }).click();
  // Long enough to satisfy `required`, short enough to fail the six-digit check.
  await page.getByLabel("Authenticator code").fill("123");
  await page.getByRole("button", { name: "Verify with zkAuth" }).click();

  const alert = page.getByRole("alert");
  await expect(alert).toBeVisible();

  const { errorColour, bodyColour, dangerColour } = await page.evaluate(() => {
    const el = document.querySelector('[role="alert"]')!;
    return {
      errorColour: getComputedStyle(el).color,
      bodyColour: getComputedStyle(document.body).color,
      dangerColour: getComputedStyle(document.documentElement)
        .getPropertyValue("--color-danger-600")
        .trim(),
    };
  });

  expect(errorColour).not.toBe(bodyColour);
  // #dc2626 — assert the resolved paint, so a token pointing at the wrong ramp
  // is caught as well as a missing one.
  expect(dangerColour.toLowerCase()).toBe("#dc2626");
  expect(errorColour).toBe("rgb(220, 38, 38)");
});
