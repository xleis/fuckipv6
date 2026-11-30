import assert from "node:assert/strict";
import { chromium } from "playwright";

const url = process.env.FUCKIPV6_E2E_URL;
const code = process.env.FUCKIPV6_E2E_BOOTSTRAP_CODE;
assert(url && code);

const browser = await chromium.launch();
try {
  const context = await browser.newContext({ locale: "en-US" });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.on("response", (response) => {
    if (response.status() >= 400) {
      console.error(response.status(), response.request().method(), new URL(response.url()).pathname);
    }
  });
  page.on("pageerror", (error) => console.error(error.message));
  await page.goto(url);
  await page.locator("#bootstrap-code").fill(code);
  await page.locator("#start-owner-setup").click();
  await page.locator("#recovery-code").waitFor({ state: "visible" });
  assert((await page.locator("#recovery-code").textContent()).trim());
  await page.locator("#recovery-saved").check();
  await page.locator("#confirm-recovery").click();

  const status = async () => (await context.request.get(`${url}/api/v1/auth/session`)).json();
  const withoutPassword = page.getByRole("button", { name: "Continue without a password" });
  const loginResponse = page.waitForResponse(
    (response) => new URL(response.url()).pathname === "/api/v1/auth/password/login",
  );
  await withoutPassword.click();
  assert.equal((await loginResponse).status(), 200);
  await page.getByRole("button", { name: "Settings", exact: true }).waitFor();
  const oldCookie = (await context.cookies()).find((cookie) => cookie.httpOnly);
  assert(oldCookie);

  async function settings() {
    await page.getByRole("button", { name: "Settings", exact: true }).click();
    return page.locator(".owner-password-form");
  }
  async function signOut() {
    const result = await context.request.post(`${url}/api/v1/auth/logout`);
    assert.equal(result.status(), 204);
    await page.reload();
  }
  const form = await settings();
  await form.getByLabel("New password", { exact: true }).fill("initial test password");
  await form.getByLabel("Confirm new password").fill("initial test password");
  async function submitPassword(button) {
    const response = page.waitForResponse((result) =>
      new URL(result.url()).pathname === "/api/v1/auth/password" && result.request().method() === "PUT",
    );
    await form.getByRole("button", { name: button }).click();
    const result = await response;
    assert.equal(result.status(), 200, `${button} failed: ${await result.text()}`);
  }
  await submitPassword("Set password");
  await form.getByText("Password saved.").waitFor();
  const replay = await fetch(`${url}/api/v1/auth/session`, {
    headers: { Cookie: `${oldCookie.name}=${oldCookie.value}` },
  });
  assert.equal((await replay.json()).authenticated, false);

  await signOut();
  const password = page.getByLabel("Owner password", { exact: true });
  await password.fill("incorrect test password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByText("Incorrect password.", { exact: true }).waitFor();
  await password.fill("initial test password");
  await password.press("Enter");
  await settings();
  await form.getByLabel("Current password").fill("initial test password");
  await form.getByLabel("New password", { exact: true }).fill("changed test password");
  await form.getByLabel("Confirm new password").fill("changed test password");
  await submitPassword("Change password");
  await form.getByText("Password saved.").waitFor();

  await form.getByLabel("Current password").fill("changed test password");
  await submitPassword("Clear password");
  await form.getByText("Password cleared. Local sign-in no longer requires a password.").waitFor();
  assert.equal((await status()).password_configured, false);
  await signOut();
  await withoutPassword.click();
  await page.getByRole("button", { name: "Settings", exact: true }).waitFor();
  assert.equal((await status()).authenticated, true);
} finally {
  await browser.close();
}
