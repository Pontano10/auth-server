import { createHash, randomBytes } from "node:crypto";
import { APIRequestContext, expect, Page } from "@playwright/test";
import { waitForLoginBudget } from "./login-budget";

export const ORIGIN = process.env["E2E_ORIGIN"] ?? "http://localhost:8080";
export const ISSUER = `${ORIGIN}/auth-server`;
export const PORTAL = "/auth-server/portal-admin/";
// Test-only password of every seeded user (scripts/seed.mjs).
export const PASSWORD = "PortalE2e!2026";

/** Fills the OP login form and accepts the consent screen when it appears. */
export async function signIn(
  page: Page,
  username: string,
  password = PASSWORD,
): Promise<void> {
  await expect(page.locator("input[name=username]")).toBeVisible();
  await page.locator("input[name=username]").fill(username);
  await page.locator("input[name=password]").fill(password);
  await waitForLoginBudget(username);
  await page.locator("button[type=submit]").click();
  await page.waitForURL((url) => !/\/login(\.html)?$/.test(url.pathname));
  if (/consent/.test(new URL(page.url()).pathname))
    await page.getByRole("button", { name: "Aceptar", exact: true }).click();
}

/** Signs in to portal-admin through the SSO button. */
export async function portalLogin(
  page: Page,
  username = "superadmin-e2e",
): Promise<void> {
  await page.goto(PORTAL + "login");
  await page.getByRole("button", { name: "Entrar con SSO" }).click();
  await signIn(page, username);
  await expect(
    page.getByRole("link", { name: "Mi perfil", exact: true }),
  ).toBeVisible();
}

const base64url = (value: Buffer) => value.toString("base64url");

/**
 * Authorization Code + PKCE for the public demo-spa client (audience DEMO_API): drives the
 * login in the browser, intercepts the redirect and exchanges the code for tokens.
 */
export async function demoTokens(
  page: Page,
  request: APIRequestContext,
  username: string,
): Promise<{ access_token: string; id_token?: string; scope?: string }> {
  const verifier = base64url(randomBytes(32));
  const state = base64url(randomBytes(16));
  const redirectUri = `${ORIGIN}/demo/callback`;
  const authorize = new URL(`${ISSUER}/authorize`);
  authorize.search = new URLSearchParams({
    response_type: "code",
    client_id: "demo-spa",
    redirect_uri: redirectUri,
    scope: "openid profile",
    state,
    nonce: base64url(randomBytes(16)),
    code_challenge: base64url(createHash("sha256").update(verifier).digest()),
    code_challenge_method: "S256",
  }).toString();

  await page.goto(authorize.toString());
  await signIn(page, username);
  // The gateway answers the redirect URI with a static page; the code is read from the URL.
  await page.waitForURL((url) => url.href.startsWith(redirectUri));
  const callback = new URL(page.url());
  expect(callback.searchParams.get("state")).toBe(state);
  expect(callback.searchParams.get("code")).toBeTruthy();

  const response = await request.post(`${ISSUER}/token`, {
    form: {
      grant_type: "authorization_code",
      code: callback.searchParams.get("code")!,
      redirect_uri: redirectUri,
      client_id: "demo-spa",
      code_verifier: verifier,
    },
  });
  expect(response.status(), await response.text()).toBe(200);
  return response.json();
}

/** Owns its user identity API calls so mail-verification E2E stays inside the consented owner scope. */
export async function identityTokens(
  page: Page,
  request: APIRequestContext,
  username: string,
  password = PASSWORD,
): Promise<{ access_token: string; id_token?: string; scope?: string }> {
  const verifier = base64url(randomBytes(32));
  const state = base64url(randomBytes(16));
  const redirectUri = `${ORIGIN}/demo/callback`;
  const authorize = new URL(`${ISSUER}/authorize`);
  authorize.search = new URLSearchParams({
    response_type: "code",
    client_id: "identity-test-spa",
    redirect_uri: redirectUri,
    scope: "openid profile email",
    state,
    nonce: base64url(randomBytes(16)),
    code_challenge: base64url(createHash("sha256").update(verifier).digest()),
    code_challenge_method: "S256",
    prompt: "consent",
  }).toString();

  await page.goto(authorize.toString());
  await signIn(page, username, password);
  await page.waitForURL((url) => url.href.startsWith(redirectUri));
  const callback = new URL(page.url());
  expect(callback.searchParams.get("state")).toBe(state);
  const response = await request.post(`${ISSUER}/token`, {
    form: {
      grant_type: "authorization_code",
      code: callback.searchParams.get("code")!,
      redirect_uri: redirectUri,
      client_id: "identity-test-spa",
      code_verifier: verifier,
    },
  });
  expect(response.status()).toBe(200);
  return response.json();
}
