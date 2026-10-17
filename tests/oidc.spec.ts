import { expect, test } from '@playwright/test';
import { ISSUER, ORIGIN, PORTAL, portalLogin } from './support/auth';

test('el discovery publica el emisor y endpoints dentro de su origen', async ({ request }) => {
  const response = await request.get(`${ISSUER}/.well-known/openid-configuration`);
  expect(response.status()).toBe(200);
  const metadata = await response.json();
  expect(metadata.issuer).toBe(ISSUER);
  for (const key of ['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint'])
    expect(new URL(metadata[key]).origin, key).toBe(ORIGIN);
  expect(metadata.code_challenge_methods_supported).toContain('S256');

  const jwks = await (await request.get(metadata.jwks_uri)).json();
  expect(jwks.keys.some((key: { alg: string }) => key.alg === 'RS256')).toBe(true);
});

test('login OIDC del portal con PKCE S256, sin tokens persistidos ni fallos CSP', async ({
  page,
}) => {
  const errors: string[] = [];
  const authorizations: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.text().includes('Content Security Policy')) errors.push(message.text());
  });
  page.on('request', (request) => {
    if (request.url().includes('/authorize?')) authorizations.push(request.url());
  });
  const exchanged = page.waitForResponse(
    (response) => new URL(response.url()).pathname === '/auth-server/token' && response.ok(),
  );

  await portalLogin(page);

  const issued = (await (await exchanged).json()) as { access_token: string; id_token: string };
  expect(issued.access_token).toBeTruthy();
  expect(issued.id_token.split('.')).toHaveLength(3);
  const authorize = new URL(authorizations[0]);
  expect(authorize.searchParams.get('client_id')).toBe('portal-admin-spa');
  expect(authorize.searchParams.get('code_challenge_method')).toBe('S256');
  expect(page.url()).not.toContain('code=');
  const persisted = await page.evaluate(() => ({ ...localStorage, ...sessionStorage }));
  expect(persisted).toEqual({});
  expect(errors).toEqual([]);
});

test('una ruta protegida del portal sin sesión vuelve al login', async ({ page }) => {
  await page.goto(PORTAL + 'app/apps/DEMO');
  await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`${PORTAL}login$`));
});

test('logout cierra la sesión del portal en el servidor', async ({ page }) => {
  await portalLogin(page);
  await page.getByRole('button', { name: 'Cerrar sesion', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Cerrar sesión' })).toBeVisible();
  await page.locator('button[type=submit], form button').click();
  await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
  // A new SSO login must ask for credentials again.
  await page.getByRole('button', { name: 'Entrar con SSO' }).click();
  await expect(page.locator('input[name=username]')).toBeVisible();
});
