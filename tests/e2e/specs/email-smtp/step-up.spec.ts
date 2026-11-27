import { createHash, randomBytes } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { ISSUER, ORIGIN, PASSWORD } from '../../support/platform/auth';
import { waitForLoginBudget } from '../../support/platform/login-budget';
import { extractMfaCode, receiveEmail } from '../../support/mailpit';

const MFA_EMAIL = 'urn:construk:acr:mfa-email';
const callback = `${ORIGIN}/demo/callback`;

// Contract of docs/STEP_UP_PARA_CLIENTES.md: a client asks for a recent authentication with
// password + mailed code for a user whose policy demands no second factor, and checks the result.
test('un cliente exige autenticación reciente con contraseña y código por correo', async ({
  page,
  request,
}) => {
  const metadata = await (await request.get(`${ISSUER}/.well-known/openid-configuration`)).json();
  expect(metadata.acr_values_supported).toContain(MFA_EMAIL);

  const verifier = randomBytes(32).toString('base64url');
  const state = randomBytes(16).toString('base64url');
  const authorize = new URL(`${ISSUER}/authorize`);
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: 'identity-test-spa',
    redirect_uri: callback,
    scope: 'openid profile email',
    state,
    nonce: randomBytes(16).toString('base64url'),
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
    max_age: '0',
    acr_values: MFA_EMAIL,
  }).toString();

  const requestedAt = Math.floor(Date.now() / 1000);
  await page.goto(authorize.toString());
  await expect(page.locator('#username')).toBeVisible();
  await page.locator('#username').fill('mail-verification-e2e');
  await page.locator('#password').fill(PASSWORD);
  await waitForLoginBudget('mail-verification-e2e');
  const startedAt = Date.now();
  await page.locator('#submitBtn').click();
  // This user has no mandatory second factor: only the request makes the server ask for one.
  await page.waitForURL((url) => /\/mfa(?:\.html)?$/.test(url.pathname));

  const email = await receiveEmail(
    'mail-verification-e2e@example.test',
    'es tu código de inicio de sesión de construk.es',
    startedAt,
  );
  await page.locator('#code').fill(extractMfaCode(email));
  await page.getByRole('button', { name: 'Confirmar', exact: true }).click();
  await page.waitForURL(
    (url) => url.href.startsWith(callback) || /consent/.test(url.pathname),
  );
  if (/consent/.test(new URL(page.url()).pathname))
    await page.getByRole('button', { name: 'Aceptar', exact: true }).click();
  await page.waitForURL((url) => url.href.startsWith(callback));

  const redirected = new URL(page.url());
  expect(redirected.searchParams.get('state')).toBe(state);
  const response = await request.post(`${ISSUER}/token`, {
    form: {
      grant_type: 'authorization_code',
      code: redirected.searchParams.get('code')!,
      redirect_uri: callback,
      client_id: 'identity-test-spa',
      code_verifier: verifier,
    },
  });
  expect(response.status(), await response.text()).toBe(200);
  const tokens = (await response.json()) as { id_token: string };
  const claims = JSON.parse(
    Buffer.from(tokens.id_token.split('.')[1], 'base64url').toString('utf8'),
  ) as { acr: string; amr: string[]; auth_time: number };
  expect(claims.acr).toBe(MFA_EMAIL);
  expect(claims.amr).toEqual(expect.arrayContaining(['pwd', 'mfa', 'otp']));
  // Clock skew between the runner and the server stays well under this margin.
  expect(claims.auth_time).toBeGreaterThanOrEqual(requestedAt - 60);
});
