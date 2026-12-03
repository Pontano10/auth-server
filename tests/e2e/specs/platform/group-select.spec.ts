import { createHash, randomBytes } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { ISSUER, ORIGIN, signIn } from '../../support/platform/auth';

// Multigrupo P2.22 (docs/MULTIGRUPO.md): a client in mode CHOOSE signs in a person who belongs
// to two groups. The login shows the selector after the consent; the chosen group is the active
// group of the token. The selector is driven with the keyboard, as a screen reader user would.
const redirectUri = `${ORIGIN}/demo/callback`;

test('el login pide elegir grupo y el token lleva el grupo elegido', async ({ page, request }) => {
  page.setDefaultTimeout(15_000);
  const verifier = randomBytes(32).toString('base64url');
  const state = randomBytes(16).toString('base64url');
  const authorize = new URL(`${ISSUER}/authorize`);
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: 'groups-spa',
    redirect_uri: redirectUri,
    scope: 'openid profile',
    state,
    nonce: randomBytes(16).toString('base64url'),
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
  }).toString();

  await page.goto(authorize.toString());
  await signIn(page, 'groups-e2e');
  await page.waitForURL((url) => /group-select/.test(url.pathname));

  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Elige con qué grupo entrar');
  const group = page.getByRole('group', { name: 'Grupo' });
  const north = group.getByRole('radio', { name: 'Sede Norte' });
  const south = group.getByRole('radio', { name: 'Sede Sur' });
  await expect(north).toBeChecked();
  await expect(north).toBeFocused();
  // Codes are shown only to tell apart groups with the same name.
  await expect(group).not.toContainText('e2e-norte');

  await page.keyboard.press('ArrowDown');
  await expect(south).toBeChecked();
  await page.getByRole('button', { name: 'Continuar' }).click();

  await page.waitForURL((url) => url.href.startsWith(redirectUri));
  const callback = new URL(page.url());
  expect(callback.searchParams.get('state')).toBe(state);
  const response = await request.post(`${ISSUER}/token`, {
    form: {
      grant_type: 'authorization_code',
      code: callback.searchParams.get('code')!,
      redirect_uri: redirectUri,
      client_id: 'groups-spa',
      code_verifier: verifier,
    },
  });
  expect(response.status(), await response.text()).toBe(200);
  const tokens = (await response.json()) as { scope?: string };
  expect(tokens.scope?.split(' ')).toContain('group:e2e-sur');
});
