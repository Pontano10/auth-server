import { createHash, randomBytes } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { ISSUER, ORIGIN } from '../../support/platform/auth';
import { receiveEmail } from '../../support/mailpit';

// STARGOLD AS-1 / P2.19 (docs/REGISTRO_ABIERTO.md): a new person creates an account from the
// login of an app with open registration and, opening the mailed link in the same browser,
// comes back to the app already signed in. In another browser the account is created but no
// session is started there.
const callback = `${ORIGIN}/demo/callback`;
const password = 'Registro-Abierto-2026!';

function authorizeUrl(state: string): string {
  const url = new URL(`${ISSUER}/authorize`);
  url.search = new URLSearchParams({
    response_type: 'code',
    client_id: 'demo-spa',
    redirect_uri: callback,
    scope: 'openid profile',
    state,
    code_challenge: createHash('sha256').update(randomBytes(32).toString('base64url')).digest('base64url'),
    code_challenge_method: 'S256',
  }).toString();
  return url.toString();
}

async function askForLink(page: Page, email: string): Promise<string> {
  await page.goto(authorizeUrl(randomBytes(16).toString('base64url')));
  const create = page.getByRole('link', { name: 'Crear cuenta' });
  await expect(create).toBeVisible();
  await create.click();
  await page.getByLabel('Correo electrónico').fill(email);
  const startedAt = Date.now();
  await page.getByRole('button', { name: 'Enviar enlace' }).click();
  const mail = await receiveEmail(email, 'Confirma tu correo en', startedAt);
  const link = `${mail.Text ?? ''}\n${mail.HTML ?? ''}`.match(
    /https?:\/\/[^\s"<>]+\/register\.html#[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}/,
  )?.[0];
  if (!link) throw new Error('El correo de alta no contiene el enlace esperado.');
  return link;
}

async function choose(page: Page, username: string): Promise<void> {
  await page.getByLabel('Nombre de usuario', { exact: true }).fill(username);
  await page.getByLabel('Contraseña', { exact: true }).fill(password);
  await page.getByLabel('Repetir contraseña').fill(password);
  await page.getByRole('button', { name: 'Crear cuenta' }).click();
}

test('el alta abierta vuelve autenticada a la aplicación en el mismo navegador', async ({ page }) => {
  page.setDefaultTimeout(15_000);
  const suffix = Date.now().toString(36);
  const link = await askForLink(page, `alta-${suffix}@example.test`);
  await page.goto(link);
  await choose(page, `alta-${suffix}`);
  await page.waitForURL((url) => url.href.startsWith(callback) || /consent/.test(url.pathname));
  if (/consent/.test(new URL(page.url()).pathname))
    await page.getByRole('button', { name: 'Aceptar', exact: true }).click();
  await page.waitForURL((url) => url.href.startsWith(callback));
  expect(new URL(page.url()).searchParams.get('code')).toBeTruthy();
});

test('en otro navegador el alta crea la cuenta sin iniciar sesión', async ({ page, browser }) => {
  page.setDefaultTimeout(15_000);
  const suffix = Date.now().toString(36);
  const link = await askForLink(page, `otro-${suffix}@example.test`);
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const other = await context.newPage();
  other.setDefaultTimeout(15_000);
  await other.goto(link);
  await choose(other, `otro-${suffix}`);
  await expect(other.locator('#registerMessage')).toContainText('Vuelve a tu aplicación e inicia sesión');
  expect(new URL(other.url()).pathname).toMatch(/register\.html$/);
  await context.close();
});
