import { type APIRequestContext, expect, test } from '@playwright/test';
import { ISSUER } from '../../support/platform/auth';
import { extractInvitationLink, receiveEmail } from '../../support/mailpit';

// P2.29 (AFORIA AF-9, docs/ADMINISTRACION_POR_MAQUINAS.md): a machine invites, with
// allowExisting, an address that already has a verified account. The person opens the mailed
// link in a browser without a session and is offered «Aceptar el acceso» instead of the
// account form; accepting adds the role and spends the link. Nothing is called behind the
// browser's back after the invitation itself.
const email = 'mail-join-e2e@example.test';

// The project trusts the stack's self-signed certificate only through Playwright's own request
// context; Node's global fetch would reject it.
async function machineToken(request: APIRequestContext): Promise<string> {
  const response = await request.post(`${ISSUER}/token`, {
    headers: {
      Authorization: `Basic ${Buffer.from('demo-maquina:demo-api-e2e-secret').toString('base64')}`,
    },
    form: { grant_type: 'client_credentials', scope: 'users.invite' },
  });
  expect(response.status(), await response.text()).toBe(200);
  return ((await response.json()) as { access_token: string }).access_token;
}

test('una invitación por máquina a un correo con cuenta se acepta sin crear otra', async ({
  browser,
  request,
}) => {
  const token = await machineToken(request);
  const startedAt = Date.now();
  const invited = await request.post(`${ISSUER}/provision/apps/DEMO/invitations`, {
    headers: { Authorization: `Bearer ${token}` },
    data: { email, role: 'reader', allowExisting: true },
  });
  expect(invited.status(), await invited.text()).toBe(201);

  const link = extractInvitationLink(await receiveEmail(email, 'Te han invitado a', startedAt));

  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  const rejected: string[] = [];
  page.on('response', (response) => {
    if (response.status() === 403) rejected.push(`${response.status()} ${response.url()}`);
  });
  await page.goto(link);
  expect(new URL(page.url()).hash).toBe('');

  // The account form stays hidden: the address already has an account.
  const accept = page.getByRole('button', { name: 'Aceptar el acceso' });
  await expect(accept).toBeVisible();
  await expect(accept).toBeFocused();
  await expect(page.getByLabel('Contraseña', { exact: true })).toBeHidden();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Aceptar el acceso');

  await accept.click();
  await expect(page.getByRole('heading', { name: 'Acceso aceptado' })).toBeFocused();
  await expect(page.getByRole('status')).toContainText('inicia sesión con tu cuenta habitual');
  await expect(accept).toBeHidden();
  expect(rejected).toEqual([]);

  // The link is spent.
  const again = await context.newPage();
  again.setDefaultTimeout(15_000);
  await again.goto(link);
  await expect(again.getByRole('button', { name: 'Aceptar el acceso' })).toBeHidden();
  await context.close();
});
