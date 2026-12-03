import { expect, test } from '@playwright/test';
import { ISSUER } from '../../support/platform/auth';
import { extractInvitationLink, receiveEmail } from '../../support/mailpit';

// P2.29 (AFORIA AF-9, docs/ADMINISTRACION_POR_MAQUINAS.md): a machine invites, with
// allowExisting, an address that already has a verified account. The person opens the mailed
// link in a browser without a session and is offered «Aceptar el acceso» instead of the
// account form; accepting adds the role and spends the link. Nothing is called behind the
// browser's back after the invitation itself.
const email = 'mail-join-e2e@example.test';

async function machineToken(): Promise<string> {
  const response = await fetch(`${ISSUER}/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${Buffer.from('demo-maquina:demo-api-e2e-secret').toString('base64')}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ grant_type: 'client_credentials', scope: 'users.invite' }),
  });
  if (!response.ok) throw new Error(`El token de máquina respondió HTTP ${response.status}.`);
  return ((await response.json()) as { access_token: string }).access_token;
}

test('una invitación por máquina a un correo con cuenta se acepta sin crear otra', async ({
  browser,
}) => {
  const token = await machineToken();
  const startedAt = Date.now();
  const invited = await fetch(`${ISSUER}/provision/apps/DEMO/invitations`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, role: 'reader', allowExisting: true }),
  });
  expect(invited.status).toBe(201);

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
  await expect(page.locator('#invitationMessage')).toContainText('Acceso aceptado');
  await expect(accept).toBeHidden();
  expect(rejected).toEqual([]);

  // The link is spent.
  const again = await context.newPage();
  again.setDefaultTimeout(15_000);
  await again.goto(link);
  await expect(again.getByRole('button', { name: 'Aceptar el acceso' })).toBeHidden();
  await context.close();
});
