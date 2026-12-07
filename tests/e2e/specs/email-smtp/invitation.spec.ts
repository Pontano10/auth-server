import { expect, test } from '@playwright/test';
import { portalLogin } from '../../support/platform/auth';
import { extractInvitationLink, receiveEmail } from '../../support/mailpit';

// The whole journey as a person lives it: an administrator invites from the portal, the mail
// arrives by SMTP and the invited person opens the link in a browser that has no session.
// Nothing is called behind the browser's back, so what the browser really sends (Origin,
// Referer, cookies) is what the server receives.
test('una invitación enviada desde el portal crea la cuenta y deja corregir sin reabrir el enlace', async ({
  page,
  browser,
}) => {
  const suffix = Date.now().toString(36);
  const email = `invitada-${suffix}@example.test`;
  const username = `invitada-${suffix}`;
  const password = 'Invitada-Correcta-2026!';

  await portalLogin(page);
  page.setDefaultTimeout(15_000);
  await page.getByRole('link', { name: 'Usuarios', exact: true }).click();
  const startedAt = Date.now();
  // Inviting opens a dialog over the user list.
  await page.getByRole('button', { name: 'Invitar por correo', exact: true }).click();
  const card = page.getByRole('dialog', { name: 'Invitar por correo' }).locator('app-invitations');
  await card.getByLabel('Correo').fill(email);
  await card.getByRole('button', { name: 'Enviar invitación' }).click();
  await expect(card.getByRole('status')).toContainText(`Invitación enviada a ${email}`);

  const link = extractInvitationLink(await receiveEmail(email, 'Te han invitado a', startedAt));

  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const guest = await context.newPage();
  // A step that cannot find its element fails by itself, naming the step, instead of
  // running into the test timeout.
  guest.setDefaultTimeout(15_000);
  const rejected: string[] = [];
  guest.on('response', (response) => {
    if (response.status() === 403) rejected.push(`${response.status()} ${response.url()}`);
  });
  await guest.goto(link);
  // The secret leaves the address bar but stays in the page.
  expect(new URL(guest.url()).hash).toBe('');
  await expect(guest.locator('#invitationPolicy li').first()).toBeVisible();

  // A password that breaks the policy is stopped in the page and nothing is lost.
  await guest.getByLabel('Nombre de usuario', { exact: true }).fill(username);
  await guest.getByLabel('Contraseña', { exact: true }).fill('corta');
  await guest.getByLabel('Repetir contraseña').fill('corta');
  await guest.getByRole('button', { name: 'Crear cuenta' }).click();
  await expect(guest.locator('#invitationPasswordError')).toBeVisible();
  await expect(guest.getByLabel('Nombre de usuario', { exact: true })).toHaveValue(username);

  // A username the server refuses comes back as a field error, with the form still usable.
  await guest.getByLabel('Nombre de usuario', { exact: true }).fill('superadmin-e2e');
  await guest.getByLabel('Contraseña', { exact: true }).fill(password);
  await guest.getByLabel('Repetir contraseña').fill(password);
  await guest.getByRole('button', { name: 'Crear cuenta' }).click();
  await expect(guest.locator('#invitationUsernameError')).toBeVisible();
  await expect(guest.locator('#acceptInvitation')).toBeVisible();

  // Same page, same link: correcting the field creates the account.
  await guest.getByLabel('Nombre de usuario', { exact: true }).fill(username);
  await guest.getByRole('button', { name: 'Crear cuenta' }).click();
  const completed = guest.getByRole('heading', { name: 'Cuenta creada' });
  await expect(completed).toBeFocused();
  await expect(guest.getByRole('status')).toContainText('inicia sesión con la cuenta que acabas de crear');
  await expect(guest.getByRole('link', { name: 'Abrir el portal de cuenta' }))
    .toHaveAttribute('href', 'portal-admin/');
  await guest.reload();
  await expect(completed).toBeVisible();
  await expect(guest.getByText('El enlace no es válido', { exact: false })).toBeHidden();
  expect(rejected).toEqual([]);

  // The link is spent. A new tab: going to the same address with only the fragment changed
  // would not reload the page.
  const again = await context.newPage();
  again.setDefaultTimeout(15_000);
  await again.goto(link);
  await again.getByLabel('Nombre de usuario', { exact: true }).fill(`${username}-2`);
  await again.getByLabel('Contraseña', { exact: true }).fill(password);
  await again.getByLabel('Repetir contraseña').fill(password);
  await again.getByRole('button', { name: 'Crear cuenta' }).click();
  await expect(again.locator('#invitationMessage')).toContainText('El enlace no es válido');
  await context.close();
});
