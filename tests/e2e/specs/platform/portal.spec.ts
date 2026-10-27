import { expect, test } from '@playwright/test';
import { portalLogin } from '../../support/platform/auth';

test('el superadministrador ve la administración global y la aplicación de ejemplo', async ({
  page,
}) => {
  await portalLogin(page, 'superadmin-e2e');
  await expect(page.getByRole('link', { name: 'Usuarios', exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Seguridad', exact: true })).toBeVisible();
  await page.getByRole('link', { name: 'Apps', exact: true }).click();
  await expect(page.locator('.app-row').filter({ hasText: 'API de ejemplo e2e' })).toBeVisible();
});

test('el administrador de aplicación solo ve su aplicación y sin escrituras globales', async ({
  page,
}) => {
  await portalLogin(page, 'admin-e2e');
  await expect(page.getByRole('link', { name: 'Usuarios', exact: true })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Seguridad', exact: true })).toHaveCount(0);
  await page.locator('.app-row').filter({ hasText: 'API de ejemplo e2e' }).click();
  await page.getByRole('button', { name: 'Roles', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Crear', exact: true })).toHaveCount(0);
});
