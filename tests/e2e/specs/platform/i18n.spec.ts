import { expect, test } from '@playwright/test';
import { ISSUER } from '../../support/platform/auth';

test('las pantallas alojadas se muestran en español por defecto y en inglés con ?lang=en', async ({
  browser,
}) => {
  const context = await browser.newContext({ locale: 'es-ES' });
  const page = await context.newPage();
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.text().includes('Content Security Policy')) errors.push(message.text());
  });

  await page.goto(`${ISSUER}/login.html`);
  await expect(page.locator('h1')).toHaveText('Iniciar sesión');
  await expect(page.locator('html')).toHaveAttribute('lang', 'es');

  await page.goto(`${ISSUER}/login.html?lang=en`);
  await expect(page.locator('h1')).toHaveText('Sign in');
  await expect(page.locator('#username')).toHaveAttribute('placeholder', 'your.username');
  await expect(page.locator('html')).toHaveAttribute('lang', 'en');

  // The choice is remembered and the toggle goes back to Spanish.
  await page.goto(`${ISSUER}/login.html`);
  await expect(page.locator('h1')).toHaveText('Sign in');
  await page.getByRole('button', { name: 'Español' }).click();
  await expect(page.locator('h1')).toHaveText('Iniciar sesión');
  expect(errors).toEqual([]);
  await context.close();
});
