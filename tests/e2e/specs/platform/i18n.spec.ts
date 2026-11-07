import { expect, test } from '@playwright/test';
import { ISSUER } from '../../support/platform/auth';

async function watched(browser: import('@playwright/test').Browser, locale: string) {
  const context = await browser.newContext({ locale });
  const page = await context.newPage();
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.text().includes('Content Security Policy')) errors.push(message.text());
  });
  return { context, page, errors };
}

test('un navegador en español ve las pantallas en español y puede pasar a inglés', async ({
  browser,
}) => {
  const { context, page, errors } = await watched(browser, 'es-ES');
  await page.goto(`${ISSUER}/login.html`);
  await expect(page.locator('h1')).toHaveText('Iniciar sesión');
  await expect(page.locator('html')).toHaveAttribute('lang', 'es');

  await page.goto(`${ISSUER}/login.html?lang=en`);
  await expect(page.locator('h1')).toHaveText('Sign in');
  await expect(page.locator('#username')).toHaveAttribute('placeholder', 'your.username');

  // The choice is remembered and the toggle goes back to Spanish.
  await page.goto(`${ISSUER}/login.html`);
  await expect(page.locator('h1')).toHaveText('Sign in');
  await page.getByRole('button', { name: 'Español' }).click();
  await expect(page.locator('h1')).toHaveText('Iniciar sesión');
  expect(errors).toEqual([]);
  await context.close();
});

test('cualquier otro idioma del navegador cae en inglés y el botón vuelve al español', async ({
  browser,
}) => {
  for (const locale of ['en-US', 'fr-FR']) {
    const { context, page, errors } = await watched(browser, locale);
    await page.goto(`${ISSUER}/login.html`);
    await expect(page.locator('h1')).toHaveText('Sign in');
    await expect(page.locator('html')).toHaveAttribute('lang', 'en');
    await page.getByRole('button', { name: 'Español' }).click();
    await expect(page.locator('h1')).toHaveText('Iniciar sesión');
    expect(errors).toEqual([]);
    await context.close();
  }
});
