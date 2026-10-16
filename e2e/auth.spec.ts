import { expect, Page, test } from '@playwright/test';

const root = '/auth-server/portal-admin/';
const realServer = process.env['PORTAL_TEST_SERVER'] === 'true';
const tokenFormat = process.env['PORTAL_TEST_TOKEN_FORMAT'] ?? 'OPAQUE';

test.describe('UX de recuperación de factores', () => {
  test.skip(
    realServer,
    'La entrega única y los fallos de transporte se inyectan; el backend se valida por separado.',
  );
  test('entrega respaldos una vez, mueve el foco y Escape elimina los secretos', async ({
    page,
  }) => {
    await page.route('**/admin/user/*/factor-recovery/codes', (route) =>
      route.fulfill({ json: { codes: ['one-time-backup-private'], expiresAt: '2030-01-01' } }),
    );
    await login(page);
    await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
    await page.getByLabel('Entiendo que sustituiré mis respaldos o mi tarjeta').check();
    await page.getByRole('button', { name: 'Generar nuevos respaldos', exact: true }).click();
    const region = page.getByRole('region', { name: 'Códigos de respaldo nuevos' });
    await expect(region).toBeFocused();
    await expect(region).toContainText('one-time-backup-private');
    expect(
      await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage })),
    ).not.toContain('one-time-backup-private');
    await page.keyboard.press('Escape');
    await expect(region).toHaveCount(0);
    expect(await page.locator('body').innerText()).not.toContain('one-time-backup-private');
  });
  test('explica reautenticación y una respuesta perdida sin reintentar ni divulgar detalles', async ({
    page,
  }) => {
    let posts = 0;
    await page.route('**/admin/user/*/factor-recovery/codes', (route) => {
      posts++;
      return route.fulfill({
        status: posts === 1 ? 403 : 503,
        json: { error: 'reauthentication_required', detail: 'PRIVATE_INTERNAL_DETAIL' },
      });
    });
    await login(page);
    await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
    for (const text of ['Vuelve a autenticarte', 'Comprueba el estado']) {
      await page.getByLabel('Entiendo que sustituiré mis respaldos o mi tarjeta').check();
      await page.getByRole('button', { name: 'Generar nuevos respaldos', exact: true }).click();
      await expect(page.getByRole('alert')).toContainText(text);
      await expect(page.getByRole('alert')).toBeFocused();
    }
    expect(posts).toBe(2);
    expect(await page.locator('body').innerText()).not.toContain('PRIVATE_INTERNAL_DETAIL');
  });
});

async function startLogin(page: Page): Promise<void> {
  await page.goto(root + 'login');
  await page.getByRole('button', { name: 'Entrar con SSO' }).click();
  await expect(page.locator('input[name=username]')).toBeVisible();
}
async function finishLogin(page: Page, username = 'superadmin-e2e'): Promise<void> {
  await page.locator('input[name=username]').fill(username);
  await page.locator('input[name=password]').fill('PortalE2e!2026');
  const submitted = page.waitForRequest(
    (request) =>
      new URL(request.url()).pathname === (realServer ? '/auth-server/login' : '/fixture/login') &&
      request.method() === 'POST',
  );
  await page.locator('button[type=submit]').click();
  const request = await submitted;
  expect(request.headers()['origin']).toBe(new URL(request.url()).origin);
  if (realServer) {
    await page.waitForURL(/\/consent(?:\.html)?(?:\?|$)|portal-admin\/app/);
    if (new URL(page.url()).pathname.endsWith('/consent') || page.url().includes('consent.html'))
      await page.getByRole('button', { name: 'Aceptar', exact: true }).click();
  }
}
async function login(page: Page, username = 'superadmin-e2e'): Promise<void> {
  await startLogin(page);
  await finishLogin(page, username);
  await expect(page.getByRole('link', { name: 'Mi perfil', exact: true })).toBeVisible();
}

test('una ruta protegida no acepta una sesión inexistente', async ({ page }) => {
  await page.goto(root + 'app/apps/PROJECT.V1');
  await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`${root}login$`));
});

test('login S256 con firma, perfil y permisos; sin tokens persistidos ni fallos CSP', async ({
  page,
}) => {
  const errors: string[] = [];
  const authorizationRequests: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => {
    if (message.text().includes('Content Security Policy')) errors.push(message.text());
  });
  page.on('request', (request) => {
    if (request.url().includes('/authorize?')) authorizationRequests.push(request.url());
  });
  const exchanged = page.waitForResponse(
    (response) => new URL(response.url()).pathname === '/auth-server/token' && response.ok(),
  );
  await login(page);
  const issued = (await (await exchanged).json()) as { access_token: string };
  if (realServer) expect(issued.access_token.split('.').length).toBe(tokenFormat === 'JWT' ? 3 : 1);

  await expect(page.getByRole('link', { name: 'Seguridad', exact: true })).toBeVisible();
  const authorize = new URL(authorizationRequests[0]);
  expect(authorize.searchParams.get('code_challenge_method')).toBe('S256');
  expect(authorize.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
  const persisted = await page.evaluate(() => ({
    local: { ...localStorage },
    session: { ...sessionStorage },
  }));
  expect(persisted.local).toEqual({});
  expect(persisted.session).toEqual({});
  expect(page.url()).not.toContain('code=');
  expect(errors).toEqual([]);
});

test('al recargar se exige reentrada SSO sin recuperar credenciales del navegador', async ({
  page,
}) => {
  await login(page);
  await page.reload();
  await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
});

test('el administrador de aplicación tiene vistas acotadas a sus permisos', async ({ page }) => {
  await login(page, 'admin-e2e');
  await expect(page.getByRole('link', { name: 'Usuarios', exact: true })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Seguridad', exact: true })).toHaveCount(0);
  await page.locator('.app-row').filter({ hasText: 'Aplicación de pruebas' }).click();
  await page.getByRole('button', { name: 'Roles', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Crear', exact: true })).toHaveCount(0);
  await page.getByRole('button', { name: 'Usuarios', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Guardar usuario', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Generar tarjeta', exact: true })).toHaveCount(0);
});

test('una renovación atiende varias llamadas concurrentes sin reutilizar el refresh token', async ({
  page,
}) => {
  const refreshes: string[] = [];
  page.on('request', (request) => {
    if (
      request.url().endsWith('/token') &&
      request.postData()?.includes('grant_type=refresh_token')
    )
      refreshes.push(request.url());
  });
  await login(page);
  await page.clock.install();
  await page.clock.fastForward(3500);
  await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Perfil', exact: true })).toBeVisible();
  expect(refreshes).toHaveLength(1);
});

test('logout revoca, limpia otras pestañas y conserva la confirmación del servidor', async ({
  page,
  context,
}) => {
  await login(page);
  const other = await context.newPage();
  if (!realServer) await login(other);
  else {
    await other.goto(root + 'login');
    await other.getByRole('button', { name: 'Entrar con SSO' }).click();
    await expect(other.getByRole('link', { name: 'Mi perfil', exact: true })).toBeVisible();
  }
  await page.getByRole('button', { name: 'Cerrar sesion', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Cerrar sesión' })).toBeVisible();
  await expect(other.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
  await page.locator('button[type=submit], form button').click();
  await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
});

test('el bloqueo del almacenamiento muestra un error recuperable sin romper la página', async ({
  page,
}) => {
  await page.addInitScript(() =>
    Object.defineProperty(window, 'sessionStorage', {
      get: () => {
        throw new DOMException('Blocked', 'SecurityError');
      },
    }),
  );
  await page.goto(root + 'login');
  await page.getByRole('button', { name: 'Entrar con SSO' }).click();
  await expect(page.getByRole('alert')).toContainText('almacenamiento de sesión');
  await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeEnabled();
});

test('el portal permite navegar en una pantalla móvil sin desbordar el documento', async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await login(page);
  await expect(page.getByRole('link', { name: 'Apps', exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
  await page.screenshot({ path: '.tmp/portal-mobile.png', fullPage: true });
  await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Perfil', exact: true })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(
    true,
  );
});

test('muestra un acceso renovable aunque su token actual haya caducado', async ({ page }) => {
  test.skip(
    realServer,
    'Esta prueba presenta el contrato límite mediante una respuesta controlada.',
  );
  const sessionId = 'renewable-grant';
  let revoked = false;
  await page.route('**/admin/user/*/sessions?*', (route) =>
    route.fulfill({
      json: {
        total: revoked ? 0 : 1,
        page: 0,
        size: 10,
        items: revoked
          ? []
          : [
              {
                id: sessionId,
                clientId: 'cliente-renovable',
                appCode: 'DEMO',
                scopes: ['openid', 'offline_access'],
                createdAt: '2026-01-01T00:00:00Z',
                expiresAt: '2099-01-01T00:00:00Z',
                accessExpiresAt: '2026-01-01T00:00:03Z',
                refreshExpiresAt: '2099-01-01T00:00:00Z',
                renewable: true,
                revoked: false,
                tokenType: 'Bearer',
                lastUsedAt: '2026-01-01T00:00:00Z',
                state: 'REFRESH_ONLY',
                opSessionId: null,
                accessTokenFormat: 'OPAQUE',
                current: false,
              },
            ],
      },
    }),
  );
  await page.route(`**/sessions/${sessionId}/revoke`, (route) => {
    expect(route.request().method()).toBe('POST');
    revoked = true;
    return route.fulfill({ status: 200, json: { currentSessionRevoked: false } });
  });
  await login(page);
  await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
  const row = page.locator(`[data-session-id="${sessionId}"]`);
  await expect(row).toContainText('Permite renovar el acceso');
  await expect(row).toContainText('Renovación disponible hasta:');
  page.once('dialog', (dialog) => dialog.accept());
  await row.getByRole('button', { name: 'Revocar acceso', exact: true }).click();
  await expect(row).toHaveCount(0);
  expect(revoked).toBe(true);
});

test.describe('Administración contra el servidor real', () => {
  test.skip(!realServer, 'Las escrituras se verifican con auth-server y su base H2 efímera.');
  test('conserva el identificador tras renovar y revoca solo el acceso elegido', async ({
    page,
    browser,
    baseURL,
  }) => {
    let refreshToken = '';
    page.on('response', async (response) => {
      if (new URL(response.url()).pathname === '/auth-server/token' && response.ok()) {
        const body = (await response.json()) as { refresh_token?: string };
        if (body.refresh_token) refreshToken = body.refresh_token;
      }
    });
    const sessionResponse = (response: import('@playwright/test').Response) =>
      /\/admin\/user\/[^/]+\/sessions$/.test(new URL(response.url()).pathname) && response.ok();
    await login(page);
    let listed = page.waitForResponse(sessionResponse);
    await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
    const original = (
      (await (await listed).json()) as { items: { id: string; createdAt: string }[] }
    ).items;
    const current = original[0];
    expect(current).toBeDefined();
    await page.clock.install();
    await page.clock.fastForward(3500);
    const refreshed = page.waitForResponse(
      (response) =>
        new URL(response.url()).pathname === '/auth-server/token' &&
        response.request().postData()?.includes('grant_type=refresh_token') === true &&
        response.ok(),
    );
    await page.getByRole('link', { name: 'Apps', exact: true }).click();
    await refreshed;
    listed = page.waitForResponse(sessionResponse);
    await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
    const rotated = (
      (await (await listed).json()) as { items: { id: string; createdAt: string }[] }
    ).items;
    expect(rotated.find((session) => session.id === current.id)?.createdAt).toBe(current.createdAt);
    expect(rotated).toHaveLength(original.length);
    const otherContext = await browser.newContext({ baseURL });
    try {
      const other = await otherContext.newPage();
      await login(other);
      await other.getByRole('link', { name: 'Mi perfil', exact: true }).click();
      const revoked = other.waitForResponse(
        (response) => response.url().endsWith(`/sessions/${current.id}/revoke`) && response.ok(),
      );
      other.once('dialog', (dialog) => dialog.accept());
      await other
        .locator(`[data-session-id="${current.id}"]`)
        .getByRole('button', { name: 'Revocar acceso', exact: true })
        .click();
      await revoked;
      const rejected = await page.context().request.post('/auth-server/token', {
        form: {
          grant_type: 'refresh_token',
          client_id: 'portal-admin-spa',
          refresh_token: refreshToken,
        },
      });
      expect(rejected.status()).toBe(400);
      expect((await rejected.json()) as { error: string }).toMatchObject({
        error: 'invalid_grant',
      });
      await other.getByRole('link', { name: 'Apps', exact: true }).click();
      await expect(
        other.locator('.app-row').filter({ hasText: 'Aplicación de pruebas' }),
      ).toBeVisible();
    } finally {
      await otherContext.close();
    }
  });
  test('guarda roles, audiencias, policies y un cliente público con su audiencia', async ({
    page,
  }) => {
    await login(page);
    await page.locator('.app-row').filter({ hasText: 'Aplicación de pruebas' }).click();
    await page.getByRole('button', { name: 'Roles', exact: true }).click();
    await page.locator('input[name=roleName]').fill('writer-e2e');
    await page.getByRole('button', { name: 'Crear', exact: true }).click();
    await expect(page.locator('.role-list li').filter({ hasText: 'writer-e2e' })).toBeVisible();
    await page.getByRole('button', { name: 'Audiencias', exact: true }).click();
    await page.locator('input[name=aud]').fill('UI_E2E');
    await page
      .locator('form')
      .filter({ has: page.locator('input[name=aud]') })
      .getByRole('button', { name: 'Crear', exact: true })
      .click();
    await expect(page.locator('.role-list li').filter({ hasText: 'UI_E2E' })).toBeVisible();
    await page.locator('input[name=policyPath]').fill('/reports/**');
    await page
      .locator('form')
      .filter({ has: page.locator('input[name=policyPath]') })
      .getByRole('button', { name: 'Crear', exact: true })
      .click();
    await expect(page.locator('.policy-item').filter({ hasText: '/reports/**' })).toBeVisible();
    await page.getByRole('checkbox', { name: 'writer-e2e', exact: true }).check();
    await page.getByRole('button', { name: 'Guardar roles', exact: true }).click();
    await expect(page.locator('.policy-item').filter({ hasText: '/reports/**' })).toContainText(
      'writer-e2e',
    );
    await page.getByRole('button', { name: 'Clientes', exact: true }).click();
    await page.locator('input[name=clientId]').fill('ui-e2e-public');
    await page.locator('select[name=clientTokenFormat]').selectOption('JWT');
    await page.locator('textarea[name=redirectUris]').fill('https://construk.es/callback');
    await page.getByRole('checkbox', { name: 'UI_E2E', exact: true }).check();
    await page.getByRole('button', { name: 'Guardar', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Editar cliente' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Guardar', exact: true })).toBeEnabled();
    await page.getByRole('button', { name: 'Roles', exact: true }).click();
    await page.getByRole('button', { name: 'Clientes', exact: true }).click();
    await page.locator('.client').filter({ hasText: 'ui-e2e-public' }).click();
    await expect(page.getByRole('checkbox', { name: 'UI_E2E', exact: true })).toBeChecked();
    await expect(page.locator('select[name=clientTokenFormat]')).toHaveValue('JWT');
    page.once('dialog', (dialog) => dialog.accept());
    await page.getByRole('button', { name: 'Eliminar', exact: true }).click();
    await expect(page.locator('.client').filter({ hasText: 'ui-e2e-public' })).toHaveCount(0);
  });
  test('guarda el formato por aplicación y permite restaurar la herencia', async ({ page }) => {
    await login(page);
    const app = page.locator('.app-row').filter({ hasText: 'Aplicación de pruebas' });
    await app.getByRole('button', { name: 'Editar', exact: true }).click();
    const format = page.locator('select[name=appTokenFormat]');
    for (const value of ['JWT', 'INHERIT']) {
      await format.selectOption(value);
      const updated = page.waitForResponse(
        (response) =>
          response.url().endsWith('/admin/superadmin/apps/DEMO') &&
          response.request().method() === 'PUT',
      );
      await page.locator('form').getByRole('button', { name: 'Guardar', exact: true }).click();
      expect((await (await updated).json()).accessTokenFormat).toBe(value);
      await expect(format).toHaveValue(value);
    }
  });
  test('crea un usuario y su tarjeta MFA; Escape cierra y elimina el contenido sensible', async ({
    page,
  }) => {
    await login(page);
    await page.getByRole('link', { name: 'Usuarios', exact: true }).click();
    await page.getByRole('button', { name: 'Nuevo', exact: true }).click();
    await page.locator('input[name=createUsername]').fill('card-e2e');
    await page.locator('input[name=createEmail]').fill('card-e2e@example.test');
    await page.locator('input[name=createTempPassword]').fill('CardFixture!2026');
    await page.getByRole('button', { name: 'Crear', exact: true }).click();
    await expect(page.locator('input[name=editUsername]')).toHaveValue('card-e2e');
    await page.getByRole('button', { name: 'Generar tarjeta', exact: true }).click();
    const modal = page.getByRole('dialog', { name: 'Tarjeta de coordenadas', exact: true });
    await expect(modal).toBeVisible();
    await expect(modal.locator('.coord-row')).toHaveCount(5);
    expect(await page.evaluate(() => document.activeElement?.closest('dialog') !== null)).toBe(
      true,
    );
    await page.keyboard.press('Escape');
    await expect(modal).toHaveCount(0);
    await expect(
      page.getByRole('button', { name: 'Usar recuperación para reponer', exact: true }),
    ).toBeDisabled();
    await expect(
      page.getByRole('button', { name: 'Consultar solicitud antes de aprobar', exact: true }),
    ).toBeVisible();
  });
});

test.describe('Rechazo de respuestas OIDC manipuladas', () => {
  test.skip(
    realServer,
    'Los errores de protocolo se inyectan exclusivamente en el servidor simulado.',
  );
  for (const fault of ['nonce', 'issuer', 'audience', 'expiration', 'signature', 'hash']) {
    test(`rechaza ${fault} aunque la respuesta llegue del endpoint esperado`, async ({ page }) => {
      await page.route('**/auth-server/token', (route) =>
        route.continue({ headers: { ...route.request().headers(), 'x-fixture-fault': fault } }),
      );
      await startLogin(page);
      await finishLogin(page);
      await expect(page.getByRole('alert')).toContainText('No se ha podido validar');
      await expect(page.getByRole('link', { name: 'Mi perfil', exact: true })).toHaveCount(0);
    });
  }
  test('rechaza un state ajeno antes del intercambio de tokens', async ({ page }) => {
    let exchanges = 0;
    page.on('request', (request) => {
      if (request.url().endsWith('/token')) exchanges++;
    });
    await startLogin(page);
    await page.goto(root + 'auth/callback?code=invalid&state=invalid');
    await expect(page.getByRole('alert')).toContainText('No se ha podido validar');
    expect(exchanges).toBe(0);
  });
  test('una transacción caducada no puede consumir un código', async ({ page }) => {
    await startLogin(page);
    await page.evaluate(() => {
      const key = 'construk.portal.oidc.transaction';
      const value = JSON.parse(sessionStorage.getItem(key)!);
      sessionStorage.setItem(
        key,
        JSON.stringify({ ...value, createdAt: Date.now() - 11 * 60_000 }),
      );
    });
    await finishLogin(page);
    await expect(page.getByRole('alert')).toContainText('No se ha podido validar');
  });
  test('rechaza un userinfo de otra identidad', async ({ page }) => {
    await page.route('**/auth-server/userinfo', (route) =>
      route.continue({ headers: { ...route.request().headers(), 'x-fixture-fault': 'subject' } }),
    );
    await startLogin(page);
    await finishLogin(page);
    await expect(page.getByRole('alert')).toContainText('No se ha podido validar');
  });
  test('no reintenta un refresh cuya respuesta se pierde', async ({ page }) => {
    await login(page);
    let refreshes = 0;
    await page.route('**/auth-server/token', async (route) => {
      refreshes++;
      await route.abort();
    });
    await page.clock.install();
    await page.clock.fastForward(3500);
    await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
    expect(refreshes).toBe(1);
  });
  test('impide endpoints publicados en un origen ajeno', async ({ page }) => {
    await page.route('**/.well-known/openid-configuration', async (route) => {
      const response = await route.fetch();
      const metadata: Record<string, unknown> = await response.json();
      await route.fulfill({
        json: { ...metadata, token_endpoint: 'https://different.example/token' },
      });
    });
    await page.goto(root + 'login');
    await page.getByRole('button', { name: 'Entrar con SSO' }).click();
    await expect(page.getByRole('alert')).toContainText('No se ha podido iniciar');
  });

  for (const fault of ['no-id-token', 'nonce-original']) {
    test(`acepta refresh ${fault} con firma y rotación reales`, async ({ page }) => {
      await login(page);
      await page.route('**/auth-server/token', (route) =>
        route.continue({ headers: { ...route.request().headers(), 'x-fixture-fault': fault } }),
      );
      await page.clock.install();
      await page.clock.fastForward(3500);
      await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
      await expect(page.getByRole('heading', { name: 'Perfil', exact: true })).toBeVisible();
      expect(
        await page.evaluate(() =>
          Object.values(sessionStorage).some((value) => value.includes('access_token')),
        ),
      ).toBe(false);
    });
  }
  for (const fault of ['nonce', 'auth-time', 'audience-expanded']) {
    test(`rechaza refresh ${fault} tras una renovación que omitió nonce`, async ({ page }) => {
      await login(page);
      await page.clock.install();
      await page.clock.fastForward(3500);
      await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
      await expect(page.getByRole('heading', { name: 'Perfil', exact: true })).toBeVisible();
      await page.route('**/auth-server/token', (route) =>
        route.continue({ headers: { ...route.request().headers(), 'x-fixture-fault': fault } }),
      );
      await page.clock.fastForward(3500);
      await page.getByRole('link', { name: 'Apps', exact: true }).click();
      await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
    });
  }
  test('usa el endpoint de logout publicado y envía el ID token verificado como hint', async ({
    page,
  }) => {
    await page.route('**/.well-known/openid-configuration', async (route) => {
      const response = await route.fetch();
      const metadata: Record<string, unknown> = await response.json();
      await route.fulfill({
        json: {
          ...metadata,
          end_session_endpoint: new URL('/auth-server/session/end?tenant=demo', page.url()).href,
        },
      });
    });
    await login(page);
    const logout = page.waitForRequest(
      (request) => new URL(request.url()).pathname === '/auth-server/session/end',
    );
    await page.route('**/auth-server/session/end?*', async (route) => {
      const url = new URL(route.request().url());
      url.pathname = '/auth-server/logout';
      await route.fulfill({ response: await route.fetch({ url: url.href }) });
    });
    await page.getByRole('button', { name: 'Cerrar sesion', exact: true }).click();
    const logoutUrl = new URL((await logout).url());
    expect(logoutUrl.searchParams.get('tenant')).toBe('demo');
    expect(logoutUrl.searchParams.get('id_token_hint')?.split('.')).toHaveLength(3);
    await expect(page.getByRole('heading', { name: 'Cerrar sesión' })).toBeVisible();
  });
  test('acepta endpoints con rutas distintas dentro del emisor', async ({ page }) => {
    await page.route('**/.well-known/openid-configuration', async (route) => {
      const response = await route.fetch();
      const metadata: Record<string, unknown> = await response.json();
      await route.fulfill({
        json: {
          ...metadata,
          token_endpoint: new URL('/auth-server/oauth/tokens', page.url()).href,
        },
      });
    });
    await page.route('**/auth-server/oauth/tokens', async (route) => {
      await route.fulfill({
        response: await route.fetch({ url: new URL('/auth-server/token', page.url()).href }),
      });
    });
    await login(page);
  });
  test('login y logout local funcionan sin las extensiones opcionales de revocación y logout', async ({
    page,
  }) => {
    await page.route('**/.well-known/openid-configuration', async (route) => {
      const response = await route.fetch();
      const metadata: Record<string, unknown> = await response.json();
      delete metadata['revocation_endpoint'];
      delete metadata['end_session_endpoint'];
      await route.fulfill({ json: metadata });
    });
    await login(page);
    await page.getByRole('button', { name: 'Cerrar sesion', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
  });

  test('acepta un emisor en la raíz conservando endpoints dentro de su origen', async ({
    page,
  }) => {
    await page.route('**/portal-config.js', (route) =>
      route.fulfill({
        contentType: 'text/javascript',
        body: 'window.portalAdminConfig = { issuer: "http://127.0.0.1:8187", brandName: "Marca de prueba" };',
      }),
    );
    await page.route('**/.well-known/openid-configuration', async (route) => {
      const response = await route.fetch({
        url: 'http://127.0.0.1:8187/auth-server/.well-known/openid-configuration',
      });
      const metadata: Record<string, unknown> = await response.json();
      await route.fulfill({ json: { ...metadata, issuer: 'http://127.0.0.1:8187' } });
    });
    await page.goto(root + 'login');
    await expect(page.getByText('Marca de prueba', { exact: true })).toBeVisible();
    await expect(page).toHaveTitle('Marca de prueba · Administración');
    await page.getByRole('button', { name: 'Entrar con SSO' }).click();
    await expect(page.locator('input[name=username]')).toBeVisible();
  });

  test('refresh sin ID token nuevo conserva la sesión aunque el ID token anterior haya caducado', async ({
    page,
  }) => {
    await page.route('**/auth-server/token', (route) =>
      route.continue({
        headers: { ...route.request().headers(), 'x-fixture-fault': 'short-id-expiration' },
      }),
    );
    await login(page);
    await page.unroute('**/auth-server/token');
    await page.route('**/auth-server/token', (route) =>
      route.continue({
        headers: { ...route.request().headers(), 'x-fixture-fault': 'no-id-token' },
      }),
    );
    await page.clock.install();
    await page.clock.fastForward(7000);
    await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Perfil', exact: true })).toBeVisible();
  });
  test('conserva los parámetros de query publicados en el endpoint de autorización', async ({
    page,
  }) => {
    await page.route('**/.well-known/openid-configuration', async (route) => {
      const response = await route.fetch();
      const metadata: Record<string, unknown> = await response.json();
      await route.fulfill({
        json: {
          ...metadata,
          authorization_endpoint: String(metadata['authorization_endpoint']) + '?tenant=demo',
        },
      });
    });
    await startLogin(page);
    expect(new URL(page.url()).searchParams.get('tenant')).toBe('demo');
    await finishLogin(page);
    await expect(page.getByRole('link', { name: 'Mi perfil', exact: true })).toBeVisible();
  });
});

test('pagina accesos y exige confirmar antes de revocar por cualquier ámbito', async ({ page }) => {
  test.skip(realServer, 'Contrato paginado y cancelaciones con respuestas controladas.');
  let writes = 0;
  await page.route('**/admin/user/*/sessions?*', (route) => {
    const currentPage = Number(new URL(route.request().url()).searchParams.get('page'));
    return route.fulfill({
      json: {
        items: [
          {
            id: `grant-${currentPage}`,
            clientId: `cliente-pagina-${currentPage}`,
            appCode: 'DEMO',
            scopes: ['openid'],
            createdAt: '2026-01-01T00:00:00Z',
            expiresAt: '2099-01-01T00:00:00Z',
            accessExpiresAt: '2099-01-01T00:00:00Z',
            refreshExpiresAt: null,
            renewable: false,
            revoked: false,
            tokenType: 'Bearer',
            lastUsedAt: '2026-01-01T00:00:00Z',
            state: 'ACCESS_ONLY',
            opSessionId: 'browser',
            accessTokenFormat: 'JWT',
            current: false,
          },
        ],
        total: 11,
        page: currentPage,
        size: 10,
      },
    });
  });
  await page.route('**/admin/user/*/op-sessions?*', (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: 'browser',
            deviceLabel: 'Navegador',
            authenticatedAt: '2026-01-01T00:00:00Z',
            lastSeenAt: '2026-01-01T00:00:00Z',
            expiresAt: '2099-01-01T00:00:00Z',
            state: 'ACTIVE',
            current: false,
          },
        ],
        total: 1,
        page: 0,
        size: 10,
      },
    }),
  );
  await page.route('**/admin/user/*/**/revoke*', (route) => {
    writes++;
    return route.fulfill({ json: { currentSessionRevoked: false } });
  });
  await login(page);
  await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
  const nav = page.getByRole('navigation', { name: 'Páginas de accesos' });
  await expect(page.locator('[data-session-id="grant-0"]')).toBeVisible();
  await nav.getByRole('button', { name: 'Siguiente' }).click();
  await expect(page.locator('[data-session-id="grant-1"]')).toBeVisible();
  await expect(nav.getByRole('button', { name: 'Siguiente' })).toBeDisabled();
  for (const label of [
    'Revocar acceso',
    'Cerrar navegador y revocar accesos',
    'Cerrar todas las sesiones',
  ]) {
    page.once('dialog', (dialog) => dialog.dismiss());
    await page.getByRole('button', { name: label, exact: true }).click();
  }
  expect(writes).toBe(0);
  await nav.getByRole('button', { name: 'Anterior' }).click();
  await expect(page.locator('[data-session-id="grant-0"]')).toBeVisible();
});

test.describe('Cierre de navegadores y global contra el servidor real', () => {
  test.skip(!realServer, 'La revocación se verifica contra el estado persistido del servidor.');
  test('cierra otro navegador, conserva el actual y termina todos los accesos con cierre global', async ({
    page,
    browser,
    baseURL,
  }) => {
    const tokenResponse = (response: import('@playwright/test').Response) =>
      new URL(response.url()).pathname === '/auth-server/token' && response.ok();
    const deviceResponse = (response: import('@playwright/test').Response) =>
      /\/admin\/user\/[^/]+\/op-sessions$/.test(new URL(response.url()).pathname) && response.ok();
    const issued = page.waitForResponse(tokenResponse);
    await login(page);
    const firstToken = (await (await issued).json()) as { refresh_token: string };
    const devices = page.waitForResponse(deviceResponse);
    await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
    const firstDevice = (
      (await (await devices).json()) as { items: { id: string; current: boolean }[] }
    ).items.find((d) => d.current)!;
    expect(firstDevice).toBeDefined();
    const context = await browser.newContext({ baseURL });
    try {
      const other = await context.newPage();
      const otherIssued = other.waitForResponse(tokenResponse);
      await login(other);
      const otherToken = (await (await otherIssued).json()) as { refresh_token: string };
      await other.getByRole('link', { name: 'Mi perfil', exact: true }).click();
      const closed = other.waitForResponse(
        (response) =>
          response.url().endsWith(`/op-sessions/${firstDevice.id}/revoke`) && response.ok(),
      );
      other.once('dialog', (dialog) => dialog.accept());
      await other
        .locator(`[data-op-session-id="${firstDevice.id}"]`)
        .getByRole('button', { name: 'Cerrar navegador y revocar accesos' })
        .click();
      expect(await (await closed).json()).toEqual({ currentSessionRevoked: false });
      const rejectRefresh = async (refresh: string) => {
        const response = await context.request.post('/auth-server/token', {
          form: {
            grant_type: 'refresh_token',
            client_id: 'portal-admin-spa',
            refresh_token: refresh,
          },
        });
        expect(response.status()).toBe(400);
        expect(await response.json()).toMatchObject({ error: 'invalid_grant' });
      };
      await rejectRefresh(firstToken.refresh_token);
      await expect(other.getByRole('button', { name: 'Cerrar todas las sesiones' })).toBeEnabled();
      const global = other.waitForResponse(
        (response) => response.url().endsWith('/sessions/revoke-all') && response.ok(),
      );
      other.once('dialog', (dialog) => dialog.accept());
      await other.getByRole('button', { name: 'Cerrar todas las sesiones' }).click();
      expect(await (await global).json()).toEqual({ currentSessionRevoked: true });
      await expect(other.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
      await rejectRefresh(otherToken.refresh_token);
      // An old server cookie cannot silently re-establish the closed OP session.
      await startLogin(page);
      await finishLogin(page);
      await expect(page.getByRole('link', { name: 'Mi perfil', exact: true })).toBeVisible();
    } finally {
      await context.close();
    }
  });
  test('cerrar el navegador actual limpia el portal inmediatamente', async ({ page }) => {
    await login(page);
    await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
    const row = page.locator('[data-op-session-id]').filter({ hasText: '(sesión actual)' });
    await expect(row).toHaveCount(1);
    await row.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: tokenFormat === 'JWT' ? '.tmp/portal-sessions-jwt.png' : '.tmp/portal-sessions.png',
    });
    const response = page.waitForResponse(
      (r) => /\/op-sessions\/[^/]+\/revoke$/.test(new URL(r.url()).pathname) && r.ok(),
    );
    page.once('dialog', (dialog) => dialog.accept());
    await row.getByRole('button', { name: 'Cerrar navegador y revocar accesos' }).click();
    expect(await (await response).json()).toEqual({ currentSessionRevoked: true });
    await expect(page.getByRole('button', { name: 'Entrar con SSO' })).toBeVisible();
  });
});

test('el perfil solicita verificación por POST y permite reautenticación explícita', async ({
  page,
}) => {
  if (!realServer) {
    await page.route('**/admin/user/*/email-verification/request', (route) =>
      route.fulfill({
        json: {
          email: 'fixture@example.test',
          verified: false,
          verifiedAt: null,
          emailVersion: 1,
          challengeId: 'challenge',
          expiresAt: '2030-01-01T00:10:00Z',
        },
      }),
    );
    await page.route('**/admin/user/*/email-verification/confirm', (route) =>
      route.fulfill({ status: 400, body: '' }),
    );
  }
  await login(page);
  await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
  await expect(page.getByText('Correo sin verificar', { exact: true })).toBeVisible();
  const requested = page.waitForRequest((r) => r.url().endsWith('/email-verification/request'));
  await page.getByRole('button', { name: 'Solicitar código', exact: true }).click();
  expect((await requested).method()).toBe('POST');
  await page.getByLabel('Código de ocho dígitos').fill('00000000');
  const confirmed = page.waitForRequest((r) => r.url().endsWith('/email-verification/confirm'));
  await page.getByRole('button', { name: 'Confirmar correo', exact: true }).click();
  const request = await confirmed;
  expect(request.method()).toBe('POST');
  expect(request.url()).not.toContain('00000000');
  await expect(page.getByLabel('Código de ocho dígitos')).toHaveValue('');
  const fresh = page.waitForRequest((r) => r.url().includes('/authorize?'));
  await page.getByRole('button', { name: 'Volver a autenticarme', exact: true }).click();
  const url = new URL((await fresh).url());
  expect(url.searchParams.get('prompt')).toBe('login');
  expect(url.searchParams.get('max_age')).toBe('0');
  await expect(page.locator('input[name=username]')).toBeVisible();
  await finishLogin(page);
  await expect(page.getByRole('link', { name: 'Mi perfil', exact: true })).toBeVisible();
});

test('la confirmación actualiza el estado del correo sin persistir el código', async ({ page }) => {
  test.skip(
    realServer,
    'La prueba de posesión real se cubre con MockMvc y outbox cifrada; el navegador usa SMTP simulado',
  );
  let verified = false;
  await page.route('**/admin/user/*/email-verification', (route) =>
    route.fulfill({
      json: {
        email: 'fixture@example.test',
        verified,
        verifiedAt: verified ? '2030-01-01T00:00:00Z' : null,
        emailVersion: 1,
        challengeId: null,
        expiresAt: null,
      },
    }),
  );
  await page.route('**/admin/user/*/email-verification/request', (route) =>
    route.fulfill({
      json: {
        email: 'fixture@example.test',
        verified: false,
        emailVersion: 1,
        challengeId: 'challenge',
        expiresAt: '2030-01-01T00:10:00Z',
      },
    }),
  );
  await page.route('**/admin/user/*/email-verification/confirm', (route) => {
    verified = true;
    return route.fulfill({ status: 204, body: '' });
  });
  await login(page);
  await page.getByRole('link', { name: 'Mi perfil', exact: true }).click();
  await page.getByRole('button', { name: 'Solicitar código', exact: true }).click();
  await page.getByLabel('Código de ocho dígitos').fill('12345678');
  await page.getByRole('button', { name: 'Confirmar correo', exact: true }).click();
  await expect(page.getByText('Correo verificado', { exact: true })).toBeVisible();
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }));
  expect(stored).not.toContain('12345678');
  expect(stored).not.toContain('challenge');
});
