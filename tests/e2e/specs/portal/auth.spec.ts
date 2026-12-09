import { expect, Page, test } from "@playwright/test";
import { waitForLoginBudget } from "../../support/platform/login-budget";

const root = "/auth-server/portal-admin/";
const realServer = process.env["PORTAL_TEST_SERVER"] === "true";
const tokenFormat = process.env["PORTAL_TEST_TOKEN_FORMAT"] ?? "OPAQUE";
const demoAppName = realServer ? "API de ejemplo e2e" : "Aplicación de pruebas";

test.describe("UX de recuperación de factores", () => {
  test.skip(
    realServer,
    "La entrega única y los fallos de transporte se inyectan; el backend se valida por separado.",
  );
  test("entrega respaldos una vez, mueve el foco y Escape elimina los secretos", async ({
    page,
  }) => {
    await page.route("**/api/user/*/factor-recovery/codes", (route) =>
      route.fulfill({
        json: { codes: ["one-time-backup-private"], expiresAt: "2030-01-01" },
      }),
    );
    await login(page);
    await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
    await profileTab(page, "Seguridad");
    await page
      .getByLabel("Entiendo que sustituiré mis respaldos o mi tarjeta")
      .check();
    await page
      .getByRole("button", { name: "Generar nuevos respaldos", exact: true })
      .click();
    const region = page.getByRole("region", {
      name: "Códigos de respaldo nuevos",
    });
    await expect(region).toBeFocused();
    await expect(region).toContainText("one-time-backup-private");
    expect(
      await page.evaluate(() =>
        JSON.stringify({ ...localStorage, ...sessionStorage }),
      ),
    ).not.toContain("one-time-backup-private");
    await page.keyboard.press("Escape");
    await expect(region).toHaveCount(0);
    expect(await page.locator("body").innerText()).not.toContain(
      "one-time-backup-private",
    );
  });
  test("explica reautenticación y una respuesta perdida sin reintentar ni divulgar detalles", async ({
    page,
  }) => {
    let posts = 0;
    await page.route("**/api/user/*/factor-recovery/codes", (route) => {
      posts++;
      return route.fulfill({
        status: posts === 1 ? 403 : 503,
        json: {
          error: "reauthentication_required",
          detail: "PRIVATE_INTERNAL_DETAIL",
        },
      });
    });
    await login(page);
    await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
    await profileTab(page, "Seguridad");
    for (const text of ["Vuelve a autenticarte", "Comprueba el estado"]) {
      await page
        .getByLabel("Entiendo que sustituiré mis respaldos o mi tarjeta")
        .check();
      await page
        .getByRole("button", { name: "Generar nuevos respaldos", exact: true })
        .click();
      await expect(page.getByRole("alert")).toContainText(text);
      await expect(page.getByRole("alert")).toBeFocused();
    }
    expect(posts).toBe(2);
    expect(await page.locator("body").innerText()).not.toContain(
      "PRIVATE_INTERNAL_DETAIL",
    );
  });
});

async function startLogin(page: Page): Promise<void> {
  await page.goto(root + "login");
  await page.getByRole("button", { name: "Entrar con SSO" }).click();
  await expect(page.locator("input[name=username]")).toBeVisible();
}
async function finishLogin(
  page: Page,
  username = "superadmin-e2e",
): Promise<void> {
  await page.locator("input[name=username]").fill(username);
  await page.locator("input[name=password]").fill("PortalE2e!2026");
  const submitted = page.waitForRequest(
    (request) =>
      new URL(request.url()).pathname ===
        (realServer ? "/auth-server/login" : "/fixture/login") &&
      request.method() === "POST",
  );
  if (realServer) await waitForLoginBudget(username);
  await page.locator("button[type=submit]").click();
  const request = await submitted;
  expect(request.headers()["origin"]).toBe(new URL(request.url()).origin);
  if (realServer) {
    await page.waitForURL(/\/consent(?:\.html)?(?:\?|$)|portal-admin\/app/);
    if (
      new URL(page.url()).pathname.endsWith("/consent") ||
      page.url().includes("consent.html")
    )
      await page.getByRole("button", { name: "Aceptar", exact: true }).click();
  }
}

async function login(page: Page, username = "superadmin-e2e"): Promise<void> {
  await startLogin(page);
  await finishLogin(page, username);
  await expect(
    page.getByRole("link", { name: "Mi perfil", exact: true }),
  ).toBeVisible();
}

async function addVirtualPasskeyAuthenticator(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send(
    "WebAuthn.addVirtualAuthenticator",
    {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
        defaultBackupEligibility: true,
        defaultBackupState: true,
      },
    },
  );
  return { cdp, authenticatorId };
}

test("la pantalla de claves confirma el rewrap y muestra el resultado", async ({
  page,
}) => {
  test.skip(
    realServer,
    "La operación real exige step-up y se valida en el backend.",
  );
  let requests = 0;
  await page.route("**/api/superadmin/keys/encrypt-existing", async (route) => {
    requests++;
    expect(route.request().method()).toBe("POST");
    await route.fulfill({ json: { encrypted: 2 } });
  });
  await login(page);
  await page.getByRole("link", { name: "Seguridad", exact: true }).click();
  const navigation = page.getByRole("navigation", {
    name: "Secciones de seguridad",
  });
  await navigation.getByRole("button", { name: "Claves de firma" }).click();
  const button = page.getByRole("button", {
    name: "Reenvolver claves privadas",
  });
  await expect(button).toBeVisible();
  page.once("dialog", async (dialog) => {
    expect(dialog.type()).toBe("confirm");
    expect(dialog.message()).toContain("KEK actual");
    await dialog.accept();
  });
  await button.click();

  await expect(page.getByRole("status")).toContainText("2 claves recifradas");
  await expect(page.getByRole("status")).toContainText("outbox quede vacío");
  expect(requests).toBe(1);
});

/** Opens a section of "Mi perfil"; each one has its own tab. */
async function profileTab(page: Page, name: string) {
  await page
    .getByRole("navigation", { name: "Secciones del perfil" })
    .getByRole("button", { name, exact: true })
    .click();
}

/** Opens a section of an application; each one is a link with its own address. */
async function appTab(page: Page, name: string) {
  await page
    .getByRole("navigation", { name: "Secciones de la aplicación" })
    .getByRole("link", { name, exact: true })
    .click();
}

test("una ruta protegida no acepta una sesión inexistente", async ({
  page,
}) => {
  await page.goto(root + "app/apps/PROJECT.V1");
  await expect(
    page.getByRole("button", { name: "Entrar con SSO" }),
  ).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`${root}login$`));
});

test("Mi perfil gestiona passkeys con WebAuthn, step-up y revocación de sesión", async ({
  page,
}) => {
  test.skip(
    !realServer,
    "Requiere el servidor real y sus endpoints de passkeys.",
  );
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  const authenticator = await addVirtualPasskeyAuthenticator(page);
  try {
    await login(page, "reader-e2e");
    await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
    await profileTab(page, "Passkeys");
    await expect(
      page.getByRole("alert").filter({
        hasText: "Las passkeys no están habilitadas en este servidor.",
      }),
    ).toHaveCount(0);
    await expect(
      page.getByText("Todavía no tienes passkeys inscritas."),
    ).toBeVisible();

    await page.getByLabel("Nombre").fill("Portal E2E");
    await page
      .getByLabel("Exigir passkeys como segundo factor de mi cuenta")
      .uncheck();
    const registered = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith("/passkeys/register/verify"),
    );
    await page
      .getByRole("button", { name: "Inscribir passkey", exact: true })
      .click();
    const registration = await registered;
    expect(registration.status()).toBe(200);
    expect(await registration.json()).toEqual({
      reauthenticationRequired: true,
    });
    await expect(
      page.getByRole("button", { name: "Entrar con SSO", exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("Passkey inscrita");

    await login(page, "reader-e2e");
    await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
    await profileTab(page, "Passkeys");
    await expect(page.getByText("Portal E2E", { exact: true })).toBeVisible();
    // Passkey ceremonies share the server's five-second request budget.
    await page.waitForTimeout(5200);
    const verified = page.waitForResponse((response) =>
      new URL(response.url()).pathname.endsWith(
        "/passkeys/authenticate/verify",
      ),
    );
    await page
      .getByRole("button", { name: "Verificar con una passkey", exact: true })
      .click();
    expect((await verified).status()).toBe(200);
    await expect(page.getByRole("status")).toContainText("Passkey verificada");

    page.once("dialog", async (dialog) => {
      expect(dialog.type()).toBe("confirm");
      expect(dialog.message()).toContain("Portal E2E");
      await dialog.accept();
    });
    const removed = page.waitForResponse((response) =>
      /\/passkeys\/[^/]+\/remove$/.test(new URL(response.url()).pathname),
    );
    await page
      .getByRole("button", { name: "Retirar Portal E2E", exact: true })
      .click();
    const removal = await removed;
    expect(removal.status()).toBe(200);
    expect(await removal.json()).toEqual({ reauthenticationRequired: true });
    await expect(
      page.getByRole("button", { name: "Entrar con SSO", exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("alert")).toContainText("Passkey retirada");
    expect(errors).toEqual([]);
  } finally {
    try {
      if (!page.isClosed()) {
        await authenticator.cdp.send("WebAuthn.removeVirtualAuthenticator", {
          authenticatorId: authenticator.authenticatorId,
        });
      }
    } catch {
      // A Playwright timeout may already have closed the browser context.
    } finally {
      await authenticator.cdp.detach().catch(() => undefined);
    }
  }
});

test("login por el BFF: S256, sesión en cookie HttpOnly y ningún token en el navegador ni fallos CSP", async ({
  page,
}) => {
  const errors: string[] = [];
  const authorizationRequests: string[] = [];
  const browserTokenCalls: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.text().includes("Content Security Policy"))
      errors.push(message.text());
  });
  page.on("request", (request) => {
    if (request.url().includes("/authorize?"))
      authorizationRequests.push(request.url());
    if (
      /\/auth-server\/(token|userinfo|revoke)$/.test(
        new URL(request.url()).pathname,
      )
    )
      browserTokenCalls.push(request.url());
    expect(request.headers()["authorization"]).toBeUndefined();
  });
  await login(page);
  await expect(
    page.getByRole("link", { name: "Seguridad", exact: true }),
  ).toBeVisible();
  expect(browserTokenCalls).toEqual([]);
  if (realServer) {
    const authorize = new URL(authorizationRequests[0]);
    expect(authorize.searchParams.get("client_id")).toBe("portal-admin-bff");
    expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authorize.searchParams.get("code_challenge")).toMatch(
      /^[A-Za-z0-9_-]{43}$/,
    );
  }
  const cookie = (await page.context().cookies()).find((c) =>
    /portal-admin-session$/.test(c.name),
  );
  expect(cookie?.httpOnly).toBe(true);
  expect(cookie?.sameSite).toBe("Strict");
  const session = await page.evaluate(async () =>
    (await fetch("/auth-server/bff/portal-admin/session")).text(),
  );
  expect(session).toContain('"authenticated":true');
  expect(session).not.toMatch(/access_token|refresh_token|id_token/);
  const persisted = await page.evaluate(() => ({
    local: { ...localStorage },
    session: { ...sessionStorage },
  }));
  expect(persisted.local).toEqual({});
  expect(persisted.session).toEqual({});
  expect(page.url()).not.toContain("code=");
  expect(errors).toEqual([]);
});

test("al recargar conserva la sesión del BFF sin guardar credenciales en el navegador", async ({
  page,
}) => {
  await login(page);
  await page.reload();
  await expect(
    page.getByRole("link", { name: "Mi perfil", exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => localStorage.length + sessionStorage.length),
  ).toBe(0);
});

test("el administrador de aplicación tiene vistas acotadas a sus permisos", async ({
  page,
}) => {
  await login(page, "admin-e2e");
  await expect(
    page.getByRole("link", { name: "Usuarios", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: "Seguridad", exact: true }),
  ).toHaveCount(0);
  await page.locator(".app-row").filter({ hasText: demoAppName }).click();
  await appTab(page, "Roles");
  await expect(
    page.getByRole("button", { name: "Crear", exact: true }),
  ).toHaveCount(0);
  await appTab(page, "Usuarios");
  await expect(
    page.getByRole("button", { name: "Guardar usuario", exact: true }),
  ).toHaveCount(0);
  await expect(
    page.getByRole("button", { name: "Generar tarjeta", exact: true }),
  ).toHaveCount(0);
});

test("logout cierra la sesión del BFF, limpia otras pestañas y conserva la confirmación del servidor", async ({
  page,
  context,
}) => {
  await login(page);
  // A second tab shares the BFF session cookie; it does not sign in again.
  const other = await context.newPage();
  await other.goto(root + "app/apps");
  await expect(
    other.getByRole("link", { name: "Mi perfil", exact: true }),
  ).toBeVisible();
  await page.getByRole("button", { name: /^Cerrar sesi[oó]n$/ }).click();
  await expect(
    page.getByRole("heading", { name: "Cerrar sesión" }),
  ).toBeVisible();
  await expect(
    other.getByRole("button", { name: "Entrar con SSO" }),
  ).toBeVisible();
  await page.locator("button[type=submit], form button").click();
  await expect(
    page.getByRole("button", { name: "Entrar con SSO" }),
  ).toBeVisible();
});

test("el login no depende del almacenamiento del navegador", async ({
  page,
}) => {
  await page.addInitScript(() => {
    for (const name of ["sessionStorage", "localStorage"])
      Object.defineProperty(window, name, {
        get: () => {
          throw new DOMException("Blocked", "SecurityError");
        },
      });
  });
  await login(page);
});

test("el portal permite navegar en una pantalla móvil sin desbordar el documento", async ({
  page,
}, testInfo) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await login(page);
  await expect(
    page.getByRole("link", { name: "Apps", exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await page.screenshot({
    path: testInfo.outputPath("portal-mobile.png"),
    fullPage: true,
  });
  await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
  await expect(
    page.getByRole("heading", { name: "Mi perfil", exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
});

test("muestra un acceso renovable aunque su token actual haya caducado", async ({
  page,
}) => {
  test.skip(
    realServer,
    "Esta prueba presenta el contrato límite mediante una respuesta controlada.",
  );
  const sessionId = "renewable-grant";
  let revoked = false;
  await page.route("**/api/user/*/sessions?*", (route) =>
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
                clientId: "cliente-renovable",
                appCode: "DEMO",
                scopes: ["openid", "offline_access"],
                createdAt: "2026-01-01T00:00:00Z",
                expiresAt: "2099-01-01T00:00:00Z",
                accessExpiresAt: "2026-01-01T00:00:03Z",
                refreshExpiresAt: "2099-01-01T00:00:00Z",
                renewable: true,
                revoked: false,
                tokenType: "Bearer",
                lastUsedAt: "2026-01-01T00:00:00Z",
                state: "REFRESH_ONLY",
                opSessionId: null,
                accessTokenFormat: "OPAQUE",
                current: false,
              },
            ],
      },
    }),
  );
  await page.route(`**/sessions/${sessionId}/revoke`, (route) => {
    expect(route.request().method()).toBe("POST");
    revoked = true;
    return route.fulfill({
      status: 200,
      json: { currentSessionRevoked: false },
    });
  });
  await login(page);
  await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
  await profileTab(page, "Sesiones");
  const row = page.locator(`[data-session-id="${sessionId}"]`);
  await expect(row).toContainText("Permite renovar el acceso");
  await expect(row).toContainText("Renovación disponible hasta:");
  page.once("dialog", (dialog) => dialog.accept());
  await row
    .getByRole("button", { name: "Revocar acceso", exact: true })
    .click();
  await expect(row).toHaveCount(0);
  expect(revoked).toBe(true);
});

test.describe("Administración contra el servidor real", () => {
  test.skip(
    !realServer,
    "Las escrituras se verifican con auth-server y su base H2 efímera.",
  );
  test("muestra la duración configurada y el máximo aplicable de sesión", async ({
    page,
  }) => {
    await login(page);
    await page.getByRole("link", { name: "Seguridad", exact: true }).click();
    const response = page.waitForResponse(
      (r) =>
        r.request().method() === "GET" &&
        new URL(r.url()).pathname.endsWith("/superadmin/session-security") &&
        r.ok(),
    );
    await page
      .getByRole("button", { name: "Sesión y nivel", exact: true })
      .click();
    const policy = await (await response).json();
    // Without a saved global value the server uses the «Equilibrado» profile (24 h).
    const configured = policy.effectiveMaxSeconds;
    expect([43200, 86400]).toContain(configured);
    const ceiling = Number(
      process.env.AUTH_MONO_E2E_OP_SESSION_MAX_LIFETIME_SECONDS ?? 2592000,
    );
    const applicable = Math.min(configured, ceiling);
    expect(policy.enforcedMaxSeconds).toBe(applicable);
    const panel = page.locator("app-session-security-panel");
    const maxLine = panel.locator(".source-line").first();
    const displayed =
      applicable % 3600 === 0
        ? `${applicable / 3600} h`
        : applicable % 60 === 0
          ? `${applicable / 60} min`
          : `${applicable} s`;
    await expect(maxLine).toContainText(`Se aplica ${displayed}`);
    if (ceiling < configured) {
      await expect(maxLine).toContainText("Limitado por el tope global");
      await expect(panel).toContainText(`El servidor no admite más de ${displayed}`);
    } else {
      await expect(maxLine).toContainText("Definido aquí");
    }
  });
  test("hereda duración e inactividad desde aplicación y cliente", async ({
    page,
  }) => {
    await login(page);
    await page.getByRole("link", { name: "Apps", exact: true }).click();
    await page.locator(".app-row").filter({ hasText: demoAppName }).click();
    await appTab(page, "Seguridad");
    const appPanel = page.locator("app-session-security-panel");
    const sourceLine = (panel: typeof appPanel, index: number) =>
      panel.locator(".source-line").nth(index);
    // Each value is under «Ajustar cada valor», closed unless the profile is «Personalizado».
    const openValues = async (panel: typeof appPanel) => {
      const details = panel.locator("details.values");
      if (!(await details.evaluate((d) => (d as HTMLDetailsElement).open)))
        await details.locator("summary").click();
    };
    await expect(sourceLine(appPanel, 0)).toContainText("Heredado de Global");
    await openValues(appPanel);
    await appPanel.locator("input[name=sessionMaxHours]").fill("6");
    await appPanel.locator("input[name=sessionIdleMinutes]").fill("5");
    await appPanel
      .getByRole("button", { name: "Guardar", exact: true })
      .click();
    await expect(sourceLine(appPanel, 0)).toContainText("Se aplica 6 h");
    await expect(sourceLine(appPanel, 0)).toContainText("Definido aquí");
    await appTab(page, "Clientes");
    await page.locator(".client").filter({ hasText: "demo-spa" }).click();
    await page
      .getByRole("navigation", { name: "Secciones del cliente" })
      .getByRole("button", { name: "Seguridad", exact: true })
      .click();
    const clientPanel = page.locator("app-session-security-panel");
    await expect(sourceLine(clientPanel, 0)).toContainText("Se aplica 6 h");
    await expect(sourceLine(clientPanel, 0)).toContainText("Heredado de Aplicación");
    await expect(sourceLine(clientPanel, 1)).toContainText("Se aplica 5 min");
    await expect(sourceLine(clientPanel, 1)).toContainText("Heredado de Aplicación");
    await openValues(clientPanel);
    await clientPanel.locator("input[name=sessionMaxHours]").fill("3");
    await clientPanel.locator("input[name=sessionIdleMinutes]").fill("2");
    await clientPanel
      .getByRole("button", { name: "Guardar", exact: true })
      .click();
    await expect(sourceLine(clientPanel, 0)).toContainText("Se aplica 3 h");
    await expect(sourceLine(clientPanel, 0)).toContainText("Definido aquí");
    await expect(sourceLine(clientPanel, 1)).toContainText("Se aplica 2 min");
    await expect(sourceLine(clientPanel, 1)).toContainText("Definido aquí");
    await clientPanel.locator("input[name=sessionMaxHours]").fill("");
    await clientPanel.locator("input[name=sessionIdleMinutes]").fill("");
    await clientPanel
      .getByRole("button", { name: "Guardar", exact: true })
      .click();
    await expect(sourceLine(clientPanel, 0)).toContainText("Se aplica 6 h");
    await expect(sourceLine(clientPanel, 0)).toContainText("Heredado de Aplicación");
    await page
      .getByRole("link", { name: `← ${demoAppName} · Clientes` })
      .click();
    await appTab(page, "Seguridad");
    await openValues(appPanel);
    await appPanel.locator("input[name=sessionMaxHours]").fill("");
    await appPanel.locator("input[name=sessionIdleMinutes]").fill("");
    await appPanel
      .getByRole("button", { name: "Guardar", exact: true })
      .click();
    await expect(sourceLine(appPanel, 0)).toContainText("Heredado de Global");
  });
  test("revocar el acceso de otro navegador cierra su portal y conserva el actual", async ({
    page,
    browser,
    baseURL,
  }) => {
    const sessionResponse = (response: import("@playwright/test").Response) =>
      /\/api\/user\/[^/]+\/sessions$/.test(new URL(response.url()).pathname) &&
      response.ok();
    await login(page);
    await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
    const listed = page.waitForResponse(sessionResponse);
    await profileTab(page, "Sesiones");
    const current = (
      (await (await listed).json()) as {
        items: { id: string; current: boolean }[];
      }
    ).items.find((session) => session.current)!;
    expect(current).toBeDefined();
    const otherContext = await browser.newContext({ baseURL, locale: 'es-ES' });
    try {
      const other = await otherContext.newPage();
      await login(other);
      await other.getByRole("link", { name: "Mi perfil", exact: true }).click();
      await profileTab(other, "Sesiones");
      const revoked = other.waitForResponse(
        (response) =>
          response.url().endsWith(`/sessions/${current.id}/revoke`) &&
          response.ok(),
      );
      other.once("dialog", (dialog) => dialog.accept());
      await other
        .locator(`[data-session-id="${current.id}"]`)
        .getByRole("button", { name: "Revocar acceso", exact: true })
        .click();
      await revoked;
      await page.getByRole("link", { name: "Apps", exact: true }).click();
      await expect(
        page.getByRole("button", { name: "Entrar con SSO" }),
      ).toBeVisible();
      await other.getByRole("link", { name: "Apps", exact: true }).click();
      await expect(
        other.locator(".app-row").filter({ hasText: demoAppName }),
      ).toBeVisible();
    } finally {
      await otherContext.close();
    }
  });
  test("las pestañas tienen dirección propia, las migas vuelven atrás y Ctrl+K salta a una app", async ({
    page,
  }) => {
    await login(page);
    await page.getByRole("link", { name: "Apps", exact: true }).click();
    await page.locator(".app-row").filter({ hasText: demoAppName }).click();
    await appTab(page, "Roles");
    await expect(page).toHaveURL(/tab=roles/);
    await page.reload();
    await expect(page.locator("input[name=roleName]")).toBeVisible();
    const crumbs = page.getByRole("navigation", { name: "Ruta de navegación" });
    await expect(crumbs.locator("[aria-current=page]")).toHaveText("Roles");
    await page.goBack();
    await expect(page).not.toHaveURL(/tab=roles/);
    await crumbs
      .getByRole("link", { name: "Aplicaciones", exact: true })
      .click();
    await expect(page.locator(".app-row").first()).toBeVisible();
    await page.keyboard.press("Control+k");
    const palette = page.getByRole("dialog", { name: "Búsqueda rápida" });
    await palette.getByRole("combobox").fill(demoAppName);
    await palette.getByRole("option").filter({ hasText: demoAppName }).click();
    await expect(
      page
        .getByRole("navigation", { name: "Secciones de la aplicación" })
        .getByRole("link", { name: "Clientes", exact: true }),
    ).toBeVisible();
  });
  test("guarda roles, audiencias, policies y un cliente público con su audiencia", async ({
    page,
  }) => {
    await login(page);
    await page.getByRole("link", { name: "Apps", exact: true }).click();
    await page.locator(".app-row").filter({ hasText: demoAppName }).click();
    await appTab(page, "Roles");
    await page.locator("input[name=roleName]").fill("writer-e2e");
    await page.getByRole("button", { name: "Crear", exact: true }).click();
    await expect(
      page.locator(".role-list li").filter({ hasText: "writer-e2e" }),
    ).toBeVisible();
    await appTab(page, "Audiencias");
    await page
      .getByRole("button", { name: "Nueva audiencia", exact: true })
      .click();
    const audDialog = page.getByRole("dialog", { name: "Nueva audiencia" });
    await audDialog.locator("input[name=aud]").fill("UI_E2E");
    await audDialog.getByRole("button", { name: "Crear", exact: true }).click();
    await expect(page.getByRole("heading", { name: "UI_E2E" })).toBeVisible();
    await page
      .getByRole("button", { name: "Nueva policy", exact: true })
      .click();
    const policyDialog = page.getByRole("dialog", { name: "Nueva policy" });
    await policyDialog.locator("input[name=policyPath]").fill("/reports/**");
    await policyDialog
      .getByRole("checkbox", { name: "writer-e2e", exact: true })
      .check();
    await policyDialog
      .getByRole("button", { name: "Crear", exact: true })
      .click();
    await expect(
      page.locator(".policy-item").filter({ hasText: "/reports/**" }),
    ).toContainText("writer-e2e");
    await appTab(page, "Clientes");
    const clientTab = (name: string) =>
      page
        .getByRole("navigation", { name: "Secciones del cliente" })
        .getByRole("button", { name, exact: true })
        .click();
    await page
      .getByRole("button", { name: "Nuevo cliente", exact: true })
      .click();
    await page.locator("input[name=clientId]").fill("ui-e2e-public");
    await page
      .locator("textarea[name=redirectUris]")
      .fill("https://construk.es/callback");
    await clientTab("Tokens");
    await page.locator("select[name=clientTokenFormat]").selectOption("JWT");
    await clientTab("Permisos");
    await page.getByRole("checkbox", { name: "UI_E2E", exact: true }).check();
    await page
      .getByRole("button", { name: "Crear cliente", exact: true })
      .click();
    await expect(
      page.getByRole("heading", { name: "ui-e2e-public", level: 1 }),
    ).toBeVisible();
    await expect(
      page.getByRole("button", { name: "Guardar", exact: true }),
    ).toBeEnabled();
    await page
      .getByRole("link", { name: `← ${demoAppName} · Clientes` })
      .click();
    await page.locator(".client").filter({ hasText: "ui-e2e-public" }).click();
    await clientTab("Permisos");
    await expect(
      page.getByRole("checkbox", { name: "UI_E2E", exact: true }),
    ).toBeChecked();
    await clientTab("Tokens");
    await expect(page.locator("select[name=clientTokenFormat]")).toHaveValue(
      "JWT",
    );
    page.once("dialog", (dialog) => dialog.accept());
    await page.getByRole("button", { name: "Eliminar", exact: true }).click();
    await expect(
      page.locator(".client").filter({ hasText: "ui-e2e-public" }),
    ).toHaveCount(0);
  });
  test("guarda el formato por aplicación y permite restaurar la herencia", async ({
    page,
  }) => {
    await login(page);
    await page.getByRole("link", { name: "Apps", exact: true }).click();
    await page.locator(".app-row").filter({ hasText: demoAppName }).click();
    await appTab(page, "Ajustes");
    await expect(page).toHaveURL(/tab=settings/);
    const format = page.locator("select[name=appTokenFormat]");
    for (const value of ["JWT", "INHERIT"]) {
      await format.selectOption(value);
      const updated = page.waitForResponse(
        (response) =>
          response.url().endsWith("/api/superadmin/apps/DEMO") &&
          response.request().method() === "PUT",
      );
      await page
        .locator("form")
        .getByRole("button", { name: "Guardar", exact: true })
        .click();
      // The PUT body may already be gone from devtools; the status and the form show the result.
      expect((await updated).status()).toBe(200);
      await expect(format).toHaveValue(value);
    }
  });
  test("crea un usuario y su tarjeta MFA; Escape cierra y elimina el contenido sensible", async ({
    page,
  }) => {
    await login(page);
    await page.getByRole("link", { name: "Usuarios", exact: true }).click();
    await page.getByRole("button", { name: "Nuevo", exact: true }).click();
    await page.locator("input[name=createUsername]").fill("card-e2e");
    await page.locator("input[name=createEmail]").fill("card-e2e@example.test");
    await page
      .locator("input[name=createTempPassword]")
      .fill("CardFixture!2026");
    await page.getByRole("button", { name: "Crear", exact: true }).click();
    await expect(page.locator("input[name=editUsername]")).toHaveValue(
      "card-e2e",
    );
    await page.getByRole("button", { name: "Seguridad", exact: true }).click();
    await page
      .getByRole("button", { name: "Generar tarjeta", exact: true })
      .click();
    const modal = page.getByRole("dialog", {
      name: "Tarjeta de coordenadas",
      exact: true,
    });
    await expect(modal).toBeVisible({ timeout: 60_000 });
    await expect(modal.locator(".coord-row")).toHaveCount(5);
    expect(
      await page.evaluate(
        () => document.activeElement?.closest("dialog") !== null,
      ),
    ).toBe(true);
    await page.keyboard.press("Escape");
    await expect(modal).toHaveCount(0);
    await expect(
      page.getByRole("button", {
        name: "Usar recuperación para reponer",
        exact: true,
      }),
    ).toBeDisabled();
    await expect(
      page.getByRole("button", {
        name: "Consultar solicitud antes de aprobar",
        exact: true,
      }),
    ).toBeVisible();
  });
});

test.describe("Contrato con el BFF", () => {
  test.skip(
    realServer,
    "Las respuestas del BFF se controlan en el servidor simulado.",
  );
  test("muestra el fallo de login que devuelve el BFF", async ({ page }) => {
    await page.goto(root + "login?error=login_failed");
    await expect(page.getByRole("alert")).toContainText(
      "No se ha podido validar",
    );
    await expect(
      page.getByRole("button", { name: "Entrar con SSO" }),
    ).toBeEnabled();
  });
  test("una sesión que el BFF ya no reconoce vuelve al login", async ({
    page,
    context,
  }) => {
    await login(page);
    await context.clearCookies();
    await page.goto(root + "app/apps");
    await expect(
      page.getByRole("button", { name: "Entrar con SSO" }),
    ).toBeVisible();
  });
  test("las escrituras llevan el token CSRF de la sesión y ningún bearer", async ({
    page,
  }) => {
    await login(page);
    const csrf = await page.evaluate(
      async () =>
        (
          (await (
            await fetch("/auth-server/bff/portal-admin/session")
          ).json()) as {
            csrfToken: string;
          }
        ).csrfToken,
    );
    const write = page.waitForRequest(
      (r) =>
        r.url().includes("/bff/portal-admin/api/") &&
        !["GET", "HEAD"].includes(r.method()),
    );
    await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
    await profileTab(page, "Correo");
    await page
      .getByRole("button", { name: "Solicitar código", exact: true })
      .click();
    const request = await write;
    expect(request.headers()["x-csrf-token"]).toBe(csrf);
    expect(request.headers()["authorization"]).toBeUndefined();
  });
  test("una marca configurada se aplica sin más configuración del navegador", async ({
    page,
  }) => {
    await page.route("**/portal-config.js", (route) =>
      route.fulfill({
        contentType: "text/javascript",
        body: 'window.portalAdminConfig = { brandName: "Marca de prueba" };',
      }),
    );
    await page.goto(root + "login");
    await expect(
      page.getByText("Marca de prueba", { exact: true }),
    ).toBeVisible();
    await expect(page).toHaveTitle("Marca de prueba · Administración");
    await page.getByRole("button", { name: "Entrar con SSO" }).click();
    await expect(page.locator("input[name=username]")).toBeVisible();
  });
});

test("pagina accesos y exige confirmar antes de revocar por cualquier ámbito", async ({
  page,
}) => {
  test.skip(
    realServer,
    "Contrato paginado y cancelaciones con respuestas controladas.",
  );
  let writes = 0;
  await page.route("**/api/user/*/sessions?*", (route) => {
    const currentPage = Number(
      new URL(route.request().url()).searchParams.get("page"),
    );
    return route.fulfill({
      json: {
        items: [
          {
            id: `grant-${currentPage}`,
            clientId: `cliente-pagina-${currentPage}`,
            appCode: "DEMO",
            scopes: ["openid"],
            createdAt: "2026-01-01T00:00:00Z",
            expiresAt: "2099-01-01T00:00:00Z",
            accessExpiresAt: "2099-01-01T00:00:00Z",
            refreshExpiresAt: null,
            renewable: false,
            revoked: false,
            tokenType: "Bearer",
            lastUsedAt: "2026-01-01T00:00:00Z",
            state: "ACCESS_ONLY",
            opSessionId: "browser",
            accessTokenFormat: "JWT",
            current: false,
          },
        ],
        total: 11,
        page: currentPage,
        size: 10,
      },
    });
  });
  await page.route("**/api/user/*/op-sessions?*", (route) =>
    route.fulfill({
      json: {
        items: [
          {
            id: "browser",
            deviceLabel: "Navegador",
            authenticatedAt: "2026-01-01T00:00:00Z",
            lastSeenAt: "2026-01-01T00:00:00Z",
            expiresAt: "2099-01-01T00:00:00Z",
            state: "ACTIVE",
            current: false,
          },
        ],
        total: 1,
        page: 0,
        size: 10,
      },
    }),
  );
  await page.route("**/api/user/*/**/revoke*", (route) => {
    writes++;
    return route.fulfill({ json: { currentSessionRevoked: false } });
  });
  await login(page);
  await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
  await profileTab(page, "Sesiones");
  const nav = page.getByRole("navigation", { name: "Páginas de accesos" });
  await expect(page.locator('[data-session-id="grant-0"]')).toBeVisible();
  await nav.getByRole("button", { name: "Siguiente" }).click();
  await expect(page.locator('[data-session-id="grant-1"]')).toBeVisible();
  await expect(nav.getByRole("button", { name: "Siguiente" })).toBeDisabled();
  for (const label of [
    "Revocar acceso",
    "Cerrar navegador y revocar accesos",
    "Cerrar todas las sesiones",
  ]) {
    page.once("dialog", (dialog) => dialog.dismiss());
    await page.getByRole("button", { name: label, exact: true }).click();
  }
  expect(writes).toBe(0);
  await nav.getByRole("button", { name: "Anterior" }).click();
  await expect(page.locator('[data-session-id="grant-0"]')).toBeVisible();
});

test.describe("Cierre de navegadores y global contra el servidor real", () => {
  test.skip(
    !realServer,
    "La revocación se verifica contra el estado persistido del servidor.",
  );
  test("cierra otro navegador, conserva el actual y termina todos los accesos con cierre global", async ({
    page,
    browser,
    baseURL,
  }) => {
    const deviceResponse = (response: import("@playwright/test").Response) =>
      /\/api\/user\/[^/]+\/op-sessions$/.test(
        new URL(response.url()).pathname,
      ) && response.ok();
    await login(page);
    const devices = page.waitForResponse(deviceResponse);
    await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
    await profileTab(page, "Sesiones");
    const firstDevice = (
      (await (await devices).json()) as {
        items: { id: string; current: boolean }[];
      }
    ).items.find((d) => d.current)!;
    expect(firstDevice).toBeDefined();
    const context = await browser.newContext({ baseURL, locale: 'es-ES' });
    try {
      const other = await context.newPage();
      await login(other);
      await other.getByRole("link", { name: "Mi perfil", exact: true }).click();
      await profileTab(other, "Sesiones");
      const closed = other.waitForResponse(
        (response) =>
          response.url().endsWith(`/op-sessions/${firstDevice.id}/revoke`) &&
          response.ok(),
      );
      other.once("dialog", (dialog) => dialog.accept());
      await other
        .locator(`[data-op-session-id="${firstDevice.id}"]`)
        .getByRole("button", { name: "Cerrar navegador y revocar accesos" })
        .click();
      expect(await (await closed).json()).toEqual({
        currentSessionRevoked: false,
      });
      // The first browser's BFF session can no longer reach the admin API.
      await page.getByRole("link", { name: "Apps", exact: true }).click();
      await expect(
        page.getByRole("button", { name: "Entrar con SSO" }),
      ).toBeVisible();
      await expect(
        other.getByRole("button", { name: "Cerrar todas las sesiones" }),
      ).toBeEnabled();
      const global = other.waitForResponse(
        (response) =>
          response.url().endsWith("/sessions/revoke-all") && response.ok(),
      );
      other.once("dialog", (dialog) => dialog.accept());
      await other
        .getByRole("button", { name: "Cerrar todas las sesiones" })
        .click();
      expect(await (await global).json()).toEqual({
        currentSessionRevoked: true,
      });
      await expect(
        other.getByRole("button", { name: "Entrar con SSO" }),
      ).toBeVisible();
      // An old server cookie cannot silently re-establish the closed OP session.
      await startLogin(page);
      await finishLogin(page);
      await expect(
        page.getByRole("link", { name: "Mi perfil", exact: true }),
      ).toBeVisible();
    } finally {
      await context.close();
    }
  });
  test("cerrar el navegador actual limpia el portal inmediatamente", async ({
    page,
  }, testInfo) => {
    await login(page);
    await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
    await expect(page).toHaveURL(/\/app\/self(?:[/?#]|$)/);
    const sessions = page.waitForResponse(
      (response) =>
        /\/api\/user\/[^/]+\/op-sessions$/.test(
          new URL(response.url()).pathname,
        ) &&
        new URL(response.url()).searchParams.get("size") === "5" &&
        response.ok(),
    );
    await profileTab(page, "Sesiones");
    const data = (await (await sessions).json()) as {
      items: { id: string; current: boolean }[];
    };
    const active = data.items.find((session) => session.current);
    expect(active).toBeDefined();
    const row = page.locator(`[data-op-session-id="${active!.id}"]`);
    await expect(row).toBeVisible();
    await row.scrollIntoViewIfNeeded();
    await page.screenshot({
      path: testInfo.outputPath(
        tokenFormat === "JWT"
          ? "portal-sessions-jwt.png"
          : "portal-sessions.png",
      ),
    });
    const response = page.waitForResponse(
      (r) =>
        /\/op-sessions\/[^/]+\/revoke$/.test(new URL(r.url()).pathname) &&
        r.ok(),
    );
    page.once("dialog", (dialog) => dialog.accept());
    await row
      .getByRole("button", { name: "Cerrar navegador y revocar accesos" })
      .click();
    expect(await (await response).json()).toEqual({
      currentSessionRevoked: true,
    });
    await expect(
      page.getByRole("button", { name: "Entrar con SSO" }),
    ).toBeVisible();
  });
});

test("el perfil solicita verificación por POST y permite reautenticación explícita", async ({
  page,
}) => {
  if (!realServer) {
    await page.route("**/api/user/*/email-verification/request", (route) =>
      route.fulfill({
        json: {
          email: "fixture@example.test",
          verified: false,
          verifiedAt: null,
          emailVersion: 1,
          challengeId: "challenge",
          expiresAt: "2030-01-01T00:10:00Z",
        },
      }),
    );
    await page.route("**/api/user/*/email-verification/confirm", (route) =>
      route.fulfill({ status: 400, body: "" }),
    );
  }
  await login(page);
  await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
  await profileTab(page, "Correo");
  await expect(
    page.getByText("Correo sin verificar", { exact: true }),
  ).toBeVisible();
  const requested = page.waitForRequest((r) =>
    r.url().endsWith("/email-verification/request"),
  );
  await page
    .getByRole("button", { name: "Solicitar código", exact: true })
    .click();
  expect((await requested).method()).toBe("POST");
  await page.getByLabel("Código de ocho dígitos").fill("00000000");
  const confirmed = page.waitForRequest((r) =>
    r.url().endsWith("/email-verification/confirm"),
  );
  await page
    .getByRole("button", { name: "Confirmar correo", exact: true })
    .click();
  const request = await confirmed;
  expect(request.method()).toBe("POST");
  expect(new URL(request.url()).searchParams.has("code")).toBe(false);
  await expect(page.getByLabel("Código de ocho dígitos")).toHaveValue("");
  const fresh = page.waitForRequest((r) =>
    r.url().includes("/bff/portal-admin/login?"),
  );
  await page
    .getByRole("button", { name: "Volver a autenticarme", exact: true })
    .click();
  const url = new URL((await fresh).url());
  expect(url.searchParams.get("prompt")).toBe("login");
  expect(url.searchParams.get("max_age")).toBe("0");
  await expect(page.locator("input[name=username]")).toBeVisible();
  await finishLogin(page);
  await expect(
    page.getByRole("link", { name: "Mi perfil", exact: true }),
  ).toBeVisible();
});

test("la confirmación actualiza el estado del correo sin persistir el código", async ({
  page,
}) => {
  test.skip(
    realServer,
    "La prueba de posesión real se cubre con MockMvc y outbox cifrada; el navegador usa SMTP simulado",
  );
  let verified = false;
  await page.route("**/api/user/*/email-verification", (route) =>
    route.fulfill({
      json: {
        email: "fixture@example.test",
        verified,
        verifiedAt: verified ? "2030-01-01T00:00:00Z" : null,
        emailVersion: 1,
        challengeId: null,
        expiresAt: null,
      },
    }),
  );
  await page.route("**/api/user/*/email-verification/request", (route) =>
    route.fulfill({
      json: {
        email: "fixture@example.test",
        verified: false,
        emailVersion: 1,
        challengeId: "challenge",
        expiresAt: "2030-01-01T00:10:00Z",
      },
    }),
  );
  await page.route("**/api/user/*/email-verification/confirm", (route) => {
    verified = true;
    return route.fulfill({ status: 204, body: "" });
  });
  await login(page);
  await page.getByRole("link", { name: "Mi perfil", exact: true }).click();
  await profileTab(page, "Correo");
  await page
    .getByRole("button", { name: "Solicitar código", exact: true })
    .click();
  await page.getByLabel("Código de ocho dígitos").fill("12345678");
  await page
    .getByRole("button", { name: "Confirmar correo", exact: true })
    .click();
  await expect(
    page.getByText("Correo verificado", { exact: true }),
  ).toBeVisible();
  const stored = await page.evaluate(() =>
    JSON.stringify({ ...localStorage, ...sessionStorage }),
  );
  expect(stored).not.toContain("12345678");
  expect(stored).not.toContain("challenge");
});

test.describe("Nivel de acceso de una aplicación", () => {
  test.skip(
    realServer,
    "El nivel se calcula en el portal con las respuestas controladas de la política efectiva.",
  );
  const view = (effective: Record<string, unknown>) => ({
    globalDefaults: effective,
    appOverride: effective,
    effective,
    hasOverride: true,
    guardrails: {
      attemptsMin: 1,
      attemptsMax: 100,
      lockMinutesMin: 0,
      lockMinutesMax: 10080,
      maxAgeDaysCap: 0,
      requireMfa: false,
    },
  });
  const strict = {
    maxPwdAttempts: 5,
    maxMfaAttempts: 5,
    pwdHistorySize: 5,
    pwdMaxAgeDays: 180,
    lockPwdMinutes: 15,
    lockMfaMinutes: 15,
    contactEmail: null,
    requireMfa: true,
  };
  async function openSecurity(page: Page, effective: Record<string, unknown>) {
    await page.route("**/superadmin/apps/DEMO/security-policy", (route) =>
      route.fulfill({ json: view(effective) }),
    );
    await login(page);
    await page.getByRole("link", { name: "Apps", exact: true }).click();
    await page.locator(".app-row").filter({ hasText: demoAppName }).click();
    await appTab(page, "Seguridad");
    await page
      .getByRole("navigation", { name: "Secciones de seguridad" })
      .getByRole("link", { name: "Bloqueos y caducidad", exact: true })
      .click();
  }
  test("muestra L3 con MFA, pocos intentos y bloqueo largo", async ({
    page,
  }) => {
    await openSecurity(page, strict);
    const chip = page.getByText("Nivel de acceso: L3", { exact: true });
    await expect(chip).toBeVisible();
    await expect(chip).toHaveAttribute("title", "Nivel máximo");
  });
  test("baja a L1 sin MFA y explica qué falta para subir", async ({ page }) => {
    await openSecurity(page, { ...strict, requireMfa: false });
    const chip = page.getByText("Nivel de acceso: L1", { exact: true });
    await expect(chip).toBeVisible();
    await expect(chip).toHaveAttribute("title", "Para subir: Exigir MFA");
  });
});

test.describe("Grupos de usuarios", () => {
  test.skip(
    realServer,
    "El recorrido usa un servidor de grupos simulado y en memoria dentro del navegador.",
  );
  test("crea un grupo, añade un miembro y un rol heredado", async ({
    page,
  }) => {
    type Member = {
      userId: string;
      username: string;
      email: string | null;
      groupAdmin: boolean;
    };
    const group = {
      id: 1,
      slug: "",
      name: "",
      enabled: true,
      members: [] as Member[],
      roles: [] as { appCode: string; name: string }[],
      attributes: [] as unknown[],
    };
    let created = false;
    await page.route("**/api/groups**", async (route) => {
      const request = route.request();
      const path = new URL(request.url()).pathname.split("/api/groups")[1];
      const body = request.postDataJSON?.() ?? {};
      if (request.method() === "GET" && path === "")
        return route.fulfill({
          json: created
            ? [
                {
                  id: 1,
                  slug: group.slug,
                  name: group.name,
                  enabled: true,
                  members: group.members.length,
                },
              ]
            : [],
        });
      if (request.method() === "POST" && path === "") {
        created = true;
        group.slug = body.slug;
        group.name = body.name;
        return route.fulfill({ json: group });
      }
      if (request.method() === "POST" && path === "/1/members") {
        group.members.push({
          userId: "u-1",
          username: body.username,
          email: null,
          groupAdmin: false,
        });
        return route.fulfill({ json: group });
      }
      if (request.method() === "POST" && path === "/1/roles") {
        group.roles.push({ appCode: body.appCode, name: body.name });
        return route.fulfill({ json: group });
      }
      if (request.method() === "GET" && path === "/1")
        return route.fulfill({ json: group });
      return route.fulfill({ status: 404, json: {} });
    });
    await login(page);
    await page.getByRole("link", { name: "Grupos", exact: true }).click();
    await expect(page.getByText("No hay grupos todavía.")).toBeVisible();
    await page.getByRole("button", { name: "Nuevo grupo", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Nuevo grupo" });
    await dialog.getByLabel("Nombre del grupo").fill("Acme S.L.");
    await dialog.getByLabel("Código del grupo").fill("acme");
    await dialog
      .getByRole("button", { name: "Crear grupo", exact: true })
      .click();
    // The new group opens on its own page, with its address.
    await expect(
      page.getByRole("heading", { name: /Acme S\.L\./, level: 1 }),
    ).toBeVisible();
    await expect(page).toHaveURL(/\/app\/groups\/1$/);
    await page.getByLabel("Usuario a añadir").fill("ana");
    await page.getByRole("button", { name: "Añadir", exact: true }).click();
    await expect(page.getByText("ana", { exact: true })).toBeVisible();
    await page.getByLabel("Código de la aplicación").fill("DEMO");
    await page.getByLabel("Nombre del rol").fill("reader");
    await page.getByRole("button", { name: "Añadir rol", exact: true }).click();
    await expect(page.getByText("DEMO · reader")).toBeVisible();
    await page.getByRole("link", { name: "← Grupos", exact: true }).click();
    await expect(page.getByRole("cell", { name: /Acme S\.L\./ })).toBeVisible();
  });
});
