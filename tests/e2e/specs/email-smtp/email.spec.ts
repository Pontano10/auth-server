import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { expect, test } from '@playwright/test';
import { ORIGIN, ISSUER, identityTokens, PASSWORD } from '../../support/platform/auth';
import {
  extractMfaCode,
  extractRecoveryCredential,
  extractRecoveryLink,
  extractVerificationCode,
  receiveEmail,
} from '../../support/mailpit';

// The list reporter hides the page when a locator times out; print what the browser actually got so a
// failing run shows the cause (error page, redirect, blank) without downloading the artifacts.
test.afterEach(async ({ page, request }, testInfo) => {
  if (testInfo.status === testInfo.expectedStatus) return;
  const body = await page
    .locator('body')
    .innerText({ timeout: 2_000 })
    .catch(() => '(sin cuerpo)');
  const health = await request
    .get(`${ISSUER}/login.html`, { timeout: 5_000 })
    .then((r) => String(r.status()))
    .catch((e: Error) => `error: ${e.message}`);
  console.log(
    `[diagnóstico] ${testInfo.title}\n  url: ${page.url()}\n  GET login.html: ${health}\n  cuerpo: ${body.slice(0, 1200).replace(/\s+/g, ' ')}`,
  );
});

const identityTestUserIds = {
  verification: '00000000-0000-4000-8000-000000000005',
};
const e2eCallback = `${ORIGIN}/demo/callback`;

test('la verificación de correo consume un código recibido por SMTP una sola vez', async ({
  page,
  request,
}) => {
  const identity = await identityTokens(page, request, 'mail-verification-e2e');
  const startedAt = Date.now();
  const endpoint = `${ISSUER}/admin/user/${identityTestUserIds.verification}/email-verification`;
  const headers = { Authorization: `Bearer ${identity.access_token}` };
  const requested = await request.post(`${endpoint}/request`, { headers });
  expect(requested.status()).toBe(200);
  const challenge = (await requested.json()) as { challengeId: string };
  const email = await receiveEmail(
    'mail-verification-e2e@example.test',
    'es tu código de verificación de construk.es',
    startedAt,
  );
  const code = extractVerificationCode(email);
  const incorrect = code === '00000000' ? '00000001' : '00000000';

  const rejected = await request.post(`${endpoint}/confirm`, {
    headers,
    data: { challengeId: challenge.challengeId, code: incorrect },
  });
  expect(rejected.status()).toBe(400);
  const confirmed = await request.post(`${endpoint}/confirm`, {
    headers,
    data: { challengeId: challenge.challengeId, code },
  });
  expect(confirmed.status()).toBe(204);
  const replay = await request.post(`${endpoint}/confirm`, {
    headers,
    data: { challengeId: challenge.challengeId, code },
  });
  expect(replay.status()).toBe(400);
  const status = await request.get(endpoint, { headers });
  expect(status.status()).toBe(200);
  expect(((await status.json()) as { verified: boolean }).verified).toBe(true);
});

test('MFA por email entrega el código por SMTP y rechaza el código incorrecto', async ({
  page,
  request,
}) => {
  const verifier = randomBytes(32).toString('base64url');
  const state = randomBytes(16).toString('base64url');
  const authorize = new URL(`${ISSUER}/authorize`);
  authorize.search = new URLSearchParams({
    response_type: 'code',
    client_id: 'identity-test-spa',
    redirect_uri: e2eCallback,
    scope: 'openid profile email',
    state,
    nonce: randomBytes(16).toString('base64url'),
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
    code_challenge_method: 'S256',
    prompt: 'consent',
  }).toString();

  await page.goto(authorize.toString());
  await expect(page.locator('#username')).toBeVisible();
  await page.locator('#username').fill('mail-mfa-e2e');
  await page.locator('#password').fill(PASSWORD);
  const startedAt = Date.now();
  await page.locator('#submitBtn').click();
  await page.waitForURL((url) => /\/mfa(?:\.html)?$/.test(url.pathname));

  const email = await receiveEmail(
    'mail-mfa-e2e@example.test',
    'es tu código de inicio de sesión de construk.es',
    startedAt,
  );
  const code = extractMfaCode(email);
  const incorrect = code === '000000' ? '000001' : '000000';
  await page.locator('#code').fill(incorrect);
  // Wait for the error document to finish loading: its pageshow handler clears secrets.
  // Seeing #err alone can precede pageshow and lose the next code before submission.
  await Promise.all([
    page.waitForURL(
      (url) =>
        /\/mfa(?:\.html)?$/.test(url.pathname) &&
        url.searchParams.get('error') === 'invalid_code',
    ),
    page.getByRole('button', { name: 'Confirmar', exact: true }).click(),
  ]);
  await expect(page.locator('#err')).toBeVisible();
  await page.locator('#code').fill(code);
  await Promise.all([
    page.waitForURL((url) => /\/consent(?:\.html)?$/.test(url.pathname)),
    page.getByRole('button', { name: 'Confirmar', exact: true }).click(),
  ]);
  await page.getByRole('button', { name: 'Aceptar', exact: true }).click();
  await page.waitForURL((url) => url.href.startsWith(e2eCallback));
  const callback = new URL(page.url());
  expect(callback.searchParams.get('state')).toBe(state);

  const response = await request.post(`${ISSUER}/token`, {
    form: {
      grant_type: 'authorization_code',
      code: callback.searchParams.get('code')!,
      redirect_uri: e2eCallback,
      client_id: 'identity-test-spa',
      code_verifier: verifier,
    },
  });
  expect(response.status()).toBe(200);
  const token = (await response.json()) as { id_token: string };
  const claims = JSON.parse(
    Buffer.from(token.id_token.split('.')[1], 'base64url').toString('utf8'),
  ) as { amr?: string[] };
  expect(claims.amr).toContain('otp');
  const retainedCode = await page.evaluate(
    (values) => {
      const stored = JSON.stringify({ ...localStorage, ...sessionStorage });
      return values.some((value) => stored.includes(value));
    },
    [code, incorrect],
  );
  expect(retainedCode).toBe(false);
});

test('la recuperación cambia la contraseña y entrega la notificación de seguridad', async ({
  page,
  request,
}) => {
  const recoveryPage = `${ISSUER}/recover.html`;
  const startedAt = Date.now();
  await page.goto(recoveryPage);
  await page.getByLabel('Nombre de usuario', { exact: true }).fill('mail-recovery-e2e');
  await page.getByRole('button', { name: 'Solicitar recuperación', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('Si la cuenta permite recuperación');
  const recoveryEmail = await receiveEmail(
    'mail-recovery-e2e@example.test',
    'Recuperación de contraseña de construk.es',
    startedAt,
  );
  const credential = extractRecoveryCredential(recoveryEmail);
  const nextPassword = 'MailRecoveryChanged123!';

  // The mail button only pre-fills the field: nothing is submitted and the address bar is cleaned.
  await page.goto(extractRecoveryLink(recoveryEmail));
  await expect(page.getByLabel('Credencial recibida por correo')).toHaveValue(credential);
  expect(new URL(page.url()).hash).toBe('');

  await page.getByLabel('Credencial recibida por correo').fill(credential);
  await page.getByLabel('Nueva contraseña', { exact: true }).fill(nextPassword);
  await page.getByLabel('Repetir nueva contraseña').fill(nextPassword);
  const changedAt = Date.now();
  await page.getByRole('button', { name: 'Restablecer contraseña', exact: true }).click();
  await expect(page.getByRole('status')).toContainText('Contraseña restablecida');
  const notification = await receiveEmail(
    'mail-recovery-e2e@example.test',
    'Contraseña recuperada',
    changedAt,
  );
  const notificationContainsSecrets = [credential, nextPassword].some((secret) =>
    `${notification.HTML ?? ''}\n${notification.Text ?? ''}`.includes(secret),
  );
  expect(notificationContainsSecrets).toBe(false);
  const browserRetainsSecrets = await page.evaluate(
    (values) => {
      const stored = JSON.stringify({ ...localStorage, ...sessionStorage });
      return values.some((value) => stored.includes(value));
    },
    [credential, nextPassword],
  );
  expect(browserRetainsSecrets).toBe(false);
  expect(page.url().includes(credential)).toBe(false);
  await identityTokens(page, request, 'mail-recovery-e2e', nextPassword);
});

test('el outbox reintenta el envío tras una caída breve del SMTP', async ({ page }) => {
  const mailpitContainerId = process.env['AUTH_MONO_MAILPIT_CONTAINER_ID'] ?? '';
  const databaseContainerId = process.env['AUTH_MONO_DB_CONTAINER_ID'] ?? '';
  const engine = process.env['AUTH_MONO_ENGINE'] ?? '';
  expect(mailpitContainerId).toMatch(/^[a-f0-9]{12,64}$/i);
  expect(databaseContainerId).toMatch(/^[a-f0-9]{12,64}$/i);
  expect(['postgresql', 'mariadb']).toContain(engine);
  const startedAt = Date.now();
  execFileSync('docker', ['stop', mailpitContainerId], {
    stdio: 'ignore',
    windowsHide: true,
  });
  try {
    await page.goto(`${ISSUER}/recover.html`);
    await page.getByLabel('Nombre de usuario', { exact: true }).fill('mail-outbox-e2e');
    await page.getByRole('button', { name: 'Solicitar recuperación', exact: true }).click();
    await expect(page.getByRole('status')).toContainText('Si la cuenta permite recuperación');
    await expect
      .poll(
        () => {
          const sql =
            engine === 'postgresql'
              ? `PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U authserver -d auth -Atqc "SELECT attempts || '|' || COALESCE(last_error, '') || '|' || status FROM identity_outbox WHERE event_type = 'IDENTITY_MAIL' AND created_at >= CURRENT_TIMESTAMP - INTERVAL '2 minutes' ORDER BY created_at DESC LIMIT 1"`
              : `MYSQL_PWD="$MARIADB_PASSWORD" mysql -N -B -h 127.0.0.1 -u auth_server auth -e "SELECT CONCAT(attempts, '|', COALESCE(last_error, ''), '|', status) FROM identity_outbox WHERE event_type = 'IDENTITY_MAIL' AND created_at >= CURRENT_TIMESTAMP - INTERVAL 2 MINUTE ORDER BY created_at DESC LIMIT 1"`;
          return execFileSync('docker', ['exec', databaseContainerId, 'sh', '-lc', sql], {
            encoding: 'utf8',
            timeout: 5000,
            windowsHide: true,
            stdio: ['ignore', 'pipe', 'ignore'],
          }).trim();
        },
        { timeout: 20_000, intervals: [250, 500, 1000] },
      )
      .toMatch(/^[1-9]\d*\|SMTP_UNAVAILABLE\|PENDING$/);
  } finally {
    execFileSync('docker', ['start', mailpitContainerId], {
      stdio: 'ignore',
      windowsHide: true,
    });
  }
  const email = await receiveEmail(
    'mail-outbox-e2e@example.test',
    'Recuperación de contraseña de construk.es',
    startedAt,
  );
  expect(email.Subject).toBe('Recuperación de contraseña de construk.es');
});
