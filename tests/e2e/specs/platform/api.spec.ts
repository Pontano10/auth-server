import { expect, test } from '@playwright/test';
import { demoTokens, ORIGIN } from '../../support/platform/auth';

// The demo API is a Spring resource server with auth-rs-lib: it introspects bearer tokens at
// the OP and loads the endpoint policies of the DEMO_API audience from auth-server.
const greeting = `${ORIGIN}/api/greeting`;
const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });

test('la API protegida rechaza peticiones sin token o con un token inventado', async ({
  request,
}) => {
  expect((await request.get(greeting)).status()).toBe(401);
  expect((await request.get(greeting, { headers: bearer('not-a-real-token') })).status()).toBe(401);
});

test('un usuario con el rol de la policy accede a la API protegida', async ({ page, request }) => {
  const tokens = await demoTokens(page, request, 'reader-e2e');
  const response = await request.get(greeting, { headers: bearer(tokens.access_token) });
  expect(response.status(), await response.text()).toBe(200);
  const body = await response.json();
  expect(body.sub).toBeTruthy();
  expect(body.authorities).toContain('ROLE_DEMO_reader');
});

test('un usuario sin el rol de la policy recibe 403', async ({ page, request }) => {
  const tokens = await demoTokens(page, request, 'admin-e2e');
  const response = await request.get(greeting, { headers: bearer(tokens.access_token) });
  expect(response.status()).toBe(403);
});

test('un token revocado deja de autorizar en la API', async ({ page, request }) => {
  const tokens = await demoTokens(page, request, 'reader-e2e');
  expect((await request.get(greeting, { headers: bearer(tokens.access_token) })).status()).toBe(
    200,
  );
  const revoked = await request.post(`${ORIGIN}/auth-server/revoke`, {
    form: { token: tokens.access_token, token_type_hint: 'access_token', client_id: 'demo-spa' },
  });
  expect(revoked.status()).toBe(200);
  expect((await request.get(greeting, { headers: bearer(tokens.access_token) })).status()).toBe(
    401,
  );
});
