import { createServer } from 'node:http';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { extname, resolve, sep } from 'node:path';

// Isolated protocol fixture, bound to loopback. Not a deployable identity provider.
const origin = 'http://127.0.0.1:8187';
const issuer = `${origin}/auth-server`;
const root = resolve('dist/portal-admin/browser');
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'fixture', alg: 'RS256', use: 'sig' };
const codes = new Map();
const tokens = new Map();
const refreshTokens = new Map();
const base64 = (value) => Buffer.from(value).toString('base64url');
const random = () => randomBytes(32).toString('base64url');
const jwt = (payload) => {
  const content = `${base64(JSON.stringify({ alg: 'RS256', kid: 'fixture' }))}.${base64(JSON.stringify(payload))}`;
  return `${content}.${sign('RSA-SHA256', Buffer.from(content), privateKey).toString('base64url')}`;
};
function pair(username, nonce, fault, original) {
  const access = random();
  const refresh = random();
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: issuer,
    sub: username,
    aud: 'portal-admin-spa',
    iat: now,
    exp: now + 120,
    auth_time: original?.authTime ?? now,
    at_hash: createHash('sha256').update(access).digest().subarray(0, 16).toString('base64url'),
    ...(nonce ? { nonce } : {}),
  };
  if (fault === 'nonce') payload.nonce = 'invalid';
  if (fault === 'nonce-original') payload.nonce = original?.nonce;
  if (fault === 'auth-time') payload.auth_time += 60;
  if (fault === 'audience-expanded') {
    payload.aud = ['portal-admin-spa', 'other'];
    payload.azp = 'portal-admin-spa';
  }
  if (fault === 'issuer') payload.iss = 'https://different.example/auth-server';
  if (fault === 'audience') payload.aud = 'different-client';
  if (fault === 'expiration') payload.exp = now - 60;
  if (fault === 'short-id-expiration') payload.exp = now + 1;
  if (fault === 'hash') payload.at_hash = 'invalid';
  if (fault === 'subject') payload.sub = 'different-user';
  tokens.set(access, { username, expiresAt: Date.now() + 3000 });
  refreshTokens.set(refresh, {
    username,
    nonce: original?.nonce ?? nonce,
    authTime: payload.auth_time,
  });
  let idToken = jwt(payload);
  if (fault === 'signature')
    idToken = idToken.slice(0, -10) + (idToken.at(-10) === 'A' ? 'B' : 'A') + idToken.slice(-9);
  return {
    access_token: access,
    refresh_token: refresh,
    ...(fault === 'no-id-token' ? {} : { id_token: idToken }),
    token_type: 'Bearer',
    expires_in: 3,
  };
}
function json(response, value, status = 200) {
  response.writeHead(status, { 'Content-Type': 'application/json' });
  response.end(JSON.stringify(value));
}
function html(response, value) {
  response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  response.end(value);
}
const escape = (value) =>
  value.replace(
    /[&<>"']/g,
    (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char],
  );

createServer(async (request, response) => {
  response.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
  );
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Referrer-Policy', 'strict-origin');
  const url = new URL(request.url, origin);
  let body = '';
  for await (const chunk of request) body += chunk;
  const form = new URLSearchParams(body);
  if (url.pathname === '/auth-server/.well-known/openid-configuration') {
    return json(response, {
      issuer,
      authorization_endpoint: `${issuer}/authorize`,
      token_endpoint: `${issuer}/token`,
      userinfo_endpoint: `${issuer}/userinfo`,
      jwks_uri: `${issuer}/jwks`,
      revocation_endpoint: `${issuer}/revoke`,
      end_session_endpoint: `${issuer}/logout`,
      response_types_supported: ['code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none'],
    });
  }
  if (url.pathname === '/auth-server/jwks') return json(response, { keys: [jwk] });
  if (url.pathname === '/auth-server/authorize') {
    const id = random();
    codes.set(id, Object.fromEntries(url.searchParams));
    return html(
      response,
      `<html lang="es"><body><h1>Iniciar sesión</h1><form method="post" action="/fixture/login"><input name="transaction" type="hidden" value="${id}"><label>Usuario <input name="username"></label><label>Contraseña <input name="password" type="password"></label><button type="submit">Continuar</button></form></body></html>`,
    );
  }
  if (url.pathname === '/fixture/login') {
    const id = form.get('transaction');
    const transaction = codes.get(id);
    if (!transaction) return json(response, {}, 400);
    transaction.username = form.get('username');
    const callback = new URL(transaction.redirect_uri);
    callback.searchParams.set('code', id);
    callback.searchParams.set('state', transaction.state);
    response.writeHead(302, { Location: callback.href });
    return response.end();
  }
  if (url.pathname === '/auth-server/token') {
    if (form.get('grant_type') === 'authorization_code') {
      const code = form.get('code');
      const transaction = codes.get(code);
      codes.delete(code);
      if (
        !transaction ||
        createHash('sha256')
          .update(form.get('code_verifier') ?? '')
          .digest('base64url') !== transaction.code_challenge
      )
        return json(response, { error: 'invalid_grant' }, 400);
      return json(
        response,
        pair(transaction.username, transaction.nonce, request.headers['x-fixture-fault']),
      );
    }
    const previous = form.get('refresh_token');
    const original = refreshTokens.get(previous);
    refreshTokens.delete(previous);
    if (!original) return json(response, { error: 'invalid_grant' }, 400);
    return json(
      response,
      pair(original.username, undefined, request.headers['x-fixture-fault'], original),
    );
  }
  if (url.pathname === '/auth-server/revoke') {
    const username = refreshTokens.get(form.get('token'))?.username;
    for (const [key, owner] of refreshTokens)
      if (owner.username === username) refreshTokens.delete(key);
    for (const [key, token] of tokens) if (token.username === username) tokens.delete(key);
    return json(response, {});
  }
  if (url.pathname === '/auth-server/logout') {
    if (request.method === 'POST') {
      response.writeHead(302, { Location: form.get('redirect') });
      return response.end();
    }
    return html(
      response,
      `<html lang="es"><body><h1>Cerrar sesión</h1><form method="post" action="/auth-server/logout"><input name="redirect" type="hidden" value="${escape(url.searchParams.get('post_logout_redirect_uri'))}"><button>Confirmar cierre de sesión</button></form></body></html>`,
    );
  }
  if (url.pathname === '/auth-server/userinfo' || url.pathname.startsWith('/auth-server/admin/')) {
    const token = tokens.get(request.headers.authorization?.replace(/^Bearer /, ''));
    if (!token || token.expiresAt <= Date.now()) return json(response, {}, 401);
    const superadmin = token.username === 'superadmin-e2e';
    if (url.pathname.endsWith('/userinfo'))
      return json(response, {
        sub: request.headers['x-fixture-fault'] === 'subject' ? 'different-user' : token.username,
        preferred_username: token.username,
      });
    if (url.pathname.endsWith('/me'))
      return json(response, {
        userId: token.username,
        authorities: [`ROLE_GLOBAL_${superadmin ? 'superadmin' : 'admin'}`],
      });
    if (
      !superadmin &&
      (url.pathname.includes('/superadmin/') || url.pathname.includes('/apps/GLOBAL/'))
    )
      return json(response, {}, 403);
    if (url.pathname === '/auth-server/admin/apps')
      return json(response, [{ id: 1, code: 'DEMO', name: 'Aplicación de pruebas' }]);
    if (url.pathname === '/auth-server/admin/apps/DEMO')
      return json(response, { id: 1, code: 'DEMO', name: 'Aplicación de pruebas' });
    if (/\/admin\/user\/[^/]+\/roles$/.test(url.pathname))
      return json(response, [{ appCode: 'GLOBAL', roles: [superadmin ? 'superadmin' : 'admin'] }]);
    if (url.pathname.endsWith('/roles'))
      return json(response, [{ id: 1, appCode: 'DEMO', name: 'reader' }]);
    if (url.pathname.endsWith('/users/page'))
      return json(response, { items: [], total: 0, page: 0, size: 20 });
    if (request.method === 'GET' && /\/(sessions|op-sessions)$/.test(url.pathname))
      return json(response, {
        items: [],
        total: 0,
        page: Number(url.searchParams.get('page') ?? 0),
        size: Number(url.searchParams.get('size') ?? 20),
      });
    if (url.pathname.endsWith('/email-verification'))
      return json(response, {
        email: 'fixture@example.test',
        verified: false,
        verifiedAt: null,
        emailVersion: 1,
        challengeId: null,
        expiresAt: null,
      });
    if (url.pathname.endsWith('/profile'))
      return json(response, {
        userId: token.username,
        username: token.username,
        email: 'fixture@example.test',
        enabled: true,
        requireMfa: false,
      });
    return json(response, []);
  }
  if (url.pathname.startsWith('/auth-server/portal-admin/')) {
    const relative = decodeURIComponent(url.pathname.slice('/auth-server/portal-admin/'.length));
    let file = resolve(root, relative || 'index.html');
    if (!file.startsWith(root + sep)) return json(response, {}, 404);
    if (!existsSync(file)) {
      if (extname(relative) && !relative.startsWith('app/')) return json(response, {}, 404);
      file = resolve(root, 'index.html');
    }
    response.writeHead(200, {
      'Content-Type':
        {
          '.html': 'text/html; charset=utf-8',
          '.js': 'text/javascript',
          '.css': 'text/css',
          '.svg': 'image/svg+xml',
        }[extname(file)] ?? 'application/octet-stream',
    });
    return response.end(readFileSync(file));
  }
  return json(response, {}, 404);
}).listen(8187, '127.0.0.1');
