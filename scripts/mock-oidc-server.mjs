import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { extname, resolve, sep } from 'node:path';

// Isolated protocol fixture, bound to loopback. Not a deployable identity provider.
const origin = 'http://127.0.0.1:8187';
const issuer = `${origin}/auth-server`;
const root = resolve('dist/portal-admin/browser');
const sessions = new Map();
const transactions = new Map();
const COOKIE = 'portal-admin-session';
const BFF = '/auth-server/bff/portal-admin';
const random = () => randomBytes(32).toString('base64url');
const cookieSession = (request) => {
  const match = /(?:^|;\s*)portal-admin-session=([^;]+)/.exec(request.headers.cookie ?? '');
  const session = match && sessions.get(match[1]);
  return session ? { id: match[1], ...session } : null;
};
const sameOrigin = (request) =>
  request.headers.origin
    ? request.headers.origin === origin
    : request.headers['sec-fetch-site'] === 'same-origin';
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
  // BFF emulation (ADR 0018 in auth-server): the browser only holds an HttpOnly cookie.
  if (url.pathname === `${BFF}/session`) {
    const session = cookieSession(request);
    return json(
      response,
      session
        ? {
            authenticated: true,
            sub: session.username,
            preferred_username: session.username,
            name: session.username,
            amr: ['pwd'],
            authTime: session.authTime,
            expiresAt: session.authTime + 28_800,
            csrfToken: session.csrf,
          }
        : { authenticated: false },
    );
  }
  if (url.pathname === `${BFF}/login`) {
    const returnTo = url.searchParams.get('returnTo') ?? '/auth-server/portal-admin/app';
    if (!/^\/auth-server\/portal-admin(\/|$)/.test(returnTo) || returnTo.includes('//'))
      return json(response, {}, 400);
    const id = random();
    transactions.set(id, { returnTo, prompt: url.searchParams.get('prompt') });
    return html(
      response,
      `<html lang="es"><body><h1>Iniciar sesión</h1><form method="post" action="/fixture/login"><input name="transaction" type="hidden" value="${id}"><label>Usuario <input name="username"></label><label>Contraseña <input name="password" type="password"></label><button type="submit">Continuar</button></form></body></html>`,
    );
  }
  if (url.pathname === '/fixture/login') {
    const transaction = transactions.get(form.get('transaction'));
    transactions.delete(form.get('transaction'));
    if (!transaction) return json(response, {}, 400);
    const previous = cookieSession(request);
    if (previous) sessions.delete(previous.id);
    const id = random();
    sessions.set(id, {
      username: form.get('username'),
      csrf: random(),
      authTime: Math.floor(Date.now() / 1000),
    });
    response.writeHead(302, {
      Location: transaction.returnTo,
      'Set-Cookie': `${COOKIE}=${id}; Path=/; HttpOnly; SameSite=Strict`,
    });
    return response.end();
  }
  if (url.pathname === `${BFF}/logout` && request.method === 'POST') {
    const session = cookieSession(request);
    if (
      session
        ? request.headers['x-csrf-token'] !== session.csrf || !sameOrigin(request)
        : !sameOrigin(request)
    )
      return json(response, {}, 403);
    if (session) sessions.delete(session.id);
    response.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`);
    const target = `${origin}/auth-server/portal-admin/login`;
    return json(response, {
      logoutUrl: session
        ? `${issuer}/logout?client_id=portal-admin-bff&post_logout_redirect_uri=${encodeURIComponent(target)}`
        : target,
    });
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
  if (url.pathname.startsWith(`${BFF}/api/`)) {
    const session = cookieSession(request);
    if (!session) return json(response, {}, 401);
    if (
      !['GET', 'HEAD'].includes(request.method) &&
      (request.headers['x-csrf-token'] !== session.csrf || !sameOrigin(request))
    )
      return json(response, {}, 403);
    if (request.headers.authorization) return json(response, { error: 'unexpected_bearer' }, 400);
    url.pathname = `/auth-server/admin/${url.pathname.slice(`${BFF}/api/`.length)}`;
    const token = { username: session.username };
    const superadmin = token.username === 'superadmin-e2e';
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
