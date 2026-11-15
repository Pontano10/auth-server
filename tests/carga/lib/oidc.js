// Recorridos OIDC de auth-server para k6: se siguen las redirecciones a mano, como haría el
// navegador, para medir cada paso por separado (authorize, login, mfa, consent, token...).
import http from 'k6/http';
import crypto from 'k6/crypto';
import encoding from 'k6/encoding';
import { check } from 'k6';
import { totp } from './totp.js';

const MAX_SALTOS = 12;

const aleatorio = (bytes) => encoding.b64encode(crypto.randomBytes(bytes), 'rawurl');
const formulario = (campos) =>
  Object.entries(campos)
    .filter(([, v]) => v !== undefined && v !== null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
const basica = (id, secreto) =>
  'Basic ' + encoding.b64encode(`${encodeURIComponent(id)}:${encodeURIComponent(secreto)}`);

/**
 * Contexto de una petición: IP de origen simulada (X-Forwarded-For, solo válida si el servidor
 * confía en el proxy del generador) y etiquetas comunes.
 */
export function contexto(ip, etiquetas) {
  return {
    params(nombre, extra = {}) {
      const cabeceras = Object.assign({}, extra.headers || {});
      if (ip) cabeceras['X-Forwarded-For'] = ip;
      return Object.assign({}, extra, {
        headers: cabeceras,
        redirects: 0,
        tags: Object.assign({}, etiquetas, { name: nombre }),
      });
    },
    etiquetas,
  };
}

function absoluta(emisor, ubicacion) {
  if (/^https?:\/\//.test(ubicacion)) return ubicacion;
  const origen = emisor.replace(/^(https?:\/\/[^/]+).*$/, '$1');
  return origen + ubicacion;
}

function csrf(emisor) {
  const galletas = http.cookieJar().cookiesForURL(emisor + '/');
  return (galletas['XSRF-TOKEN'] || [])[0];
}

const transaccion = (url) => (url.match(/[?&]transaction_id=([^&]+)/) || [])[1];

function ok(res, nombre, esperado = [200, 302]) {
  const bien = check(res, { [`${nombre} responde ${esperado.join('/')}`]: (r) => esperado.includes(r.status) });
  if (!bien) throw new Error(`${nombre}: HTTP ${res.status} ${String(res.body || '').slice(0, 120)}`);
  return res;
}

/**
 * Authorization Code + PKCE completo. Devuelve el código y el verificador.
 * `usuario` = { username, password, totp? }.
 */
export function autorizar(ctx, { emisor, callback, clientId, scope, usuario }) {
  const verificador = aleatorio(32);
  const reto = crypto.sha256(verificador, 'base64rawurl');
  const estado = aleatorio(12);
  let url =
    `${emisor}/authorize?` +
    formulario({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: callback,
      scope,
      state: estado,
      nonce: aleatorio(12),
      code_challenge: reto,
      code_challenge_method: 'S256',
    });
  let res = ok(http.get(url, ctx.params('authorize')), 'authorize');
  for (let salto = 0; salto < MAX_SALTOS; salto++) {
    const destino = res.headers['Location'];
    if (!destino) throw new Error(`Sin redirección tras ${res.url} (HTTP ${res.status})`);
    url = absoluta(emisor, destino);
    if (url.startsWith(callback)) {
      const codigo = (url.match(/[?&]code=([^&]+)/) || [])[1];
      const devuelto = (url.match(/[?&]state=([^&]+)/) || [])[1];
      if (!codigo || devuelto !== estado) throw new Error(`Callback sin código o con otro state: ${url}`);
      return { codigo: decodeURIComponent(codigo), verificador };
    }
    const ruta = url.replace(/^https?:\/\/[^/]+/, '').split('?')[0];
    const tx = transaccion(url);
    if (ruta.endsWith('/login.html')) {
      res = ok(
        http.post(
          `${emisor}/login`,
          formulario({ username: usuario.username, password: usuario.password, _csrf: csrf(emisor), transaction_id: tx }),
          ctx.params('login', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }),
        ),
        'login',
        [302],
      );
      if (/login\.html\?.*error/.test(res.headers['Location'] || ''))
        throw new Error(`login rechazado para ${usuario.username}: ${res.headers['Location']}`);
    } else if (ruta.endsWith('/mfa.html') || ruta.endsWith('/mfa')) {
      if (!usuario.totp) throw new Error(`${usuario.username} necesita MFA y no tiene TOTP`);
      // GET /mfa abre el reto del método del usuario y sirve la página; después se envía el código.
      ok(http.get(url, ctx.params('mfa_inicio')), 'mfa_inicio', [200]);
      res = ok(
        http.post(
          `${emisor}/mfa/verify`,
          formulario({ code: totp(usuario.totp), _csrf: csrf(emisor), transaction_id: tx }),
          ctx.params('mfa', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }),
        ),
        'mfa',
        [302],
      );
      if (/mfa(\.html)?\?.*error/.test(res.headers['Location'] || ''))
        throw new Error(`MFA rechazado para ${usuario.username}: ${res.headers['Location']}`);
    } else if (ruta.endsWith('/consent') || ruta.endsWith('/consent.html')) {
      res = ok(
        http.post(
          `${emisor}/consent/decide`,
          formulario({ decision: 'accept', _csrf: csrf(emisor), transaction_id: tx }),
          ctx.params('consent', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }),
        ),
        'consent',
        [302],
      );
    } else {
      res = ok(http.get(url, ctx.params(ruta.endsWith('/authorize') ? 'authorize' : 'redireccion')), ruta);
    }
  }
  throw new Error('Demasiadas redirecciones en el login');
}

/** Canje del código. `cliente` = { id, secreto? } (sin secreto: cliente público). */
export function canjear(ctx, { emisor, callback, cliente, codigo, verificador }) {
  const cabeceras = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (cliente.secreto) cabeceras.Authorization = basica(cliente.id, cliente.secreto);
  const res = http.post(
    `${emisor}/token`,
    formulario({
      grant_type: 'authorization_code',
      code: codigo,
      redirect_uri: callback,
      code_verifier: verificador,
      client_id: cliente.secreto ? undefined : cliente.id,
    }),
    ctx.params('token_codigo', { headers: cabeceras }),
  );
  ok(res, 'token_codigo', [200]);
  return res.json();
}

export function refrescar(ctx, { emisor, cliente, refreshToken }) {
  const res = http.post(
    `${emisor}/token`,
    formulario({ grant_type: 'refresh_token', refresh_token: refreshToken }),
    ctx.params('token_refresco', {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: basica(cliente.id, cliente.secreto) },
    }),
  );
  return res;
}

export function introspeccionar(ctx, { emisor, cliente, token }) {
  return http.post(
    `${emisor}/introspect`,
    formulario({ token }),
    ctx.params('introspeccion', {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: basica(cliente.id, cliente.secreto) },
    }),
  );
}

export function conToken(ctx, nombre, url, token) {
  return http.get(url, ctx.params(nombre, { headers: { Authorization: `Bearer ${token}` } }));
}

export { ok };
