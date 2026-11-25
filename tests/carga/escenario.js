// Ensayo de carga de auth-server con k6. Ver docs/PRUEBAS_DE_CARGA.md.
//
//   k6 run -e DATOS=/ruta/datos-k6.json -e PERFIL=normal tests/carga/escenario.js
//
// Variables:
//   DATOS        datos-k6.json generado por preparar.mjs (obligatorio)
//   PERFIL       humo | normal | escalonada | pico | resistencia | limites | marketplace   (por defecto humo)
//   ESCALA       multiplica todas las tasas (por defecto 1)
//   MODO         capacidad (reparte IPs y clientes: mide el servidor) | realista (una IP de
//                backend y un cliente, como Gestión: mide también los límites)   (por defecto capacidad)
//   GENERADOR    número de este PC, de 1 a GENERADORES (por defecto 1)
//   GENERADORES  PCs que lanzan el mismo ensayo a la vez; cada uno genera su parte (por defecto 1)
//   INICIO       instante ISO en que todos los PC empiezan (opcional; sincroniza varios PC)
//   SIN_IP       1 para no enviar X-Forwarded-For (servidor sin proxy de confianza)
//   DURACION     sustituye la duración de normal (10m) y resistencia (60m), p. ej. 2m
//   SIMULTANEOS  perfil marketplace: personas simultáneas en hora punta (por defecto 80; año 3: 2500)
//   LLEGADA      perfil marketplace: minutos en que entran todas (por defecto 10)
import http from 'k6/http';
import exec from 'k6/execution';
import { sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';
import { autorizar, canjear, conToken, contexto, introspeccionar, ok, refrescar } from './lib/oidc.js';
import { escenarios, umbrales } from './lib/perfiles.js';

const DATOS = JSON.parse(open(__ENV.DATOS || 'datos-k6.json'));
const PERFIL = __ENV.PERFIL || 'humo';
const MODO = __ENV.MODO || 'capacidad';
const GENERADOR = Number(__ENV.GENERADOR || 1);
const GENERADORES = Number(__ENV.GENERADORES || 1);
const ESCALA = Number(__ENV.ESCALA || 1);
const EMISOR = __ENV.EMISOR || DATOS.emisor;
const CALLBACK = DATOS.callback;
if (GENERADOR < 1 || GENERADOR > GENERADORES || GENERADORES > 6) throw new Error('GENERADOR debe ir de 1 a GENERADORES (máximo 6)');

export const options = {
  scenarios: escenarios(PERFIL, {
    escala: ESCALA,
    generadores: GENERADORES,
    duracion: __ENV.DURACION,
    simultaneos: __ENV.SIMULTANEOS,
    llegada: __ENV.LLEGADA,
  }),
  thresholds: umbrales(PERFIL),
  summaryTrendStats: ['avg', 'min', 'med', 'p(90)', 'p(95)', 'p(99)', 'max', 'count'],
  // Cada iteración es un navegador nuevo; las cookies no pasan de una a otra.
  noCookiesReset: false,
  discardResponseBodies: false,
  setupTimeout: '5m',
  tags: { generador: String(GENERADOR), perfil: PERFIL, modo: MODO },
};

const recorridoOk = new Rate('recorrido_ok');
const recorridoDuracion = new Trend('recorrido_duracion', true);
const limitados = new Counter('respuestas_429');

// --- Reparto de IPs, usuarios y clientes entre generadores -----------------------------------

// 198.18.0.0/15 está reservado para pruebas de rendimiento (RFC 2544): 16 384 IP por generador
// (198.18.0.0-198.19.127.255); 198.19.200+ queda para la preparación y el perfil «limites».
function ipNavegador() {
  const n = (GENERADOR - 1) * 16384 + ((exec.vu.idInTest * 7919 + exec.vu.iterationInScenario) % 16384);
  return `198.${18 + (n >> 16)}.${(n >> 8) & 255}.${n & 255}`;
}
// En modo realista, el backend (BFF o servidor de recursos) llama siempre desde la misma IP.
const ipBackend = () => (MODO === 'realista' ? `10.250.0.${GENERADOR}` : ipNavegador());
const sinIp = __ENV.SIN_IP === '1';

function ctx(recorrido, ip, fase = 'medida') {
  return contexto(sinIp ? null : ip, { recorrido, fase });
}

// Cada generador recorre su propio tramo de usuarios para que dos PC no usen la misma cuenta a la
// vez (el TOTP no admite reutilizar un código, y el límite por cuenta es de 10 por minuto).
function elegir(total, desplazamiento = 0) {
  const turno = exec.scenario.iterationInTest + desplazamiento;
  return (turno * GENERADORES + (GENERADOR - 1)) % total;
}
const usuarioSinMfa = (desplazamiento = 0) => {
  const n = elegir(DATOS.usuarios.sinMfa, desplazamiento) + 1;
  return { username: `carga-u${String(n).padStart(5, '0')}`, password: DATOS.contrasena };
};
const usuarioMfa = () => {
  const m = DATOS.mfa[elegir(DATOS.mfa.length)];
  return { username: m.u, password: DATOS.contrasena, totp: m.s };
};
const admin = () => {
  const n = elegir(DATOS.usuarios.admins) + 1;
  return { username: `carga-admin${String(n).padStart(2, '0')}`, password: DATOS.contrasena };
};
function clienteWeb() {
  const lista = DATOS.web.clientes;
  const id = MODO === 'realista' ? lista[0] : lista[exec.vu.idInTest % lista.length];
  return { id, secreto: DATOS.web.secreto };
}
function clienteApi() {
  const lista = DATOS.api.clientes;
  const id = MODO === 'realista' ? lista[0] : lista[exec.vu.idInTest % lista.length];
  return { id, secreto: DATOS.api.secreto };
}

function medir(recorrido, fn) {
  const inicio = Date.now();
  try {
    fn();
    recorridoOk.add(true, { recorrido });
    recorridoDuracion.add(Date.now() - inicio, { recorrido });
  } catch (e) {
    recorridoOk.add(false, { recorrido });
    if (__ENV.DEPURAR) console.warn(`${recorrido}: ${e.message}`);
  }
}

function contar429(res, recorrido) {
  if (res.status === 429) limitados.add(1, { recorrido });
  return res;
}

// Login en un cliente web confidencial (como el BFF de Gestión) y canje del código.
function loginWeb(recorrido, usuario, fase = 'medida') {
  const navegador = ctx(recorrido, ipNavegador(), fase);
  const backend = ctx(recorrido, ipBackend(), fase);
  const cliente = clienteWeb();
  const { codigo, verificador } = autorizar(navegador, {
    emisor: EMISOR,
    callback: CALLBACK,
    clientId: cliente.id,
    scope: 'openid profile email offline_access',
    usuario,
  });
  return { cliente, tokens: canjear(backend, { emisor: EMISOR, callback: CALLBACK, cliente, codigo, verificador }), backend };
}

function loginPortal(recorrido, usuario) {
  const navegador = ctx(recorrido, ipNavegador());
  const cliente = { id: DATOS.portal };
  const { codigo, verificador } = autorizar(navegador, {
    emisor: EMISOR,
    callback: CALLBACK,
    clientId: cliente.id,
    scope: 'openid profile email',
    usuario,
  });
  return { navegador, tokens: canjear(navegador, { emisor: EMISOR, callback: CALLBACK, cliente, codigo, verificador }) };
}

// --- Preparación: tokens compartidos para la introspección -----------------------------------

export function setup() {
  if (__ENV.INICIO) {
    const espera = (Date.parse(__ENV.INICIO) - Date.now()) / 1000;
    if (espera > 0) {
      console.log(`Generador ${GENERADOR}/${GENERADORES}: espero ${Math.round(espera)} s hasta ${__ENV.INICIO}`);
      sleep(espera);
    }
  }
  const disco = http.get(`${EMISOR}/.well-known/openid-configuration`, { tags: { name: 'descubrimiento', fase: 'preparacion' } });
  if (disco.status !== 200) throw new Error(`auth-server no responde en ${EMISOR} (HTTP ${disco.status})`);
  const tokens = [];
  // Sin introspección en limites ni en marketplace (sus API validan el JWT en local).
  const cuantos = PERFIL === 'limites' || PERFIL === 'marketplace' ? 0 : Number(__ENV.TOKENS_INTROSPECCION || 10);
  for (let i = 0; i < cuantos; i++) {
    // Usuarios del final del rango para no coincidir con los recorridos.
    const n = DATOS.usuarios.sinMfa - (GENERADOR - 1) * cuantos - i;
    const usuario = { username: `carga-u${String(n).padStart(5, '0')}`, password: DATOS.contrasena };
    // IP al azar fuera del tramo de los recorridos: ensayos seguidos no comparten límite por IP.
    const ip = `198.19.${200 + Math.floor(Math.random() * 50)}.${Math.floor(Math.random() * 256)}`;
    const c = contexto(sinIp ? null : ip, { recorrido: 'preparacion', fase: 'preparacion' });
    const cliente = { id: DATOS.web.clientes[i % DATOS.web.clientes.length], secreto: DATOS.web.secreto };
    const { codigo, verificador } = autorizar(c, {
      emisor: EMISOR,
      callback: CALLBACK,
      clientId: cliente.id,
      scope: 'openid profile',
      usuario,
    });
    tokens.push(canjear(c, { emisor: EMISOR, callback: CALLBACK, cliente, codigo, verificador }).access_token);
  }
  return { tokens, inicio: new Date().toISOString() };
}

// --- Recorridos ---------------------------------------------------------------------------------

/** Usuario sin MFA que entra en una aplicación web y consulta su perfil OIDC. */
export function login() {
  medir('login', () => {
    const { tokens, backend } = loginWeb('login', usuarioSinMfa());
    ok(conToken(backend, 'userinfo', `${EMISOR}/userinfo`, tokens.access_token), 'userinfo', [200]);
  });
}

/** Usuario con TOTP. */
export function loginMfa() {
  medir('login_mfa', () => {
    const { tokens, backend } = loginWeb('login_mfa', usuarioMfa());
    ok(conToken(backend, 'userinfo', `${EMISOR}/userinfo`, tokens.access_token), 'userinfo', [200]);
  });
}

// Estado de cada VU: su propia familia de refresh token (rotan y no se pueden compartir).
let familia = null;

/** El BFF renueva la sesión de un usuario que sigue trabajando. */
export function refresco() {
  if (!familia) {
    try {
      const { cliente, tokens } = loginWeb('refresco', usuarioSinMfa(5000 + exec.vu.idInTest), 'preparacion');
      familia = { cliente, refresh: tokens.refresh_token };
    } catch (e) {
      recorridoOk.add(false, { recorrido: 'refresco' });
      return;
    }
  }
  medir('refresco', () => {
    const res = contar429(refrescar(ctx('refresco', ipBackend()), { emisor: EMISOR, cliente: familia.cliente, refreshToken: familia.refresh }), 'refresco');
    if (res.status === 200) {
      familia.refresh = res.json('refresh_token') || familia.refresh;
      return;
    }
    // Familia perdida (caducada, revocada o 429 tras rotar): se rehace en la siguiente iteración.
    if (res.status !== 429) familia = null;
    throw new Error(`refresco: HTTP ${res.status}`);
  });
}

/** Un servidor de recursos valida un token opaco en cada petición de API. */
export function introspeccion(datos) {
  medir('introspeccion', () => {
    const token = datos.tokens[exec.vu.iterationInScenario % datos.tokens.length];
    const res = contar429(introspeccionar(ctx('introspeccion', ipBackend()), { emisor: EMISOR, cliente: clienteApi(), token }), 'introspeccion');
    ok(res, 'introspeccion', [200]);
    if (res.json('active') !== true) throw new Error('token inactivo');
  });
}

/** Usuario en el portal: entra y revisa su perfil y sus sesiones. */
export function portal() {
  medir('portal', () => {
    const { navegador, tokens } = loginPortal('portal', usuarioSinMfa(9000));
    const sub = ok(conToken(navegador, 'userinfo', `${EMISOR}/userinfo`, tokens.access_token), 'userinfo', [200]).json('sub');
    ok(conToken(navegador, 'portal_perfil', `${EMISOR}/admin/user/${sub}/profile`, tokens.access_token), 'portal_perfil', [200]);
    ok(conToken(navegador, 'portal_sesiones', `${EMISOR}/admin/user/${sub}/op-sessions`, tokens.access_token), 'portal_sesiones', [200]);
  });
}

/** Superadministrador que entra y consulta usuarios, aplicaciones y auditoría. */
export function administracion() {
  medir('administracion', () => {
    const { navegador, tokens } = loginPortal('administracion', admin());
    const t = tokens.access_token;
    ok(conToken(navegador, 'admin_usuarios', `${EMISOR}/admin/users/page?page=0&size=25`, t), 'admin_usuarios', [200]);
    ok(conToken(navegador, 'admin_buscar', `${EMISOR}/admin/users/page?page=0&size=25&q=carga-m`, t), 'admin_buscar', [200]);
    ok(conToken(navegador, 'admin_apps', `${EMISOR}/admin/apps`, t), 'admin_apps', [200]);
    const hasta = new Date();
    const desde = new Date(hasta.getTime() - 3600 * 1000);
    ok(
      conToken(navegador, 'admin_auditoria', `${EMISOR}/admin/superadmin/audit?from=${desde.toISOString()}&to=${hasta.toISOString()}&limit=200`, t),
      'admin_auditoria',
      [200],
    );
  });
}

/** Clientes y servidores de recursos que leen la configuración y las claves públicas. */
export function publico() {
  medir('publico', () => {
    const c = ctx('publico', ipBackend());
    ok(http.get(`${EMISOR}/.well-known/openid-configuration`, c.params('descubrimiento')), 'descubrimiento', [200]);
    ok(http.get(`${EMISOR}/jwks`, c.params('jwks')), 'jwks', [200]);
  });
}

/**
 * Perfil «limites»: desde UNA sola IP, a 20 por segundo, contra /introspect con un cliente que no
 * existe (respuesta 401 inmediata, sin Argon2). El límite por IP de /introspect es de 600 por
 * minuto: deben verse ~600 respuestas 401 por minuto y el resto 429 con Retry-After.
 */
export function limites() {
  const c = contexto(sinIp ? null : `198.19.254.${GENERADOR}`, { recorrido: 'limites', fase: 'medida' });
  const res = contar429(introspeccionar(c, { emisor: EMISOR, cliente: { id: 'carga-no-existe', secreto: 'x' }, token: 'x' }), 'limites');
  recorridoOk.add(res.status === 401 || (res.status === 429 && Number(res.headers['Retry-After']) > 0), { recorrido: 'limites' });
}

export { handleSummary } from './lib/resumen.js';
