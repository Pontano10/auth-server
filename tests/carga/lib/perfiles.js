// Perfiles de carga. Las tasas son iteraciones por minuto de cada recorrido.
//
// «x1» es una estimación generosa de la hora punta real (dos constructoras, unas 40 personas,
// Gestión, portal y OpenClaw por MCP). Cada recorrido de login incluye authorize, login, consent si
// procede, canje del código y userinfo.
export const BASE = {
  login: 4,
  loginMfa: 2,
  refresco: 20,
  introspeccion: 300,
  portal: 1,
  administracion: 1,
  publico: 10,
};

const RECORRIDO = {
  login: 'login',
  loginMfa: 'login_mfa',
  refresco: 'refresco',
  introspeccion: 'introspeccion',
  portal: 'portal',
  administracion: 'administracion',
  publico: 'publico',
};

// Escalones de la carga escalonada y forma del pico (múltiplos de x1).
export const ESCALONES = [1, 5, 10, 20, 40, 80];
export const PICO = 30;

const tasa = (base, factor, opciones) => Math.max(1, Math.round((base * factor * opciones.escala) / opciones.generadores));
// VUs para sostener la tasa aunque cada iteración tarde hasta ~10 s.
const vus = (porMinuto) => ({
  preAllocatedVUs: Math.ceil(porMinuto / 60) * 2 + 2,
  maxVUs: Math.ceil(porMinuto / 60) * 10 + 10,
});

function constante(duracion, factor, opciones) {
  const salida = {};
  for (const [exec, base] of Object.entries(BASE)) {
    const r = tasa(base, factor, opciones);
    salida[exec] = { executor: 'constant-arrival-rate', exec, rate: r, timeUnit: '1m', duration: duracion, ...vus(r) };
  }
  return salida;
}

function rampa(etapas, opciones) {
  const salida = {};
  for (const [exec, base] of Object.entries(BASE)) {
    const objetivos = etapas.map(([duration, factor]) => ({ duration, target: tasa(base, factor, opciones) }));
    const maximo = Math.max(...objetivos.map((e) => e.target));
    salida[exec] = {
      executor: 'ramping-arrival-rate',
      exec,
      startRate: objetivos[0].target,
      timeUnit: '1m',
      stages: objetivos,
      ...vus(maximo),
    };
  }
  return salida;
}

// Perfil del marketplace STARGOLD (AS-6, ADR 0013 de STARGOLD): N personas simultáneas en hora
// punta (80 el año 1, 2 500 el año 3) que entran en una ventana de `llegada` minutos y luego siguen
// trabajando. Su BFF es un cliente confidencial con client_secret_basic, access token JWT de 300 s
// (sin introspección: las API validan en local con JWKS) y refresh token de 8 h, así que:
//   - inicios de sesión: N repartidos en la llegada (5 % con TOTP), y después N/60 por minuto
//     (dispositivos nuevos y sesiones caducadas);
//   - renovaciones: cada sesión activa renueva cada ~4 min, antes de que caduque el access token;
//     sube de 0 a N/4 por minuto durante la llegada y se mantiene;
//   - lecturas públicas: descubrimiento y JWKS desde las réplicas del marketplace.
// Duración: llegada + `sostenido` (10 min). Ver DA-15 en docs/plan/decisiones-por-defecto.md.
export const MARKETPLACE = { simultaneos: 80, llegada: 10, sostenido: 10, renovacionMin: 4, fraccionMfa: 0.05 };

function marketplace(opciones) {
  const n = Number(opciones.simultaneos || MARKETPLACE.simultaneos);
  const llegada = Number(opciones.llegada || MARKETPLACE.llegada);
  const { sostenido, renovacionMin, fraccionMfa } = MARKETPLACE;
  if (!(n > 0) || !(llegada > 0)) throw new Error('SIMULTANEOS y LLEGADA deben ser positivos');
  const t = (porMinuto) => tasa(porMinuto, 1, opciones);
  const loginLlegada = t((n * (1 - fraccionMfa)) / llegada);
  const mfaLlegada = t((n * fraccionMfa) / llegada);
  const loginSostenido = t(n / 60);
  const renovaciones = t(n / renovacionMin);
  const publico = t(BASE.publico);
  const fin = `${llegada}m`;
  return {
    login: { executor: 'constant-arrival-rate', exec: 'login', rate: loginLlegada, timeUnit: '1m', duration: fin, ...vus(loginLlegada) },
    loginMfa: { executor: 'constant-arrival-rate', exec: 'loginMfa', rate: mfaLlegada, timeUnit: '1m', duration: fin, ...vus(mfaLlegada) },
    loginSostenido: {
      executor: 'constant-arrival-rate',
      exec: 'login',
      rate: loginSostenido,
      timeUnit: '1m',
      startTime: fin,
      duration: `${sostenido}m`,
      ...vus(loginSostenido),
    },
    refresco: {
      executor: 'ramping-arrival-rate',
      exec: 'refresco',
      startRate: 1,
      timeUnit: '1m',
      stages: [
        { duration: fin, target: renovaciones },
        { duration: `${sostenido}m`, target: renovaciones },
      ],
      ...vus(renovaciones),
    },
    publico: {
      executor: 'constant-arrival-rate',
      exec: 'publico',
      rate: publico,
      timeUnit: '1m',
      duration: `${llegada + sostenido}m`,
      ...vus(publico),
    },
  };
}

// Pasos y recorridos que mide cada perfil (los demás no tienen muestras y no llevan umbral).
const PASOS_MARKETPLACE = ['authorize', 'login', 'mfa_inicio', 'mfa', 'consent', 'token_codigo', 'token_refresco', 'userinfo', 'descubrimiento', 'jwks'];
const RECORRIDOS_MARKETPLACE = ['login', 'login_mfa', 'refresco', 'publico'];

export function escenarios(perfil, opciones) {
  switch (perfil) {
    case 'humo': {
      // Una iteración de cada recorrido, una detrás de otra: comprueba que todo funciona.
      const salida = {};
      Object.keys(BASE).forEach((exec, i) => {
        salida[exec] = { executor: 'shared-iterations', exec, vus: 1, iterations: 1, startTime: `${i * 3}s`, maxDuration: '1m' };
      });
      return salida;
    }
    case 'normal':
      return constante(opciones.duracion || '10m', 1, opciones);
    case 'resistencia':
      // Fugas de memoria, crecimiento de tablas (sesiones, auditoría, límites) y conexiones.
      return constante(opciones.duracion || '60m', 3, opciones);
    case 'escalonada': {
      const etapas = [];
      for (const f of ESCALONES) etapas.push(['30s', f], ['2m30s', f]);
      return rampa(etapas, opciones);
    }
    case 'pico':
      // Llegada brusca (todos entran a la vez a primera hora) y vuelta a la normalidad.
      return rampa(
        [
          ['2m', 1],
          ['20s', PICO],
          ['3m', PICO],
          ['20s', 1],
          ['3m', 1],
        ],
        opciones,
      );
    case 'marketplace':
      return marketplace(opciones);
    case 'limites': {
      // Una IP a 20 por segundo durante 2 min: el tope de /introspect es de 600 por minuto y por IP;
      // deben verse ~10 respuestas por segundo sin limitar y el resto 429.
      const r = Math.round((1200 * opciones.escala) / opciones.generadores);
      return { limites: { executor: 'constant-arrival-rate', exec: 'limites', rate: r, timeUnit: '1m', duration: '2m', ...vus(r) } };
    }
    default:
      throw new Error(`Perfil desconocido: ${perfil}`);
  }
}

// Objetivos de latencia (p95, ms) por paso. Solo deciden «aprobado» en humo, normal y resistencia;
// en escalonada y pico sirven de referencia para localizar el punto de saturación.
export const OBJETIVOS = {
  authorize: 300,
  login: 800,
  mfa_inicio: 300,
  mfa: 500,
  consent: 300,
  token_codigo: 400,
  token_refresco: 300,
  userinfo: 150,
  introspeccion: 100,
  descubrimiento: 50,
  jwks: 50,
  portal_perfil: 300,
  portal_sesiones: 300,
  admin_usuarios: 800,
  admin_buscar: 800,
  admin_apps: 500,
  admin_auditoria: 1000,
};

export function umbrales(perfil) {
  if (perfil === 'limites')
    // Todas las respuestas deben ser 401 (sin limitar) o 429 con Retry-After, y alguna 429.
    return {
      'recorrido_ok{recorrido:limites}': ['rate>0.99'],
      'http_req_duration{name:introspeccion,fase:medida}': [{ threshold: 'p(95)<100', abortOnFail: false }],
      respuestas_429: ['count>0'],
    };
  const aborta = perfil === 'humo' || perfil === 'normal' || perfil === 'resistencia';
  const esMarketplace = perfil === 'marketplace';
  const salida = {};
  for (const [nombre, ms] of Object.entries(OBJETIVOS)) {
    if (esMarketplace && !PASOS_MARKETPLACE.includes(nombre)) continue;
    salida[`http_req_duration{name:${nombre},fase:medida}`] = aborta ? [`p(95)<${ms}`] : [{ threshold: `p(95)<${ms}`, abortOnFail: false }];
  }
  for (const recorrido of esMarketplace ? RECORRIDOS_MARKETPLACE : Object.values(RECORRIDO))
    salida[`recorrido_ok{recorrido:${recorrido}}`] = ['rate>0.99'];
  salida['http_req_failed{fase:medida}'] = ['rate<0.01'];
  return salida;
}
