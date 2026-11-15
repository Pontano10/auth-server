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
  const salida = {};
  for (const [nombre, ms] of Object.entries(OBJETIVOS))
    salida[`http_req_duration{name:${nombre},fase:medida}`] = aborta ? [`p(95)<${ms}`] : [{ threshold: `p(95)<${ms}`, abortOnFail: false }];
  for (const recorrido of Object.values(RECORRIDO)) salida[`recorrido_ok{recorrido:${recorrido}}`] = ['rate>0.99'];
  salida['http_req_failed{fase:medida}'] = ['rate<0.01'];
  return salida;
}
