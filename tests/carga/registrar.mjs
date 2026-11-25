#!/usr/bin/env node
// Junta los resultados de todos los PC de un ensayo (y las métricas del servidor), calcula
// percentiles exactos y deja el ensayo en el historial para compararlo con los anteriores.
//
//   node tests/carga/registrar.mjs tests/carga/resultados/<ensayo> [--nota "texto"]
//
// Lee gen-*.csv.gz, gen-*.meta.json y, si están, servidor.csv y servidor.meta.json (los deja
// deploy/carga/carga.sh). Escribe tests/carga/historial/<ensayo>.json y regenera
// tests/carga/historial/README.md.
import { createReadStream, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { createGunzip } from 'node:zlib';
import { ESCALONES, OBJETIVOS } from './lib/perfiles.js';

const aqui = dirname(fileURLToPath(import.meta.url));
const carpeta = process.argv[2];
if (!carpeta || !existsSync(carpeta)) {
  console.error('Uso: node tests/carga/registrar.mjs tests/carga/resultados/<ensayo> [--nota "texto"]');
  process.exit(2);
}
const iNota = process.argv.indexOf('--nota');
const nota = iNota > 0 ? process.argv[iNota + 1] : undefined;
const ensayo = basename(carpeta.replace(/[\\/]+$/, ''));
const historial = join(aqui, 'historial');

// Pasos que resumen la salud del servidor en las tablas del historial.
const CLAVE = ['login', 'mfa', 'token_codigo', 'token_refresco', 'introspeccion', 'userinfo', 'admin_usuarios'];
const REGRESION = 0.2; // +20 % de p95 respecto al ensayo anterior comparable

function campos(linea) {
  const salida = [];
  let actual = '';
  let comillas = false;
  for (let i = 0; i < linea.length; i++) {
    const c = linea[i];
    if (comillas) {
      if (c === '"' && linea[i + 1] === '"') (actual += '"'), i++;
      else if (c === '"') comillas = false;
      else actual += c;
    } else if (c === '"') comillas = true;
    else if (c === ',') salida.push(actual), (actual = '');
    else actual += c;
  }
  salida.push(actual);
  return salida;
}

const percentil = (ordenados, p) =>
  ordenados.length ? ordenados[Math.min(ordenados.length - 1, Math.ceil((p / 100) * ordenados.length) - 1)] : undefined;
const r1 = (v) => (v === undefined ? undefined : Math.round(v * 10) / 10);

async function leerCsv(fichero, acumulado) {
  const lector = createInterface({ input: createReadStream(fichero).pipe(createGunzip()), crlfDelay: Infinity });
  let col;
  for await (const linea of lector) {
    if (!col) {
      col = Object.fromEntries(campos(linea).map((c, i) => [c, i]));
      continue;
    }
    const f = campos(linea);
    const metrica = f[col.metric_name];
    if (!['http_req_duration', 'recorrido_ok', 'recorrido_duracion', 'respuestas_429'].includes(metrica)) continue;
    const etiquetas = Object.fromEntries((f[col.extra_tags] || '').split('&').filter(Boolean).map((p) => p.split('=')));
    // Las peticiones llevan fase=medida|preparacion; las métricas propias (recorrido_ok,
    // recorrido_duracion, respuestas_429) solo llevan el recorrido y valen siempre.
    if (metrica === 'http_req_duration' ? etiquetas.fase !== 'medida' : etiquetas.fase === 'preparacion') continue;
    // k6 escribe la hora en milisegundos (K6_CSV_TIME_FORMAT=unix_milli) o en segundos.
    const crudo = Number(f[col.timestamp]);
    const ms = crudo > 1e12 ? crudo : crudo * 1000;
    acumulado.inicio = Math.min(acumulado.inicio, ms);
    acumulado.fin = Math.max(acumulado.fin, ms);
    const minuto = Math.floor(ms / 60000);
    const valor = Number(f[col.metric_value]);
    if (metrica === 'http_req_duration') {
      const nombre = f[col.name];
      const fallo = f[col.expected_response] === 'false';
      const paso = (acumulado.pasos[nombre] ??= { tiempos: [], fallos: 0, estados: {} });
      paso.tiempos.push(valor);
      if (fallo) paso.fallos++;
      paso.estados[f[col.status]] = (paso.estados[f[col.status]] || 0) + 1;
      const m = (acumulado.minutos[minuto] ??= { peticiones: 0, fallos: 0, pasos: {} });
      m.peticiones++;
      if (fallo) m.fallos++;
      (m.pasos[nombre] ??= []).push(valor);
    } else if (metrica === 'recorrido_ok') {
      const r = (acumulado.recorridos[etiquetas.recorrido] ??= { ok: 0, total: 0, duraciones: [] });
      r.total++;
      if (valor === 1) r.ok++;
    } else if (metrica === 'recorrido_duracion') {
      (acumulado.recorridos[etiquetas.recorrido] ??= { ok: 0, total: 0, duraciones: [] }).duraciones.push(valor);
    } else if (metrica === 'respuestas_429') {
      acumulado.limitados += valor;
    }
  }
}

function leerServidor() {
  const fichero = join(carpeta, 'servidor.csv');
  if (!existsSync(fichero)) return { resumen: undefined, porMinuto: {} };
  const [cab, ...filas] = readFileSync(fichero, 'utf8').trim().split(/\r?\n/);
  const col = Object.fromEntries(cab.split(',').map((c, i) => [c, i]));
  const muestras = filas.map((l) => l.split(',')).map((f) => Object.fromEntries(Object.entries(col).map(([k, i]) => [k, Number(f[i])])));
  const porMinuto = {};
  for (const m of muestras) (porMinuto[Math.floor(m.epoch / 60)] ??= []).push(m);
  const max = (k) => Math.max(...muestras.map((m) => m[k]).filter(Number.isFinite));
  const media = (k) => {
    const v = muestras.map((m) => m[k]).filter(Number.isFinite);
    return v.reduce((a, b) => a + b, 0) / (v.length || 1);
  };
  return {
    porMinuto,
    resumen: muestras.length
      ? {
          muestras: muestras.length,
          cpuAuthMedia: r1(media('auth_cpu')),
          cpuAuthMax: r1(max('auth_cpu')),
          memAuthMaxMb: Math.round(max('auth_mem_mb')),
          cpuBdMax: r1(max('db_cpu')),
          memBdMaxMb: Math.round(max('db_mem_mb')),
          cargaMax: r1(max('carga1')),
          stealMax: r1(max('steal_pct')),
          conexionesBdMax: max('conexiones_bd'),
          // Ensayos con varias instancias (columnas añadidas en P2.12; los antiguos no las tienen).
          ...(col.auth_cpu_max !== undefined
            ? { cpuInstanciaMax: r1(max('auth_cpu_max')), instancias: max('instancias') }
            : {}),
        }
      : undefined,
  };
}

const metas = readdirSync(carpeta).filter((f) => /^gen-\d+\.meta\.json$/.test(f));
const csvs = readdirSync(carpeta).filter((f) => /^gen-\d+\.csv\.gz$/.test(f));
if (!csvs.length) {
  console.error(`No hay gen-*.csv.gz en ${carpeta}`);
  process.exit(1);
}
const acumulado = { inicio: Infinity, fin: 0, pasos: {}, minutos: {}, recorridos: {}, limitados: 0 };
for (const f of csvs) await leerCsv(join(carpeta, f), acumulado);
const generadores = metas.map((f) => JSON.parse(readFileSync(join(carpeta, f), 'utf8')));
const servidorMeta = existsSync(join(carpeta, 'servidor.meta.json'))
  ? JSON.parse(readFileSync(join(carpeta, 'servidor.meta.json'), 'utf8'))
  : {};
const servidor = leerServidor();
const segundos = Math.max(1, (acumulado.fin - acumulado.inicio) / 1000);
const parametros = generadores[0]?.parametros || {};
const perfil = generadores[0]?.perfil || 'desconocido';

const pasos = {};
for (const [nombre, p] of Object.entries(acumulado.pasos).sort()) {
  const t = p.tiempos.sort((a, b) => a - b);
  pasos[nombre] = {
    n: t.length,
    porSegundo: r1(t.length / segundos),
    fallos: p.fallos,
    p50: r1(percentil(t, 50)),
    p95: r1(percentil(t, 95)),
    p99: r1(percentil(t, 99)),
    max: r1(t[t.length - 1]),
    objetivoP95: OBJETIVOS[nombre],
    estados: p.estados,
  };
}
const recorridos = {};
for (const [nombre, r] of Object.entries(acumulado.recorridos).sort()) {
  const d = r.duraciones.sort((a, b) => a - b);
  recorridos[nombre] = { total: r.total, correctos: r.ok, porcentaje: r1((100 * r.ok) / (r.total || 1)), p95: r1(percentil(d, 95)) };
}

// Evolución minuto a minuto (para escalonada y pico, y para cruzar con el servidor).
const minutoInicial = Math.floor(acumulado.inicio / 60000);
const evolucion = Object.entries(acumulado.minutos)
  .sort(([a], [b]) => a - b)
  .map(([minuto, m]) => {
    const relativo = Number(minuto) - minutoInicial;
    const fila = {
      minuto: relativo,
      porSegundo: r1(m.peticiones / 60),
      fallosPct: r1((100 * m.fallos) / m.peticiones),
      p95: Object.fromEntries(
        CLAVE.filter((n) => m.pasos[n]).map((n) => [n, r1(percentil(m.pasos[n].sort((a, b) => a - b), 95))]),
      ),
    };
    if (perfil === 'escalonada') fila.escalon = ESCALONES[Math.min(ESCALONES.length - 1, Math.floor(relativo / 3))];
    const s = servidor.porMinuto[minuto];
    if (s) {
      fila.cpuAuth = r1(Math.max(...s.map((x) => x.auth_cpu)));
      fila.memAuthMb = Math.round(Math.max(...s.map((x) => x.auth_mem_mb)));
      fila.conexionesBd = Math.max(...s.map((x) => x.conexiones_bd));
    }
    return fila;
  });

// Saturación: primer minuto con más de un 1 % de fallos o con algún paso clave por encima de su
// objetivo de p95. En la escalonada se traduce al múltiplo de carga de ese escalón.
const saturado = evolucion.find(
  (f) => f.fallosPct > 1 || Object.entries(f.p95).some(([n, v]) => OBJETIVOS[n] && v > OBJETIVOS[n]),
);
const saturacion = saturado
  ? {
      minuto: saturado.minuto,
      escalon: saturado.escalon,
      motivo:
        saturado.fallosPct > 1
          ? `${saturado.fallosPct} % de fallos`
          : Object.entries(saturado.p95)
              .filter(([n, v]) => OBJETIVOS[n] && v > OBJETIVOS[n])
              .map(([n, v]) => `${n} p95 ${v} ms`)
              .join(', '),
    }
  : null;

const total = Object.values(pasos).reduce((a, p) => a + p.n, 0);
const fallos = Object.values(pasos).reduce((a, p) => a + p.fallos, 0);
const objetivosSuperados = Object.entries(pasos)
  .filter(([, p]) => p.objetivoP95 && p.p95 > p.objetivoP95)
  .map(([n]) => n);
const recorridosFallidos = Object.entries(recorridos)
  .filter(([, r]) => r.porcentaje < 99)
  .map(([n]) => n);

const registro = {
  ensayo,
  fecha: new Date(acumulado.inicio).toISOString(),
  duracionS: Math.round(segundos),
  perfil,
  modo: parametros.MODO,
  escala: Number(parametros.ESCALA || 1),
  ...(perfil === 'marketplace' ? { simultaneos: Number(parametros.SIMULTANEOS || 80), llegada: Number(parametros.LLEGADA || 10) } : {}),
  generadores: generadores.map((g) => ({ ...g.equipo, k6: g.k6 })),
  servidor: servidorMeta,
  nota,
  totales: {
    peticiones: total,
    porSegundo: r1(total / segundos),
    fallosPct: r1((100 * fallos) / (total || 1)),
    respuestas429: acumulado.limitados,
  },
  veredicto:
    ['humo', 'normal', 'resistencia', 'marketplace'].includes(perfil)
      ? objetivosSuperados.length || recorridosFallidos.length || fallos / (total || 1) > 0.01
        ? 'no cumple'
        : 'cumple'
      : 'informativo',
  objetivosSuperados,
  recorridosFallidos,
  saturacion,
  pasos,
  recorridos,
  recursos: servidor.resumen,
  evolucion,
};

mkdirSync(historial, { recursive: true });
writeFileSync(join(historial, `${ensayo}.json`), JSON.stringify(registro, null, 1) + '\n');

// --- README del historial ---------------------------------------------------------------------
const todos = readdirSync(historial)
  .filter((f) => f.endsWith('.json'))
  .map((f) => JSON.parse(readFileSync(join(historial, f), 'utf8')))
  .sort((a, b) => a.fecha.localeCompare(b.fecha));

const celda = (v) => (v === undefined || v === null ? '–' : String(v));
const p95 = (r, n) => celda(r.pasos[n]?.p95);
const lineas = [
  '# Historial de ensayos de carga',
  '',
  'Generado por `tests/carga/registrar.mjs`; no editar a mano (las notas van con `--nota`).',
  'Procedimiento y criterios en [docs/PRUEBAS_DE_CARGA.md](../../../docs/PRUEBAS_DE_CARGA.md).',
  '',
  '| Ensayo | Commit | Perfil | Modo | Escala | PCs | Pet./s | Fallos | p95 login | p95 token | p95 refresco | p95 introsp. | CPU máx. | Saturación | Veredicto |',
  '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |',
];
for (const r of todos) {
  lineas.push(
    `| [${r.ensayo}](${r.ensayo}.json) | ${celda(r.servidor?.commit?.slice(0, 7))} | ${r.perfil}${r.simultaneos ? ` ${r.simultaneos}` : ''}${(r.servidor?.instancias || 1) > 1 ? ` ×${r.servidor.instancias}` : ''} | ${celda(r.modo)} | ${r.escala} | ${r.generadores.length} | ${r.totales.porSegundo} | ${r.totales.fallosPct} % | ${p95(r, 'login')} | ${p95(r, 'token_codigo')} | ${p95(r, 'token_refresco')} | ${p95(r, 'introspeccion')} | ${celda(r.recursos?.cpuAuthMax)} % | ${r.saturacion ? `${r.saturacion.escalon ? `x${r.saturacion.escalon}: ` : `min ${r.saturacion.minuto}: `}${r.saturacion.motivo}` : '–'} | ${r.veredicto} |`,
  );
}
lineas.push('', 'Latencias en ms. CPU en % de un núcleo, sumando todas las instancias (200 % = los 2 núcleos de una instancia). «marketplace 2500 ×2»: perfil del marketplace con 2 500 personas simultáneas y 2 instancias.', '');

// Comparación de cada ensayo con el anterior del mismo perfil, modo, escala, personas e instancias.
const comparaciones = [];
for (let i = 0; i < todos.length; i++) {
  const actual = todos[i];
  const previo = todos
    .slice(0, i)
    .reverse()
    .find(
      (r) =>
        r.perfil === actual.perfil &&
        r.modo === actual.modo &&
        r.escala === actual.escala &&
        r.simultaneos === actual.simultaneos &&
        (r.servidor?.instancias || 1) === (actual.servidor?.instancias || 1),
    );
  if (!previo) continue;
  const cambios = [];
  for (const n of CLAVE) {
    const a = actual.pasos[n]?.p95;
    const b = previo.pasos[n]?.p95;
    if (a === undefined || b === undefined || b === 0) continue;
    const delta = (a - b) / b;
    if (Math.abs(delta) >= REGRESION)
      cambios.push(`${delta > 0 ? '⚠️ ' : ''}${n} ${b} → ${a} ms (${delta > 0 ? '+' : ''}${Math.round(delta * 100)} %)`);
  }
  comparaciones.push(
    `- **${actual.ensayo}** frente a ${previo.ensayo}: ${cambios.length ? cambios.join('; ') : 'sin cambios de p95 por encima del 20 %'}.`,
  );
}
if (comparaciones.length) lineas.push('## Comparación con el ensayo anterior equivalente', '', ...comparaciones, '');
const notas = todos.filter((r) => r.nota).map((r) => `- **${r.ensayo}**: ${r.nota}`);
if (notas.length) lineas.push('## Notas', '', ...notas, '');
writeFileSync(join(historial, 'README.md'), lineas.join('\n'));

console.log(
  `${ensayo}: ${registro.totales.peticiones} peticiones (${registro.totales.porSegundo}/s), ${registro.totales.fallosPct} % fallos, veredicto ${registro.veredicto}` +
    (saturacion ? `, saturación en el minuto ${saturacion.minuto} (${saturacion.motivo})` : ''),
);
console.log(`Registrado en ${join(historial, `${ensayo}.json`)}`);
