#!/usr/bin/env node
// Lanza k6 desde este PC y guarda lo necesario para registrar el ensayo. Funciona igual en
// Windows, Linux y macOS (solo necesita Node 20+ y k6 en el PATH, o K6=/ruta/k6).
//
//   node tests/carga/ejecutar.mjs --datos datos-k6.json --perfil escalonada --ensayo 2026-11-20-escalonada
//        [--escala 1] [--modo capacidad|realista] [--generador 1 --generadores 1]
//        [--inicio 2026-11-20T20:00:00Z] [--emisor http://127.0.0.1:18094/auth-server] [--duracion 2m]
//        [--simultaneos 80 --llegada 10]   (perfil marketplace)
//
// Deja en tests/carga/resultados/<ensayo>/:
//   gen-<n>.csv.gz      cada petición (para percentiles exactos al juntar varios PC)
//   gen-<n>.json        resumen de k6
//   gen-<n>.meta.json   parámetros, equipo y versión de k6
import { spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { hostname, cpus, totalmem, platform } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const aqui = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const opcion = (nombre, porDefecto) => {
  const i = args.indexOf(`--${nombre}`);
  return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : porDefecto;
};
const datos = opcion('datos');
const perfil = opcion('perfil', 'humo');
const ensayo = opcion('ensayo', `${new Date().toISOString().slice(0, 10)}-${perfil}`);
const generador = opcion('generador', '1');
const generadores = opcion('generadores', '1');
if (!datos) {
  console.error('Falta --datos <datos-k6.json> (lo genera deploy/carga/carga.sh levantar en el VPS).');
  process.exit(2);
}
if (!/^[A-Za-z0-9._-]+$/.test(ensayo)) {
  console.error('--ensayo solo admite letras, números, punto, guion y guion bajo.');
  process.exit(2);
}

const k6 = process.env.K6 || 'k6';
const version = spawnSync(k6, ['version'], { encoding: 'utf8' });
if (version.status !== 0) {
  console.error(`No encuentro k6 (${k6}). Instálalo: https://grafana.com/docs/k6/latest/set-up/install-k6/`);
  process.exit(2);
}

const carpeta = join(aqui, 'resultados', ensayo);
mkdirSync(carpeta, { recursive: true });
const base = join(carpeta, `gen-${generador}`);
const env = {
  DATOS: resolve(datos),
  PERFIL: perfil,
  ESCALA: opcion('escala', '1'),
  MODO: opcion('modo', 'capacidad'),
  GENERADOR: generador,
  GENERADORES: generadores,
  RESUMEN: `${base}.json`,
};
for (const [clave, nombre] of [
  ['INICIO', 'inicio'],
  ['EMISOR', 'emisor'],
  ['DURACION', 'duracion'],
  ['SIN_IP', 'sin-ip'],
  ['SIMULTANEOS', 'simultaneos'],
  ['LLEGADA', 'llegada'],
]) {
  const valor = opcion(nombre);
  if (valor !== undefined) env[clave] = valor;
}

writeFileSync(
  `${base}.meta.json`,
  JSON.stringify(
    {
      ensayo,
      perfil,
      parametros: Object.fromEntries(Object.entries(env).filter(([k]) => !['DATOS', 'RESUMEN'].includes(k))),
      equipo: { nombre: hostname(), sistema: platform(), cpus: cpus().length, memoriaGb: Math.round(totalmem() / 2 ** 30) },
      k6: version.stdout.trim(),
      inicio: new Date().toISOString(),
    },
    null,
    1,
  ),
);

const k6args = ['run', '--out', `csv=${base}.csv.gz`];
for (const [clave, valor] of Object.entries(env)) k6args.push('-e', `${clave}=${valor}`);
k6args.push(join(aqui, 'escenario.js'));
console.log(`Ensayo ${ensayo}, perfil ${perfil}, generador ${generador}/${generadores}. Resultados en ${carpeta}`);
// Hora en milisegundos para poder alinear las peticiones con las métricas del servidor.
const r = spawnSync(k6, k6args, { stdio: 'inherit', env: { ...process.env, K6_CSV_TIME_FORMAT: 'unix_milli' } });
// k6 sale con 99 si se superan umbrales: el ensayo vale igualmente y se registra.
process.exit(r.status === 99 ? 0 : (r.status ?? 1));
