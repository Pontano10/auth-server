#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { access, mkdir, open, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  EXPECTED_NODE,
  EXPECTED_NPM,
  PLAYWRIGHT_VERSION,
  RUN_MARKER,
  dockerServerVersion,
  isPathWithin,
  makeComposeProject,
  makeRunId,
  missingLinuxX64Optionals,
  parseJavaMajor,
  quoteCmdArgument,
  readDirectPomVersion,
  readProperty,
  sanitizeDiagnosticLogs,
  supportsNode,
  validateRunManifest,
} from './monorepo-core.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const IS_WINDOWS = process.platform === 'win32';
const RUNS_ROOT = join(ROOT, '.tmp', 'monorepo', 'runs');
const PORTS_ROOT = join(ROOT, '.tmp', 'monorepo', 'ports');
const LOCK_PATH = join(ROOT, '.tmp', 'monorepo', 'target.lock');
const SERVER_POM = join(ROOT, 'apps', 'auth-server', 'pom.xml');
const SDK_POM = join(ROOT, 'libs', 'auth-rs-lib', 'pom.xml');
const CONSUMER_POM = join(ROOT, 'test-apps', 'resource-server', 'pom.xml');
const PORTAL_PACKAGE = join(ROOT, 'apps', 'portal-admin', 'package.json');
const E2E_PACKAGE = join(ROOT, 'tests', 'e2e', 'package.json');
const COMPOSE_BASE = join(ROOT, 'deploy', 'test', 'compose.yml');
const WINDOWS_POWERSHELL = process.env.AUTH_MONO_POWERSHELL || 'powershell.exe';

class CommandFailure extends Error {
  constructor(command, args, code, cwd) {
    super(`Falló ${command} ${args.join(' ')} con código ${code ?? 'desconocido'} (cwd=${cwd}).`);
    this.code = code ?? 1;
  }
}

function displayCommand(command, args) {
  return [command, ...args].join(' ');
}

function startProcess(command, args, options = {}) {
  const shell = IS_WINDOWS && /\.(cmd|bat)$/i.test(command);
  const child = spawn(command, args, {
    cwd: options.cwd ?? ROOT,
    env: options.env ?? process.env,
    stdio: options.capture ? ['ignore', 'pipe', 'pipe'] : 'inherit',
    windowsHide: true,
    shell,
  });
  return child;
}

async function run(command, args = [], options = {}) {
  const cwd = options.cwd ?? ROOT;
  console.log(`\n▶ ${displayCommand(command, args)}  [${relative(ROOT, cwd) || '.'}]`);
  const child = startProcess(command, IS_WINDOWS && /\.(cmd|bat)$/i.test(command) ? args.map(quoteCmdArgument) : args, { ...options, cwd });
  return new Promise((resolvePromise, reject) => {
    child.once('error', (error) => reject(new Error(`No se pudo iniciar ${command}: ${error.message}`)));
    child.once('close', (code, signal) => {
      if (code === 0) return resolvePromise();
      reject(new CommandFailure(command, args, signal ? `${signal}` : code, cwd));
    });
  });
}

async function capture(command, args = [], options = {}) {
  const cwd = options.cwd ?? ROOT;
  const child = startProcess(command, IS_WINDOWS && /\.(cmd|bat)$/i.test(command) ? args.map(quoteCmdArgument) : args, { ...options, cwd, capture: true });
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', (chunk) => { stdout = (stdout + chunk).slice(-2_000_000); });
  child.stderr.on('data', (chunk) => { stderr = (stderr + chunk).slice(-2_000_000); });
  return new Promise((resolvePromise, reject) => {
    child.once('error', (error) => reject(new Error(`No se pudo iniciar ${command}: ${error.message}`)));
    child.once('close', (code, signal) => resolvePromise({ code: code ?? 1, signal, stdout, stderr }));
  });
}

function npmInvocation(args) {
  const npmExec = process.env.npm_execpath;
  if (npmExec) return [process.execPath, [npmExec, ...args]];
  return [IS_WINDOWS ? 'npm.cmd' : 'npm', args];
}

async function runNpm(args, options = {}) {
  const [command, commandArgs] = npmInvocation(args);
  return run(command, commandArgs, options);
}

async function getNpmVersion() {
  const [command, args] = npmInvocation(['--version']);
  const result = await capture(command, args);
  if (result.code !== 0) throw new Error(result.stderr.trim() || 'No se pudo ejecutar npm.');
  return result.stdout.trim();
}

function javaCommand(home) {
  if (!home) return 'java';
  return join(home, 'bin', IS_WINDOWS ? 'java.exe' : 'java');
}

async function inspectJava(home) {
  const result = await capture(javaCommand(home), ['-version'], home ? { cwd: home } : {});
  if (result.code !== 0) return { major: null, output: result.stderr || result.stdout };
  const output = `${result.stderr}\n${result.stdout}`;
  return { major: parseJavaMajor(output), output };
}

async function discoverJdk(major) {
  const candidates = [
    process.env[`AUTH_MONO_JAVA${major}_HOME`],
    process.env[`JAVA_HOME_${major}`],
    process.env[`JAVA${major}_HOME`],
    process.env.JAVA_HOME,
    null,
  ].filter((value, index, all) => value === null || (value && all.indexOf(value) === index));
  for (const home of candidates) {
    try {
      const info = await inspectJava(home);
      if (info.major === major) return { home, ...info };
    } catch { /* Continue to the next configured Java runtime. */ }
  }
  return null;
}

function environmentForJdk(jdk) {
  if (!jdk?.home) return { ...process.env };
  const bin = join(jdk.home, 'bin');
  return {
    ...process.env,
    JAVA_HOME: jdk.home,
    PATH: `${bin}${IS_WINDOWS ? ';' : ':'}${process.env.PATH ?? ''}`,
  };
}

async function runMaven(major, args, options = {}) {
  const jdk = options.jdk ?? await discoverJdk(major);
  if (!jdk) {
    const envName = `AUTH_MONO_JAVA${major}_HOME`;
    throw new Error(`Se requiere JDK ${major}. Instálalo o define ${envName} con la ruta del JDK.`);
  }
  const wrapper = join(ROOT, IS_WINDOWS ? 'mvnw.cmd' : 'mvnw');
  await run(wrapper, ['--batch-mode', '--no-transfer-progress', ...args], {
    cwd: options.cwd ?? ROOT,
    env: environmentForJdk(jdk),
  });
}

async function readText(path) {
  return readFile(path, 'utf8');
}

async function readVersions() {
  const [serverPom, rootPom, sdkPom, portalText, e2eText, rootPackageText, lockText, nodeVersion] = await Promise.all([
    readText(SERVER_POM), readText(join(ROOT, 'pom.xml')), readText(SDK_POM),
    readText(PORTAL_PACKAGE), readText(E2E_PACKAGE), readText(join(ROOT, 'package.json')),
    readText(join(ROOT, 'package-lock.json')), readText(join(ROOT, '.node-version')),
  ]);
  const portal = JSON.parse(portalText);
  const e2e = JSON.parse(e2eText);
  const rootPackage = JSON.parse(rootPackageText);
  const lock = JSON.parse(lockText);
  return {
    platform: readDirectPomVersion(serverPom),
    aggregator: readDirectPomVersion(rootPom),
    sdk: readProperty(sdkPom, 'revision'),
    portal: portal.version,
    portalPlaywright:
      portal.devDependencies?.['@playwright/test'] ?? portal.dependencies?.['@playwright/test'],
    e2ePlaywright: e2e.devDependencies?.['@playwright/test'],
    rootPackage,
    lock,
    nodeVersion: nodeVersion.trim(),
  };
}

async function versionCheck(quiet = false) {
  const versions = await readVersions();
  const failures = [];
  const check = (condition, message) => { if (!condition) failures.push(message); };
  check(versions.platform && versions.platform === versions.aggregator, 'La versión del agregador y del servidor no coincide.');
  check(versions.portal === versions.platform, `La versión del portal (${versions.portal}) debe coincidir con la plataforma (${versions.platform}).`);
  check(/^\d+\.\d+\.\d+(?:-SNAPSHOT)?$/.test(versions.sdk ?? ''), 'La revisión independiente del SDK no tiene formato X.Y.Z[-SNAPSHOT].');
  check(versions.nodeVersion === EXPECTED_NODE, `.node-version debe ser ${EXPECTED_NODE}.`);
  check(versions.rootPackage.packageManager === `npm@${EXPECTED_NPM}`, `packageManager debe ser npm@${EXPECTED_NPM}.`);
  check(versions.rootPackage.engines?.node === '>=24.21.0 <25', 'El rango Node raíz debe ser >=24.21.0 <25.');
  check(!versions.portalPlaywright, 'El portal no debe declarar una copia propia de Playwright.');
  check(versions.e2ePlaywright === PLAYWRIGHT_VERSION, `El workspace E2E debe usar Playwright ${PLAYWRIGHT_VERSION}.`);
  check(!await exists(join(ROOT, 'apps', 'portal-admin', 'package-lock.json')), 'El lockfile del portal debe estar centralizado en la raíz.');
  check(!await exists(join(ROOT, 'tests', 'e2e', 'package-lock.json')), 'El lockfile E2E debe estar centralizado en la raíz.');
  check(versions.lock.packages?.['apps/portal-admin']?.version === versions.portal, 'package-lock raíz no registra la versión del workspace portal.');
  check(versions.lock.packages?.['tests/e2e']?.devDependencies?.['@playwright/test'] === PLAYWRIGHT_VERSION, 'package-lock raíz no registra Playwright de E2E fijado.');
  const missingLinuxPackages = missingLinuxX64Optionals(versions.lock);
  check(!missingLinuxPackages.length, `package-lock raíz no conserva todos los binarios opcionales Linux x64: ${missingLinuxPackages.join(', ')}.`);
  if (!quiet) {
    console.log(`Plataforma: ${versions.platform}; portal: ${versions.portal}; SDK: ${versions.sdk}; Playwright compartido: ${versions.e2ePlaywright}.`);
    for (const failure of failures) console.error(`ERROR: ${failure}`);
    if (!failures.length) console.log('Contrato de versiones y lockfile: correcto.');
  }
  if (failures.length) throw new Error(failures.join('\n'));
  return versions;
}

async function exists(path) {
  try { await access(path); return true; } catch { return false; }
}

async function ensureNodeRuntime() {
  if (!supportsNode(process.version)) throw new Error(`Node ${EXPECTED_NODE} o superior de la rama 24 requerido; actual: ${process.version}. Ejecuta el runtime fijado en .node-version.`);
  const npmVersion = await getNpmVersion();
  if (npmVersion !== EXPECTED_NPM) throw new Error(`npm ${EXPECTED_NPM} requerido; actual: ${npmVersion}.`);
  return npmVersion;
}

async function ensureWorkspaceInstalled() {
  if (!(await exists(join(ROOT, 'node_modules', '.package-lock.json')))) {
    throw new Error('Faltan dependencias del workspace. Ejecuta `npm ci` desde la raíz del monorepo.');
  }
}

async function ensurePortAvailable(port, host = '127.0.0.1') {
  return new Promise((resolvePromise, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(port, host, () => server.close((error) => error ? reject(error) : resolvePromise()));
  });
}

async function doctor() {
  const results = [];
  const add = (name, ok, detail) => results.push({ name, ok, detail });
  add('Node', supportsNode(process.version), `${process.version}; contrato >=${EXPECTED_NODE} <25`);
  try {
    const npmVersion = await getNpmVersion();
    add('npm', npmVersion === EXPECTED_NPM, `${npmVersion}; fijado ${EXPECTED_NPM}`);
  } catch (error) { add('npm', false, error.message); }
  for (const major of [25, 21]) {
    try {
      const jdk = await discoverJdk(major);
      add(`JDK ${major}`, Boolean(jdk), jdk ? (jdk.home ?? 'JAVA_HOME/PATH') : `Instala JDK ${major} o define AUTH_MONO_JAVA${major}_HOME.`);
    } catch (error) { add(`JDK ${major}`, false, error.message); }
  }
  let docker = { code: 1, stdout: '' };
  let compose = { code: 1, stdout: '' };
  try { docker = await capture('docker', ['info', '--format', '{{.ServerVersion}}']); } catch { /* Report below. */ }
  const serverVersion = dockerServerVersion(docker);
  add('Docker daemon', Boolean(serverVersion), serverVersion ?? 'Inicia Docker Engine/Desktop; `docker info` no devuelve la versión del servidor.');
  try { compose = await capture('docker', ['compose', 'version', '--short']); } catch { /* Report below. */ }
  add('Docker Compose', compose.code === 0, compose.code === 0 ? compose.stdout.trim() : 'Instala el plugin Docker Compose v2.');
  add('npm workspaces', await exists(join(ROOT, 'package-lock.json')), 'Lockfile de raíz para portal y tests/e2e.');
  add('node_modules', await exists(join(ROOT, 'node_modules', '.package-lock.json')), 'Ejecuta `npm ci` desde la raíz si falta.');
  for (const port of [8080, 8187, 8097, 4200]) {
    try { await ensurePortAvailable(port); add(`Puerto ${port}`, true, 'disponible'); }
    catch { add(`Puerto ${port}`, false, 'ocupado; el stack E2E elegirá un puerto aleatorio para su gateway.'); }
  }
  for (const result of results) console.log(`${result.ok ? 'OK' : 'FALTA'}  ${result.name}: ${result.detail}`);
  if (results.some((result) => !result.ok && ['Node', 'npm', 'JDK 25', 'JDK 21', 'Docker daemon', 'Docker Compose'].includes(result.name))) {
    throw new Error('Doctor encontró dependencias obligatorias ausentes.');
  }
}

function processAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (error) { return error.code === 'EPERM'; }
}

async function withTargetLock(action, callback) {
  await mkdir(dirname(LOCK_PATH), { recursive: true });
  const token = randomBytes(16).toString('hex');
  let handle;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      handle = await open(LOCK_PATH, 'wx');
      await handle.writeFile(JSON.stringify({ pid: process.pid, token, action, startedAt: new Date().toISOString() }, null, 2));
      await handle.close();
      break;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      let owner;
      try { owner = JSON.parse(await readFile(LOCK_PATH, 'utf8')); }
      catch { throw new Error(`Existe ${LOCK_PATH} y no se puede validar su propietario; compruébalo antes de retirarlo.`); }
      if (processAlive(owner.pid)) throw new Error(`Otra ejecución (${owner.action}, PID ${owner.pid}) está escribiendo en los directorios target.`);
      await rm(LOCK_PATH, { force: true });
    }
  }
  try { return await callback(); }
  finally {
    try {
      const owner = JSON.parse(await readFile(LOCK_PATH, 'utf8'));
      if (owner.token === token) await rm(LOCK_PATH, { force: true });
    } catch { /* No retirar un lock cuyo propietario ya cambió. */ }
  }
}

async function candidateSdkConsumer(repository, versions) {
  await mkdir(repository, { recursive: true });
  const localRepo = resolve(repository);
  await runMaven(21, ['-f', 'libs/auth-rs-lib/pom.xml', `-Dmaven.repo.local=${localRepo}`, `-Drevision=${versions.sdk}`, 'clean', 'install']);
  await runMaven(21, ['-f', 'test-apps/resource-server/pom.xml', `-Dmaven.repo.local=${localRepo}`, `-Dauth-rs-lib.version=${versions.sdk}`, 'clean', 'verify']);
}

async function buildProducts(repository, { skipTests = true } = {}) {
  const versions = await versionCheck();
  await ensureNodeRuntime();
  await ensureWorkspaceInstalled();
  await runMaven(25, ['-f', 'apps/auth-server/pom.xml', ...(skipTests ? ['-DskipTests'] : []), 'clean', 'package']);
  await candidateSdkConsumer(repository, versions);
  await runNpm(['run', '--workspace', '@construk/portal-admin', 'build']);
  return versions;
}

async function build() {
  await withTargetLock('build', async () => {
    const temp = await import('node:fs/promises').then(({ mkdtemp }) => mkdtemp(join(os.tmpdir(), 'auth-mono-build-')));
    let succeeded = false;
    try {
      await buildProducts(join(temp, 'maven-repository'), { skipTests: true });
      succeeded = true;
    } finally {
      if (succeeded) await rm(temp, { recursive: true, force: true });
      else console.error(`Se conserva el repositorio Maven aislado para diagnóstico: ${temp}`);
    }
  });
}

async function verifyFastLocked(repository) {
  const versions = await versionCheck();
  await ensureNodeRuntime();
  await ensureWorkspaceInstalled();
  await run(process.execPath, ['--test', 'scripts/tests/monorepo.test.mjs']);
  await runMaven(25, ['-f', 'apps/auth-server/pom.xml', 'clean', 'test']);
  await candidateSdkConsumer(repository, versions);
  for (const task of ['format:check', 'typecheck', 'lint', 'test', 'contract']) {
    await runNpm(['run', '--workspace', '@construk/portal-admin', task]);
  }
}

async function verifyFast() {
  await withTargetLock('verify:fast', async () => {
    const temp = await import('node:fs/promises').then(({ mkdtemp }) => mkdtemp(join(os.tmpdir(), 'auth-mono-fast-')));
    let succeeded = false;
    try { await verifyFastLocked(join(temp, 'maven-repository')); succeeded = true; }
    finally {
      if (succeeded) await rm(temp, { recursive: true, force: true });
      else console.error(`Se conserva el repositorio Maven aislado para diagnóstico: ${temp}`);
    }
  });
}

async function gitValue(args) {
  const result = await capture('git', args, { cwd: ROOT });
  if (result.code !== 0) throw new Error(result.stderr.trim() || `git ${args.join(' ')} falló.`);
  return result.stdout.trim();
}

async function sourceIdentity() {
  const commit = await gitValue(['rev-parse', 'HEAD']);
  const diff = await capture('git', ['diff', '--binary', 'HEAD'], { cwd: ROOT });
  if (diff.code !== 0) throw new Error('No se pudo calcular la huella del árbol Git.');
  const untracked = await gitValue(['ls-files', '--others', '--exclude-standard', '-z']);
  const hash = createHash('sha256').update(diff.stdout).update(diff.stderr);
  for (const name of untracked.split('\0').filter(Boolean).sort()) {
    const path = resolve(ROOT, name);
    if (!isPathWithin(ROOT, path)) throw new Error(`Ruta sin seguimiento fuera del checkout: ${name}`);
    hash.update(name).update(await readFile(path));
  }
  return { commit, fingerprint: hash.digest('hex'), worktreeDirty: Boolean(diff.stdout || untracked) };
}

async function portIsAvailable(port) {
  try { await ensurePortAvailable(port); return true; }
  catch { return false; }
}

async function reservePort(runId) {
  await mkdir(PORTS_ROOT, { recursive: true });
  for (let attempt = 0; attempt < 20; attempt++) {
    const port = await new Promise((resolvePromise, reject) => {
      const server = net.createServer();
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        const value = server.address().port;
        server.close((error) => error ? reject(error) : resolvePromise(value));
      });
    });
    const lockPath = join(PORTS_ROOT, `${port}.json`);
    let handle;
    try { handle = await open(lockPath, 'wx'); }
    catch (error) { if (error.code === 'EEXIST') continue; throw error; }
    await handle.writeFile(JSON.stringify({ runId, pid: process.pid }));
    await handle.close();
    if (await portIsAvailable(port)) return { port, lockPath };
    await rm(lockPath, { force: true });
  }
  throw new Error('No se pudo reservar un puerto local libre tras 20 intentos.');
}

async function writeManifest(manifest) {
  validateRunManifest(manifest, ROOT);
  await mkdir(manifest.runDirectory, { recursive: true });
  const temp = `${manifest.runDirectory}/manifest.${process.pid}.tmp`;
  await writeFile(temp, `${JSON.stringify(manifest, null, 2)}\n`, { flag: 'w' });
  await rm(join(manifest.runDirectory, 'manifest.json'), { force: true });
  await import('node:fs/promises').then(({ rename }) => rename(temp, join(manifest.runDirectory, 'manifest.json')));
}

async function createRun(mode) {
  await mkdir(RUNS_ROOT, { recursive: true });
  const runId = makeRunId(new Date(), randomBytes(4).toString('hex'));
  const runDirectory = resolve(RUNS_ROOT, runId);
  const workDirectory = join(runDirectory, 'work');
  const source = await sourceIdentity();
  const reservation = await reservePort(runId);
  const manifest = {
    managedBy: RUN_MARKER,
    repositoryRoot: ROOT,
    runId,
    mode,
    status: 'preparing',
    composeProject: makeComposeProject(runId),
    runDirectory,
    workDirectory,
    port: reservation.port,
    portLock: reservation.lockPath,
    origin: `http://localhost:${reservation.port}`,
    serverImage: `ghcr.io/construk/auth-server:local-${runId}`,
    portalImage: `ghcr.io/construk/portal-admin:local-${runId}`,
    resourceImage: `auth-e2e/demo-resource-server:local-${runId}`,
    source,
    createdAt: new Date().toISOString(),
  };
  await mkdir(workDirectory, { recursive: true });
  await writeFile(join(workDirectory, 'auth-server.env'), 'AUTH_DB_URL=jdbc:postgresql://db:5432/auth\nAUTH_DB_USERNAME=auth_server\nAUTH_DB_PASSWORD=placeholder-only\nAUTH_AUDIT_PEPPER=placeholder-only\nAUTH_KEY_ENCRYPTION_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n');
  await writeManifest(manifest);
  return manifest;
}

async function readManifest(runId) {
  if (!/^[0-9]{14}-[a-f0-9]{4,8}$/.test(runId)) throw new Error('Indica un --run-id válido.');
  const runDirectory = resolve(RUNS_ROOT, runId);
  const manifest = JSON.parse(await readFile(join(runDirectory, 'manifest.json'), 'utf8'));
  validateRunManifest(manifest, ROOT);
  if (manifest.runId !== runId) throw new Error('El ID solicitado no coincide con el manifiesto.');
  return manifest;
}

function composeBaseArgs(manifest, engine) {
  const deploy = join(ROOT, 'deploy', 'test');
  return [
    'compose', '--project-name', manifest.composeProject, '--project-directory', deploy,
    '--file', COMPOSE_BASE, '--file', join(deploy, `compose.${engine}.yml`),
  ];
}

function composeEnvironment(manifest, versions, engine = 'postgresql') {
  return {
    ...process.env,
    AUTH_SERVER_TAG: manifest.serverImage.split(':').at(-1),
    PORTAL_ADMIN_TAG: manifest.portalImage.split(':').at(-1),
    AUTH_E2E_RESOURCE_IMAGE: manifest.resourceImage,
    AUTH_RS_LIB_VERSION: versions.sdk,
    AUTH_MONO_RUN_ID: manifest.runId,
    AUTH_MONO_WORK_DIR: manifest.workDirectory.replaceAll('\\', '/'),
    E2E_PORT: String(manifest.port),
    E2E_BIND: process.env.AUTH_MONO_E2E_BIND || '127.0.0.1',
    E2E_ORIGIN: manifest.origin,
    E2E_HOST: 'localhost',
    AUTH_TOKEN_FORMAT: process.env.AUTH_TOKEN_FORMAT || 'OPAQUE',
    AUTH_MONO_ENGINE: engine,
  };
}

async function buildImages(manifest, versions) {
  const sourceRevision = manifest.source.commit;
  await run('docker', [
    'build', '--pull', '--file', 'apps/auth-server/Dockerfile',
    '--build-arg', `VERSION=local-${manifest.runId}`, '--build-arg', `REVISION=${sourceRevision}`,
    '--tag', manifest.serverImage, 'apps/auth-server',
  ]);
  await run('docker', [
    'build', '--pull', '--file', 'apps/portal-admin/Dockerfile',
    '--build-arg', `VERSION=${versions.platform}`, '--build-arg', `REVISION=${sourceRevision}`,
    '--tag', manifest.portalImage, 'apps/portal-admin',
  ]);
}

async function prepareSeed(manifest, versions, env) {
  const initDirectory = join(manifest.workDirectory, 'initdb');
  await mkdir(initDirectory, { recursive: true });
  const nginxTemplate = await readFile(join(ROOT, 'deploy', 'test', 'gateway', 'nginx.conf'), 'utf8');
  const nginxConfig = nginxTemplate.replace(/listen\s+8080\s*;/, `listen ${manifest.port};`);
  await writeFile(join(manifest.workDirectory, 'nginx.conf'), nginxConfig);
  const container = await capture('docker', ['create', manifest.serverImage]);
  if (container.code !== 0) throw new Error(container.stderr.trim() || 'No se pudo crear el contenedor temporal para leer el esquema.');
  const containerId = container.stdout.trim();
  try {
    await run('docker', ['cp', `${containerId}:/app/db/schema.sql`, join(initDirectory, '01-schema.sql')]);
  } finally {
    await capture('docker', ['rm', containerId]);
  }
  const schema = await readFile(join(initDirectory, '01-schema.sql'), 'utf8');
  const engine = /CREATE COLLATION|timestamptz|GENERATED BY DEFAULT AS IDENTITY/i.test(schema) ? 'postgresql' : 'mariadb';
  await writeManifest({ ...manifest, engine });
  const seed = await capture(process.execPath, [join(ROOT, 'tests', 'e2e', 'scripts', 'seed.mjs'), manifest.workDirectory, engine], { env });
  if (seed.code !== 0) throw new Error(seed.stderr.trim() || 'Falló la generación de datos sintéticos E2E.');
  return { engine };
}

async function dockerReady() {
  let info;
  try { info = await capture('docker', ['info', '--format', '{{.ServerVersion}}']); }
  catch { throw new Error('Falta Docker CLI. Instala Docker Desktop o Docker Engine y vuelve a ejecutar `npm run doctor`.'); }
  if (!dockerServerVersion(info)) throw new Error('Docker Engine no está disponible. Ejecuta `docker info` y revisa Docker Desktop/daemon.');
  let compose;
  try { compose = await capture('docker', ['compose', 'version', '--short']); }
  catch { throw new Error('Falta Docker CLI. Instala Docker Desktop o Docker Engine.'); }
  if (compose.code !== 0) throw new Error('Se requiere Docker Compose v2; ejecuta `docker compose version`.');
}

async function composeRun(manifest, engine, versions, args, options = {}) {
  const env = composeEnvironment(manifest, versions, engine);
  await run('docker', [...composeBaseArgs(manifest, engine), ...args], { env, cwd: ROOT, ...options });
}

async function waitApi(manifest) {
  const endpoint = `${manifest.origin}/api/health`;
  const deadline = Date.now() + 240_000;
  let lastError = 'sin respuesta';
  while (Date.now() < deadline) {
    try {
      const response = await fetch(endpoint, { signal: AbortSignal.timeout(3000) });
      if (response.ok) return;
      lastError = `HTTP ${response.status}`;
    } catch (error) { lastError = error.message; }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 2000));
  }
  throw new Error(`El API de prueba no respondió en ${endpoint}: ${lastError}.`);
}

async function saveComposeLogs(manifest, engine, versions) {
  try {
    const result = await capture('docker', [...composeBaseArgs(manifest, engine), 'logs', '--no-color', '--timestamps'], {
      cwd: ROOT,
      env: composeEnvironment(manifest, versions, engine),
    });
    const logsDirectory = join(manifest.runDirectory, 'logs');
    await mkdir(logsDirectory, { recursive: true });
    await writeFile(join(logsDirectory, 'compose.log'), sanitizeDiagnosticLogs(`${result.stdout}\n${result.stderr}`));
  } catch (error) { console.error(`No se pudieron guardar logs Compose: ${error.message}`); }
}

async function stopCompose(manifest, engine, versions) {
  await composeRun(manifest, engine, versions, ['down', '--volumes', '--remove-orphans']);
}

async function removeRunImages(manifest) {
  const daemon = await capture('docker', ['info', '--format', '{{.ServerVersion}}']).catch(() => null);
  if (!dockerServerVersion(daemon)) {
    console.error(`Docker no está disponible para retirar las imágenes locales de ${manifest.runId}.`);
    return;
  }
  for (const image of [manifest.serverImage, manifest.portalImage, manifest.resourceImage]) {
    if (!image) continue;
    const inspected = await capture('docker', ['image', 'inspect', image]);
    if (inspected.code === 0) await run('docker', ['image', 'rm', image]);
  }
}

async function clearOwnedRun(manifest, { keepLogs = false } = {}) {
  validateRunManifest(manifest, ROOT);
  if (await exists(manifest.workDirectory)) await rm(manifest.workDirectory, { recursive: true, force: true });
  const repository = join(manifest.runDirectory, 'maven-repository');
  if (isPathWithin(manifest.runDirectory, repository) && await exists(repository)) await rm(repository, { recursive: true, force: true });
  if (manifest.portLock) {
    try {
      const lock = JSON.parse(await readFile(manifest.portLock, 'utf8'));
      if (lock.runId === manifest.runId) await rm(manifest.portLock, { force: true });
    } catch { /* A missing port reservation is already released. */ }
  }
  if (keepLogs) {
    const current = await readManifest(manifest.runId).catch(() => manifest);
    await writeManifest({ ...current, status: 'failed', finishedAt: new Date().toISOString() });
    return;
  }
  await rm(manifest.runDirectory, { recursive: true, force: true });
}

async function startStack(manifest, versions, { localImages = true } = {}) {
  await dockerReady();
  await ensurePortAvailable(manifest.port);
  await mkdir(manifest.workDirectory, { recursive: true });
  await writeManifest({ ...manifest, status: 'preparing' });
  let engine = manifest.engine;
  if (localImages) await buildImages(manifest, versions);
  const seed = await prepareSeed(manifest, versions, composeEnvironment(manifest, versions, engine));
  engine = seed.engine;
  await writeManifest({ ...manifest, engine, status: 'starting' });
  await composeRun(manifest, engine, versions, ['up', '--detach', '--wait', '--wait-timeout', '240', 'db', 'auth-server', 'portal-admin', 'gateway']);
  await composeRun(manifest, engine, versions, ['up', '--detach', '--build', 'resource-server']);
  await waitApi(manifest);
  await writeManifest({ ...manifest, engine, status: 'active', readyAt: new Date().toISOString() });
  return engine;
}

async function stackLogs(manifest) {
  const versions = await readVersions();
  const engine = manifest.engine ?? 'postgresql';
  await run('docker', [...composeBaseArgs(manifest, engine), 'logs', '--no-color', '--timestamps'], {
    env: composeEnvironment(manifest, versions, engine),
  });
}

async function closeRun(manifest, { failed = false } = {}) {
  if (!manifest.engine && manifest.status === 'preparing') {
    try {
      await removeRunImages(manifest);
      await clearOwnedRun(manifest, { keepLogs: failed });
    } catch (error) {
      await writeManifest({ ...manifest, status: 'cleanup-failed', cleanupError: error.message });
      throw error;
    }
    return;
  }
  const versions = await readVersions();
  const engine = manifest.engine ?? 'postgresql';
  if (failed) await saveComposeLogs(manifest, engine, versions);
  try {
    await stopCompose(manifest, engine, versions);
    await removeRunImages(manifest);
  }
  catch (error) {
    await writeManifest({ ...manifest, status: 'cleanup-failed', cleanupError: error.message });
    throw error;
  }
  await clearOwnedRun(manifest, { keepLogs: failed });
}

async function createLocalImagesAndStack(mode) {
  const versions = await versionCheck();
  await ensureNodeRuntime();
  await ensureWorkspaceInstalled();
  await dockerReady();
  for (const major of [25, 21]) {
    if (!(await discoverJdk(major))) throw new Error(`Se requiere JDK ${major}; configura AUTH_MONO_JAVA${major}_HOME. No se inició ningún servicio.`);
  }
  const manifest = await createRun(mode);
  let success = false;
  try {
    const repository = join(manifest.runDirectory, 'maven-repository');
    await buildProducts(repository, { skipTests: mode === 'dev' });
    await rm(repository, { recursive: true, force: true });
    const engine = await startStack(manifest, versions, { localImages: true });
    await writeManifest({ ...manifest, engine, status: mode === 'dev' ? 'active' : 'testing' });
    if (mode === 'e2e') {
      const tokenFormat = process.env.AUTH_TOKEN_FORMAT === 'JWT' ? 'jwt' : 'opaque';
      await runNpm(
        [
          'run',
          '--workspace',
          '@construk/auth-e2e',
          'test',
          '--',
          `--project=platform-${tokenFormat}`,
        ],
        {
          env: {
            ...composeEnvironment({ ...manifest, engine }, versions, engine),
            E2E_ORIGIN: manifest.origin,
            AUTH_MONO_E2E_PROFILE: `platform-${tokenFormat}`,
            PORTAL_TEST_SERVER: 'true',
            PORTAL_TEST_TOKEN_FORMAT: tokenFormat.toUpperCase(),
          },
        },
      );
      await closeRun({ ...manifest, engine }, { failed: false });
      success = true;
      console.log(`E2E correctas. Origen probado: ${manifest.origin}`);
    } else {
      success = true;
      console.log(`Entorno de desarrollo activo en ${manifest.origin}. ID de ejecución: ${manifest.runId}`);
      console.log('Para detener únicamente este entorno: npm run dev:down -- --run-id ' + manifest.runId);
    }
  } catch (error) {
    const current = await readManifest(manifest.runId).catch(() => manifest);
    try { await closeRun(current, { failed: true }); }
    catch (cleanupError) { console.error(`La limpieza del proyecto ${manifest.composeProject} requiere atención: ${cleanupError.message}`); }
    if (mode === 'dev') await writeManifest({ ...current, status: 'failed', error: error.message }).catch(() => {});
    throw error;
  } finally {
    if (!success && mode === 'e2e') {
      console.error(`Se conservaron logs de diagnóstico bajo ${join(manifest.runDirectory, 'logs')}; se eliminaron datos y secretos del stack.`);
    }
  }
}

async function activeRuns(mode) {
  await mkdir(RUNS_ROOT, { recursive: true });
  const entries = await readdir(RUNS_ROOT, { withFileTypes: true });
  const runs = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const path = join(RUNS_ROOT, entry.name, 'manifest.json');
    try {
      const manifest = JSON.parse(await readFile(path, 'utf8'));
      validateRunManifest(manifest, ROOT);
      if (manifest.mode === mode && ['active', 'testing', 'cleanup-failed'].includes(manifest.status)) runs.push(manifest);
    } catch { /* Ignore directories without a valid managed manifest. */ }
  }
  return runs;
}

function optionValue(args, option) {
  const eq = args.find((value) => value.startsWith(`${option}=`));
  if (eq) return eq.slice(option.length + 1);
  const index = args.indexOf(option);
  return index >= 0 ? args[index + 1] : null;
}

async function devDown(args = []) {
  const requested = optionValue(args, '--run-id');
  const runs = await activeRuns('dev');
  const manifest = requested ? await readManifest(requested) : runs.length === 1 ? runs[0] : null;
  if (!manifest) {
    if (!runs.length) { console.log('No hay un entorno dev activo en este checkout.'); return; }
    throw new Error(`Hay ${runs.length} entornos dev activos. Indica --run-id (${runs.map((run) => run.runId).join(', ')}).`);
  }
  if (manifest.mode !== 'dev') throw new Error('El ID indicado no corresponde a un entorno dev.');
  await closeRun(manifest);
  console.log(`Entorno ${manifest.runId} detenido y limpiado.`);
}

async function portalDevelopmentE2e() {
  await ensureNodeRuntime();
  await ensureWorkspaceInstalled();
  await withTargetLock('e2e:dev', async () => {
    const { chromium } = await import('@playwright/test');
    if (!(await exists(chromium.executablePath())))
      throw new Error('Falta Chromium; ejecuta `npm exec --workspace @construk/auth-e2e -- playwright install chromium`.');
    for (const port of [8080, 4200]) {
      try {
        await ensurePortAvailable(port);
      } catch {
        throw new Error(`El puerto ${port} está ocupado y lo necesita el perfil de desarrollo del portal.`);
      }
    }
    await runNpm(
      ['run', '--workspace', '@construk/auth-e2e', 'test', '--', '--project=portal-development'],
      {
        env: {
          ...process.env,
          AUTH_MONO_E2E_PROFILE: 'portal-development',
          PORTAL_TEST_SERVER: 'true',
          PORTAL_TEST_DEV: 'true',
        },
      },
    );
  });
}

async function uiE2e() {
  await ensureNodeRuntime();
  await ensureWorkspaceInstalled();
  await withTargetLock('e2e:ui', async () => {
    const versions = await readVersions();
    if (versions.e2ePlaywright !== PLAYWRIGHT_VERSION) throw new Error('Playwright no coincide con el pin del monorepo.');
    const { chromium } = await import('@playwright/test');
    if (!(await exists(chromium.executablePath()))) throw new Error('Falta Chromium; ejecuta `npm exec --workspace @construk/auth-e2e -- playwright install chromium`.');
    try { await ensurePortAvailable(8187); }
    catch { throw new Error('El puerto 8187 está ocupado, lo necesita el emisor controlado de portal-admin.'); }
    await runNpm(['run', '--workspace', '@construk/portal-admin', 'build']);
    await runNpm(
      ['run', '--workspace', '@construk/auth-e2e', 'test', '--', '--project=ui-mock'],
      {
        env: {
          ...process.env,
          AUTH_MONO_E2E_PROFILE: 'ui-mock',
          PORTAL_TEST_SERVER: 'false',
          PORTAL_TEST_DEV: 'false',
          PORTAL_TEST_TOKEN_FORMAT: 'OPAQUE',
        },
      },
    );
  });
}

async function runPlatformScript(name, args = []) {
  const ps = join(ROOT, 'scripts', `${name}.ps1`);
  const sh = join(ROOT, 'scripts', `${name}.sh`);
  if (IS_WINDOWS && await exists(ps)) {
    const switches = args.map((arg) => arg.startsWith('--') ? `-${arg.slice(2).split('-').map((part) => part[0].toUpperCase() + part.slice(1)).join('')}` : arg);
    return run(WINDOWS_POWERSHELL, ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ps, ...switches]);
  }
  if (await exists(sh)) return run(IS_WINDOWS ? 'bash.exe' : 'bash', [sh, ...args]);
  throw new Error(`No existe una implementación compatible para ${name} en ${process.platform}.`);
}

async function verifyFull() {
  await withTargetLock('verify', async () => {
    const versions = await versionCheck();
    await ensureNodeRuntime();
    await ensureWorkspaceInstalled();
    const temp = await import('node:fs/promises').then(({ mkdtemp }) => mkdtemp(join(os.tmpdir(), 'auth-mono-verify-')));
    let succeeded = false;
    try {
      await runMaven(25, ['-f', 'apps/auth-server/pom.xml', '-Psecurity-audit', 'clean', 'verify', 'spotbugs:spotbugs']);
      await run(IS_WINDOWS ? 'python' : 'python3', ['scripts/check_static_analysis.py', 'apps/auth-server/target/spotbugsXml.xml']);
      await candidateSdkConsumer(join(temp, 'maven-repository'), versions);
      await runNpm(['run', '--workspace', '@construk/portal-admin', 'verify']);
      await runPlatformScript('verify_postgresql');
      await runPlatformScript('verify_browser', ['--passkeys']);
      await runPlatformScript('verify_cluster');
      await runPlatformScript('verify_oidc_interop');
      await runPlatformScript('verify_oidc_official');
      await createLocalImagesAndStack('e2e');
      await runPlatformScript('verify_security', IS_WINDOWS ? ['-Secrets'] : ['--dependencies', '--secrets', '--library']);
      succeeded = true;
    } finally {
      if (succeeded) await rm(temp, { recursive: true, force: true });
      else console.error(`Se conserva el repositorio Maven aislado para diagnóstico: ${temp}`);
    }
  });
}

function printHelp() {
  console.log(`Comandos raíz del monorepo (ejecuta desde la raíz o mediante scripts/monorepo.{ps1,sh}):
  doctor          Comprueba toolchains, Docker, Compose y puertos
  build           Construye servidor, SDK, consumidor y portal en secuencia
  verify:fast     Unitarias, tipos, lint y contratos
  dev             Construye y levanta un stack sintético aislado
  dev:down        Detiene solo un stack creado por esta herramienta
  e2e             Construye artefactos candidatos y ejecuta navegador contra el stack real
  e2e:dev         Ejecuta el portal contra el fixture y el proxy de desarrollo
  e2e:ui          Ejecuta el proyecto de navegador del portal con emisor controlado
  verify          Ejecuta los gates completos y suites especializadas
  version:check   Comprueba las versiones plataforma/SDK/Node/Playwright
`);
}

async function main(argv = process.argv.slice(2)) {
  const [command, ...args] = argv;
  try {
    switch (command) {
      case 'doctor': return await doctor();
      case 'version:check': await versionCheck(); return;
      case 'build': return await build();
      case 'verify:fast': return await verifyFast();
      case 'dev': return await withTargetLock('dev', () => createLocalImagesAndStack('dev'));
      case 'dev:down': return await devDown(args);
      case 'e2e': return await withTargetLock('e2e', () => createLocalImagesAndStack('e2e'));
      case 'e2e:dev': return await portalDevelopmentE2e();
      case 'e2e:ui': return await uiE2e();
      case 'verify': return await verifyFull();
      case 'logs': {
        const requested = optionValue(args, '--run-id');
        const runs = await activeRuns('dev');
        const manifest = requested ? await readManifest(requested) : runs.length === 1 ? runs[0] : null;
        if (!manifest) throw new Error('Indica --run-id para seleccionar un entorno activo.');
        return await stackLogs(manifest);
      }
      case 'stack': {
        const [action, ...stackArgs] = args;
        if (action === 'up') return await withTargetLock('dev', () => createLocalImagesAndStack('dev'));
        if (action === 'down') return await devDown(stackArgs);
        if (action === 'logs') return await main(['logs', ...stackArgs]);
        throw new Error('Uso heredado: scripts/stack.sh up|down|logs');
      }
      case undefined:
      case '--help':
      case '-h': printHelp(); return;
      default: throw new Error(`Comando desconocido: ${command}. Usa --help.`);
    }
  } catch (error) {
    console.error(`ERROR: ${error.message}`);
    process.exitCode = error.code && Number.isInteger(error.code) ? error.code : 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) await main();

export { main };
