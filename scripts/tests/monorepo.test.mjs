import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createConnection, createServer } from 'node:net';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import {
  EXPECTED_NODE,
  EXPECTED_NPM,
  PLAYWRIGHT_VERSION,
  RUN_MARKER,
  dockerServerVersion,
  dockerHostAddress,
  dockerHostBindAddress,
  makeComposeProject,
  makeRunId,
  missingLinuxX64Optionals,
  parseJavaMajor,
  parseVersion,
  quoteCmdArgument,
  readDirectPomVersion,
  readProperty,
  sanitizeDiagnosticLogs,
  staleStackProjects,
  startTcpForwarder,
  supportsNode,
  validateRunManifest,
} from '../monorepo-core.mjs';

test('runtime contract is pinned', () => {
  assert.equal(EXPECTED_NODE, '26.14.0');
  assert.equal(EXPECTED_NPM, '11.21.3');
  assert.equal(PLAYWRIGHT_VERSION, '1.65.1');
  assert.equal(supportsNode('v26.14.0'), true);
  assert.equal(supportsNode('26.99.8'), true);
  assert.equal(supportsNode('26.13.9'), false);
  assert.equal(supportsNode('24.21.0'), false);
  assert.equal(supportsNode('27.0.0'), false);
  assert.equal(supportsNode('not-a-version'), false);
});

test('workspace lock retains native optional packages for Windows and Linux x64', () => {
  const lock = JSON.parse(readFileSync(new URL('../../package-lock.json', import.meta.url), 'utf8'));
  assert.deepEqual(missingLinuxX64Optionals(lock), []);
  assert.equal(lock.packages['node_modules/@esbuild/linux-x64'].version, '0.28.2');
  assert.ok(lock.packages['node_modules/@esbuild/win32-x64']);
  assert.ok(lock.packages['node_modules/@parcel/watcher-win32-x64']);
});

test('linux native optional lock check detects missing and mismatched binaries', () => {
  const lock = {
    packages: {
      'node_modules/tool': { optionalDependencies: { '@scope/tool-linux-x64-gnu': '1.0.0' } },
      'node_modules/@scope/tool-linux-x64-gnu': { version: '1.0.1', optional: true, os: ['linux'], cpu: ['x64'] },
    },
  };
  assert.deepEqual(missingLinuxX64Optionals(lock), ['node_modules/tool -> @scope/tool-linux-x64-gnu@1.0.0']);
});

test('java output parser accepts common vendor formats', () => {
  assert.equal(parseJavaMajor('openjdk version "25.0.1" 2026-04-21'), 25);
  assert.equal(parseJavaMajor('java version "21.0.2" 2024-01-16 LTS'), 21);
  assert.equal(parseJavaMajor('openjdk 21.0.2 2024-01-16'), 21);
  assert.equal(parseJavaMajor('not java'), null);
});

test('Docker doctor requires an actual server version, not only a zero exit code', () => {
  assert.equal(dockerServerVersion({ code: 0, stdout: '28.0.1\n' }), '28.0.1');
  assert.equal(dockerServerVersion({ code: 0, stdout: '' }), null);
  assert.equal(dockerServerVersion({ code: 1, stdout: '28.0.1' }), null);
});

test('published test endpoints follow a remote Docker daemon host safely', () => {
  assert.equal(dockerHostAddress(undefined), '127.0.0.1');
  assert.equal(dockerHostAddress('unix:///var/run/docker.sock'), '127.0.0.1');
  assert.equal(dockerHostAddress('tcp://docker:2375'), 'docker');
  assert.equal(dockerHostAddress('tcp://192.0.2.15:2375'), '192.0.2.15');
  assert.equal(dockerHostAddress('tcp://[::1]:2375'), '[::1]');
  assert.equal(dockerHostBindAddress(undefined), '127.0.0.1');
  assert.equal(dockerHostBindAddress('tcp://localhost:2375'), '127.0.0.1');
  assert.equal(dockerHostBindAddress('tcp://docker:2375'), '0.0.0.0');
  assert.equal(dockerHostBindAddress('tcp://docker:2375', '192.0.2.3'), '192.0.2.3');
  assert.throws(() => dockerHostAddress('tcp://:2375'));
});

test('Mailpit publishes its runner API on a dedicated network and keeps SMTP isolated', () => {
  const compose = readFileSync(new URL('../../deploy/test/compose.yml', import.meta.url), 'utf8');
  assert.match(compose, /networks:\s*\[mailpit-api, mailpit\]/);
  assert.match(compose, /auth-server:[\s\S]*?networks:\s*\[default, mailpit\]/);
  assert.match(compose, /mailpit:\s*\n\s+internal:\s+true/);
  assert.match(compose, /mailpit-api:\s*\n\s+internal:\s+false/);
  assert.match(compose, /MAILPIT_API_PORT[^\n]*:8025/);
});

test('temporary TCP port forwarder relays data and releases its loopback listener', async () => {
  const target = createServer((socket) => socket.on('data', (data) => socket.write(data)));
  await new Promise((resolve, reject) => {
    target.once('error', reject);
    target.listen(0, '127.0.0.1', resolve);
  });
  const targetAddress = target.address();
  const forwarder = await startTcpForwarder({
    listenAddress: '127.0.0.1',
    listenPort: 0,
    targetHost: '127.0.0.1',
    targetPort: targetAddress.port,
  });
  try {
    const response = await new Promise((resolve, reject) => {
      const client = createConnection(forwarder.address);
      client.once('connect', () => client.write('loopback-probe'));
      client.once('data', (data) => { resolve(data.toString()); client.end(); });
      client.once('error', reject);
    });
    assert.equal(response, 'loopback-probe');
  } finally {
    await forwarder.close();
    await new Promise((resolve, reject) => target.close((error) => error ? reject(error) : resolve()));
  }
});

test('diagnostic logs redact credentials, one-time codes, and bearer tokens', () => {
  const source = [
    'Authorization: Bearer super-secret-access-token',
    'Set-Cookie: session=private-session-value',
    'GET /callback?code=one-time-code&token=private-token&state=csrf-state',
    'refresh_token="refresh-secret" client_secret=client-secret verificationToken=mail-link-token',
    'Authorization: Basic dXNlcjpwYXNzd29yZA==',
  ].join('\n');
  const sanitized = sanitizeDiagnosticLogs(source);
  for (const secret of [
    'super-secret-access-token',
    'private-session-value',
    'one-time-code',
    'csrf-state',
    'private-token',
    'mail-link-token',
    'refresh-secret',
    'client-secret',
    'dXNlcjpwYXNzd29yZA==',
  ]) assert.equal(sanitized.includes(secret), false);
  assert.match(sanitized, /\[REDACTED\]/);
});

test('Maven version parsing ignores inherited parent version', () => {
  const pom = '<project><parent><version>4.1.1</version></parent><version>0.1.0-SNAPSHOT</version></project>';
  assert.equal(readDirectPomVersion(pom), '0.1.0-SNAPSHOT');
  assert.equal(readProperty('<properties><revision>0.2.1-SNAPSHOT</revision></properties>', 'revision'), '0.2.1-SNAPSHOT');
});

test('each stack run receives a unique and valid compose project name', () => {
  const runId = makeRunId(new Date('2026-10-24T10:11:12.345Z'), 'ab12cd34');
  assert.equal(runId, '20261024101112-ab12cd34');
  assert.equal(makeComposeProject(runId), 'auth-mono-20261024101112-ab12cd34');
  assert.throws(() => makeComposeProject('../outside'));
});

test('run manifest binds cleanup, images and distinct gateway/Mailpit ports to this execution', () => {
  const root = resolve('test-auth-repository');
  const runId = '20261024101112-ab12cd34';
  const runDirectory = resolve(root, '.tmp', 'monorepo', 'runs', runId);
  const manifest = {
    managedBy: RUN_MARKER,
    repositoryRoot: root,
    runId,
    composeProject: makeComposeProject(runId),
    runDirectory,
    workDirectory: join(runDirectory, 'work'),
    port: 49152,
    portLock: resolve(root, '.tmp', 'monorepo', 'ports', '49152.json'),
    mailpitApiPort: 49153,
    mailpitApiPortLock: resolve(root, '.tmp', 'monorepo', 'ports', '49153.json'),
    serverImage: `ghcr.io/construk/auth-server:local-${runId}`,
    portalImage: `ghcr.io/construk/portal-admin:local-${runId}`,
    resourceImage: `auth-e2e/demo-resource-server:local-${runId}`,
  };

  assert.equal(validateRunManifest(manifest, root), true);
  assert.throws(() => validateRunManifest({ ...manifest, serverImage: 'unrelated:latest' }, root), /servidor no pertenece/);
  assert.throws(() => validateRunManifest({ ...manifest, portalImage: 'unrelated:latest' }, root), /portal no pertenece/);
  assert.throws(() => validateRunManifest({ ...manifest, resourceImage: 'unrelated:latest' }, root), /consumidor no pertenece/);
  assert.throws(() => validateRunManifest({ ...manifest, portLock: resolve(root, 'important.json') }, root), /reserva del puerto/);
  assert.throws(() => validateRunManifest({ ...manifest, mailpitApiPort: manifest.port }, root), /API de Mailpit/);
  assert.throws(() => validateRunManifest({ ...manifest, mailpitApiPortLock: resolve(root, 'outside.json') }, root), /puerto de Mailpit/);
  assert.throws(() => validateRunManifest({ ...manifest, workDirectory: resolve(root, 'outside') }, root), /sale del entorno/);
});

test('Windows command quoting preserves arguments with spaces and shell characters', () => {
  assert.equal(quoteCmdArgument('verify'), 'verify');
  assert.equal(quoteCmdArgument('C:\\Program Files\\Java'), '"C:\\Program Files\\Java"');
  assert.match(quoteCmdArgument('a&b'), /^".*"$/);
});

test('solo se consideran abandonados los stacks propios de más de tres horas', () => {
  const now = new Date('2026-11-10T12:00:00Z');
  const projects = [
    'auth-mono-20261110101112-ab12cd34', // 2 h: en uso
    'auth-mono-20261110080000-ab12cd34', // 4 h: abandonado
    'auth-mono-20261108070209-36db31ea', // abandonado
    'auth-mono-20261108070209-36db31ea', // duplicado
    'gestion',
    'auth-mono-build-xyz',
    'auth-audit-20261101000000-aaaa',
  ];
  assert.deepEqual(staleStackProjects(projects, now), [
    'auth-mono-20261110080000-ab12cd34',
    'auth-mono-20261108070209-36db31ea',
  ]);
  assert.deepEqual(staleStackProjects([], now), []);
});
