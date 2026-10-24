import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  EXPECTED_NODE,
  EXPECTED_NPM,
  PLAYWRIGHT_VERSION,
  dockerServerVersion,
  makeComposeProject,
  makeRunId,
  parseJavaMajor,
  parseVersion,
  quoteCmdArgument,
  readDirectPomVersion,
  readProperty,
  sanitizeDiagnosticLogs,
  supportsNode,
} from '../monorepo-core.mjs';

test('runtime contract is pinned', () => {
  assert.equal(EXPECTED_NODE, '24.21.0');
  assert.equal(EXPECTED_NPM, '11.19.0');
  assert.equal(PLAYWRIGHT_VERSION, '1.64.1');
  assert.equal(supportsNode('v24.21.0'), true);
  assert.equal(supportsNode('24.99.8'), true);
  assert.equal(supportsNode('24.20.9'), false);
  assert.equal(supportsNode('25.0.0'), false);
  assert.equal(supportsNode('not-a-version'), false);
});

test('workspace lock retains native optional packages for Windows and Linux x64', () => {
  const lock = JSON.parse(readFileSync(new URL('../../package-lock.json', import.meta.url), 'utf8'));
  const esbuild = lock.packages['node_modules/esbuild'];
  const linuxEsbuild = lock.packages['node_modules/@esbuild/linux-x64'];
  assert.equal(linuxEsbuild.version, esbuild.optionalDependencies['@esbuild/linux-x64']);
  assert.deepEqual(linuxEsbuild.os, ['linux']);
  assert.deepEqual(linuxEsbuild.cpu, ['x64']);
  assert.equal(linuxEsbuild.optional, true);
  const watcher = lock.packages['node_modules/@parcel/watcher'];
  const linuxWatcher = lock.packages['node_modules/@parcel/watcher-linux-x64-glibc'];
  assert.equal(linuxWatcher.version, watcher.optionalDependencies['@parcel/watcher-linux-x64-glibc']);
  assert.deepEqual(linuxWatcher.os, ['linux']);
  assert.deepEqual(linuxWatcher.cpu, ['x64']);
  assert.deepEqual(linuxWatcher.libc, ['glibc']);
  assert.equal(linuxWatcher.optional, true);
  assert.ok(lock.packages['node_modules/@esbuild/win32-x64']);
  assert.ok(lock.packages['node_modules/@parcel/watcher-win32-x64']);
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

test('diagnostic logs redact credentials, one-time codes, and bearer tokens', () => {
  const source = [
    'Authorization: Bearer super-secret-access-token',
    'Set-Cookie: session=private-session-value',
    'GET /callback?code=one-time-code&state=csrf-state',
    'refresh_token="refresh-secret" client_secret=client-secret',
    'Authorization: Basic dXNlcjpwYXNzd29yZA==',
  ].join('\n');
  const sanitized = sanitizeDiagnosticLogs(source);
  for (const secret of [
    'super-secret-access-token',
    'private-session-value',
    'one-time-code',
    'csrf-state',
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

test('Windows command quoting preserves arguments with spaces and shell characters', () => {
  assert.equal(quoteCmdArgument('verify'), 'verify');
  assert.equal(quoteCmdArgument('C:\\Program Files\\Java'), '"C:\\Program Files\\Java"');
  assert.match(quoteCmdArgument('a&b'), /^".*"$/);
});
