import { spawn, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { delimiter, resolve } from 'node:path';

const server = resolve(process.env.AUTH_SERVER_PROJECT ?? '../auth-server');
const port = process.argv[2] ?? '8097';
const frontendOrigin = process.argv[3];
const build =
  process.platform === 'win32'
    ? spawnSync(
        process.env.ComSpec ?? 'cmd.exe',
        [
          '/d',
          '/s',
          '/c',
          'mvnw.cmd -DskipTests test-compile dependency:build-classpath -Dmdep.includeScope=test -Dmdep.outputFile=.tmp/portal-e2e-classpath.txt',
        ],
        { cwd: server, stdio: 'inherit' },
      )
    : spawnSync(
        './mvnw',
        [
          '-DskipTests',
          'test-compile',
          'dependency:build-classpath',
          '-Dmdep.includeScope=test',
          '-Dmdep.outputFile=.tmp/portal-e2e-classpath.txt',
        ],
        { cwd: server, stdio: 'inherit' },
      );
if (build.status !== 0) process.exit(build.status ?? 1);
const dependencies = readFileSync(resolve(server, '.tmp/portal-e2e-classpath.txt'), 'utf8').trim();
const classpath = [
  resolve(server, 'target/test-classes'),
  resolve(server, 'target/classes'),
  dependencies,
].join(delimiter);
const mockitoAgent = dependencies
  .split(delimiter)
  .find((path) => /[/\\]mockito-core-[^/\\]+\.jar$/.test(path));
if (!mockitoAgent) throw new Error('No se ha encontrado el agente de Mockito de las pruebas.');
const child = spawn(
  'java',
  [
    `-javaagent:${mockitoAgent}`,
    '-cp',
    classpath,
    'es.construk.authserver.PortalE2eServer',
    port,
    resolve('dist/portal-admin/browser'),
    ...(frontendOrigin ? [frontendOrigin] : []),
  ],
  { cwd: server, stdio: 'inherit', windowsHide: true },
);
const stop = () => {
  child.kill();
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
process.on('exit', stop);
child.on('exit', (code) => process.exit(code ?? 1));
