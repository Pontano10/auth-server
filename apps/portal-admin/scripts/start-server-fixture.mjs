import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync } from 'node:fs';
import { delimiter, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const portalScripts = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(portalScripts, '../../..');
const server = resolve(
  process.env.AUTH_SERVER_PROJECT ?? resolve(repositoryRoot, 'apps/auth-server'),
);
const mavenWrapper = resolve(repositoryRoot, process.platform === 'win32' ? 'mvnw.cmd' : 'mvnw');
const mavenArguments = [
  '-DskipTests',
  'test-compile',
  'dependency:build-classpath',
  '-Dmdep.includeScope=test',
  '-Dmdep.outputFile=.tmp/portal-e2e-classpath.txt',
];
const javaHome = process.env.AUTH_MONO_JAVA25_HOME ?? process.env.JAVA_HOME;
const javaExecutable = javaHome
  ? resolve(javaHome, 'bin', process.platform === 'win32' ? 'java.exe' : 'java')
  : 'java';
const javaEnvironment = javaHome ? { ...process.env, JAVA_HOME: javaHome } : process.env;
mkdirSync(resolve(server, '.tmp'), { recursive: true });
const port = process.argv[2] ?? '8097';
const frontendOrigin = process.argv[3];
const build =
  process.platform === 'win32'
    ? spawnSync(
        process.env.ComSpec ?? 'cmd.exe',
        ['/d', '/s', '/c', `"${mavenWrapper}" ${mavenArguments.join(' ')}`],
        { cwd: server, stdio: 'inherit', env: javaEnvironment, windowsVerbatimArguments: true },
      )
    : spawnSync(mavenWrapper, mavenArguments, {
        cwd: server,
        stdio: 'inherit',
        env: javaEnvironment,
      });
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
  javaExecutable,
  [
    `-javaagent:${mockitoAgent}`,
    '-cp',
    classpath,
    'es.construk.authserver.PortalE2eServer',
    port,
    resolve(repositoryRoot, 'apps/portal-admin/dist/portal-admin/browser'),
    ...(frontendOrigin ? [frontendOrigin] : []),
  ],
  { cwd: server, stdio: 'inherit', env: javaEnvironment, windowsHide: true },
);
const stop = () => {
  child.kill();
};
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
process.on('exit', stop);
child.on('exit', (code) => process.exit(code ?? 1));
