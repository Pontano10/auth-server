import { spawn } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const portalScripts = dirname(fileURLToPath(import.meta.url));
const repositoryRoot = resolve(portalScripts, '../../..');
const child = spawn(
  process.execPath,
  [resolve(repositoryRoot, 'scripts/monorepo.mjs'), 'e2e:dev'],
  {
    cwd: repositoryRoot,
    env: process.env,
    stdio: 'inherit',
    windowsHide: true,
  },
);
const stop = () => child.kill();
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
process.on('exit', stop);
child.on('exit', (code) => process.exit(code ?? 1));
