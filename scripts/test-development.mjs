import { spawn } from 'node:child_process';
import { resolve } from 'node:path';

const child = spawn(process.execPath, [resolve('node_modules/@playwright/test/cli.js'), 'test'], {
  env: { ...process.env, PORTAL_TEST_SERVER: 'true', PORTAL_TEST_DEV: 'true' },
  stdio: 'inherit',
  windowsHide: true,
});
const stop = () => child.kill();
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
process.on('exit', stop);
child.on('exit', (code) => process.exit(code ?? 1));
