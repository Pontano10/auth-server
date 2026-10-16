import { defineConfig, devices } from '@playwright/test';

const realServer = process.env['PORTAL_TEST_SERVER'] === 'true';
const tokenFormat = process.env['PORTAL_TEST_TOKEN_FORMAT'] ?? 'OPAQUE';
if (realServer && !['OPAQUE', 'JWT'].includes(tokenFormat))
  throw new Error('Invalid portal test token format');
const development = process.env['PORTAL_TEST_DEV'] === 'true';
export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 8_000 },
  reporter: [
    ['list'],
    [
      'json',
      {
        outputFile: `docs/audit/playwright-${development ? 'development' : realServer ? (tokenFormat === 'JWT' ? 'server-jwt' : 'server') : 'mock'}.json`,
      },
    ],
  ],
  use: {
    baseURL: development
      ? 'http://localhost:4200'
      : realServer
        ? 'http://127.0.0.1:8097'
        : 'http://127.0.0.1:8187',
    trace: 'off',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: realServer
        ? tokenFormat === 'JWT'
          ? 'auth-server-jwt-chromium'
          : 'auth-server-chromium'
        : 'oidc-chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: development
    ? [
        {
          command: 'node scripts/start-server-fixture.mjs 8080 http://localhost:4200',
          url: 'http://localhost:8080/auth-server/portal-admin/',
          reuseExistingServer: false,
          timeout: 120_000,
        },
        {
          command: 'node node_modules/@angular/cli/bin/ng.js serve --host 127.0.0.1 --port 4200',
          url: 'http://localhost:4200/auth-server/portal-admin/',
          reuseExistingServer: false,
          timeout: 120_000,
        },
      ]
    : {
        command: realServer
          ? 'node scripts/start-server-fixture.mjs'
          : 'node scripts/mock-oidc-server.mjs',
        url:
          (realServer ? 'http://127.0.0.1:8097' : 'http://127.0.0.1:8187') +
          '/auth-server/portal-admin/',
        reuseExistingServer: false,
        timeout: 120_000,
      },
});
