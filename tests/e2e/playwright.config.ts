import { defineConfig, devices } from '@playwright/test';
import { existsSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

function findMonorepoRoot(startDirectory: string): string {
  let candidate = resolve(startDirectory);
  while (true) {
    if (
      existsSync(resolve(candidate, '.node-version')) &&
      existsSync(resolve(candidate, 'apps/auth-server/pom.xml')) &&
      existsSync(resolve(candidate, 'libs/auth-rs-lib/pom.xml'))
    )
      return candidate;
    const parent = dirname(candidate);
    if (parent === candidate) throw new Error('Could not locate the auth-server monorepo root');
    candidate = parent;
  }
}

const repositoryRoot = findMonorepoRoot(process.cwd());
const portalRoot = resolve(repositoryRoot, 'apps/portal-admin');
const authServerFixture = resolve(repositoryRoot, 'tests/e2e/fixtures/auth-server');
const profile = process.env['AUTH_MONO_E2E_PROFILE'] ?? 'ui-mock';
const profiles = new Set([
  'ui-mock',
  'portal-development',
  'browser-fixture',
  'platform-opaque',
  'platform-jwt',
  'email-smtp',
  'platform-tls',
  'passkeys',
]);
if (!profiles.has(profile)) throw new Error(`Unknown AUTH_MONO_E2E_PROFILE: ${profile}`);

const port = Number(process.env['AUTH_E2E_PORT'] ?? '18881');
const clusterSpec = process.env['AUTH_E2E_CLUSTER_SPEC'];
const clusterSpecs = new Set([
  'cluster.spec.cjs',
  'cluster-database-outage.spec.cjs',
  'cluster-recovery.spec.cjs',
]);
if (clusterSpec && !clusterSpecs.has(clusterSpec)) {
  throw new Error(`Unknown AUTH_E2E_CLUSTER_SPEC: ${clusterSpec}`);
}
const fixtureOrigin =
  process.env['AUTH_E2E_ORIGIN'] ??
  `${profile === 'passkeys' ? 'https://localhost' : 'http://127.0.0.1'}:${port}`;
const platformOrigin = process.env['E2E_ORIGIN'] ?? 'http://localhost:8080';
const tlsOrigin = process.env['AUTH_E2E_ORIGIN'] ?? `https://localhost:${port}`;
const reportsDirectory = resolve(repositoryRoot, '.tmp/e2e/reports');
const reportName =
  profile === 'passkeys'
    ? `passkeys-${(process.env['AUTH_E2E_TOKEN_FORMAT'] ?? 'OPAQUE').toLowerCase()}`
    : profile === 'platform-tls' && clusterSpec
      ? `platform-tls-${clusterSpec.replace(/\.spec\.cjs$/, '')}`
      : profile;
const resultsDirectory = resolve(repositoryRoot, '.tmp/e2e/results', reportName);
mkdirSync(reportsDirectory, { recursive: true });
mkdirSync(resultsDirectory, { recursive: true });

const webServer =
  profile === 'ui-mock'
    ? {
        command: 'node scripts/mock-oidc-server.mjs',
        cwd: portalRoot,
        url: 'http://127.0.0.1:8187/auth-server/portal-admin/',
        reuseExistingServer: false,
        timeout: 120_000,
      }
    : profile === 'portal-development'
      ? [
          {
            command: 'node scripts/start-server-fixture.mjs 8080 http://localhost:4200',
            cwd: portalRoot,
            url: 'http://localhost:8080/auth-server/portal-admin/',
            reuseExistingServer: false,
            timeout: 120_000,
            env: { PORTAL_TEST_SERVER: 'true', PORTAL_TEST_DEV: 'true' },
          },
          {
            command: 'node ../../node_modules/@angular/cli/bin/ng.js serve --host 127.0.0.1 --port 4200',
            cwd: portalRoot,
            url: 'http://localhost:4200/auth-server/portal-admin/',
            reuseExistingServer: false,
            timeout: 120_000,
          },
        ]
      : ['browser-fixture', 'passkeys'].includes(profile)
        ? {
            command: 'node start-server.cjs',
            cwd: authServerFixture,
            wait: { stdout: /BROWSER_E2E_READY https?:\/\/(127\.0\.0\.1|localhost):/ },
            reuseExistingServer: false,
            timeout: 600_000,
            env: {
              AUTH_E2E_PORT: String(port),
              AUTH_E2E_PASSKEYS: profile === 'passkeys' ? 'true' : 'false',
            },
            stdout: 'pipe' as const,
            stderr: 'pipe' as const,
          }
        : undefined;

const portalSpecs = ['**/portal/auth.spec.ts'];
const platformSpecs = ['**/platform/*.spec.ts', ...portalSpecs];

export default defineConfig({
  testDir: './specs',
  fullyParallel: false,
  workers: 1,
  forbidOnly: true,
  retries: 0,
  timeout: 120_000,
  globalTimeout: 900_000,
  expect: { timeout: 10_000 },
  outputDir: resultsDirectory,
  reporter: [
    ['list'],
    ['json', { outputFile: resolve(reportsDirectory, `${reportName}.json`) }],
    ['junit', { outputFile: resolve(reportsDirectory, `${reportName}-junit.xml`) }],
    ['html', { outputFolder: resolve(reportsDirectory, `${reportName}-html`), open: 'never' }],
  ],
  use: {
    // The hosted pages follow the browser language; the suite asserts the Spanish texts.
    locale: 'es-ES',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: 'ui-mock',
      testMatch: portalSpecs,
      use: { ...devices['Desktop Chrome'], baseURL: 'http://127.0.0.1:8187' },
    },
    {
      name: 'portal-development',
      testMatch: portalSpecs,
      use: { ...devices['Desktop Chrome'], baseURL: 'http://localhost:4200' },
    },
    {
      name: 'browser-fixture',
      testMatch: ['**/browser-fixture/*.spec.cjs'],
      use: {
        ...devices['Desktop Chrome'],
        baseURL: `${fixtureOrigin}/auth-server/`,
      },
    },
    {
      name: 'platform-opaque',
      testMatch: platformSpecs,
      use: {
        ...devices['Desktop Chrome'],
        baseURL: platformOrigin,
        ignoreHTTPSErrors: true,
      },
    },
    {
      name: 'platform-jwt',
      testMatch: platformSpecs,
      use: {
        ...devices['Desktop Chrome'],
        baseURL: platformOrigin,
        ignoreHTTPSErrors: true,
      },
    },
    {
      name: 'email-smtp',
      testMatch: ['**/email-smtp/*.spec.ts'],
      use: {
        ...devices['Desktop Chrome'],
        baseURL: platformOrigin,
        ignoreHTTPSErrors: true,
        trace: 'off',
        screenshot: 'off',
      },
    },
    {
      name: 'platform-tls',
      testMatch: clusterSpec ? [`**/platform-tls/${clusterSpec}`] : ['**/platform-tls/*.spec.cjs'],
      use: {
        ...devices['Desktop Chrome'],
        baseURL: `${tlsOrigin}/auth-server/`,
        ignoreHTTPSErrors: true,
        ...(process.env['AUTH_E2E_STORAGE_STATE']
          ? { storageState: process.env['AUTH_E2E_STORAGE_STATE'] }
          : {}),
      },
    },
    {
      name: 'passkeys',
      testMatch: ['**/passkeys/*.spec.cjs'],
      use: {
        ...devices['Desktop Chrome'],
        baseURL: `${fixtureOrigin}/auth-server/`,
        ignoreHTTPSErrors: true,
      },
    },
  ],
  ...(webServer ? { webServer } : {}),
});
