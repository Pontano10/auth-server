import { defineConfig, devices } from '@playwright/test';

// The stack (scripts/stack.sh up) must be running; the browser always reaches it as
// The same origin is passed to the seed, issuer and gateway for each isolated run.
const origin = process.env['E2E_ORIGIN'] ?? 'http://localhost:8080';
export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  retries: process.env['CI'] ? 1 : 0,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: [
    ['list'],
    ['html', { open: 'never' }],
    ['junit', { outputFile: 'test-results/junit.xml' }],
  ],
  use: {
    baseURL: origin,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
