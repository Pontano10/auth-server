const { defineConfig, devices } = require("@playwright/test");
const port = Number(process.env.AUTH_E2E_PORT || 18881);
const issuer = `http://127.0.0.1:${port}${process.env.AUTH_E2E_CONTEXT || "/auth-server"}`;
module.exports = defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  workers: 1,
  forbidOnly: true,
  retries: 0,
  timeout: 120000,
  globalTimeout: 300000,
  expect: { timeout: 10000 },
  outputDir: "../target/e2e/results",
  reporter: [
    ["list"],
    ["html", { outputFolder: "../target/e2e/report", open: "never" }],
    ["junit", { outputFile: "../target/e2e/junit.xml" }],
  ],
  use: {
    baseURL: issuer + "/",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "node start-server.cjs",
    wait: { stdout: /BROWSER_E2E_READY http:\/\/127\.0\.0\.1:/ },
    timeout: 120000,
    reuseExistingServer: false,
    env: { AUTH_E2E_PORT: String(port) },
    stdout: "pipe",
    stderr: "pipe",
  },
});
