const { defineConfig, devices } = require("@playwright/test");
const port = Number(process.env.AUTH_E2E_PORT || 18881);
const passkeys = process.env.AUTH_E2E_PASSKEYS === "true";
const cluster = process.env.AUTH_E2E_CLUSTER === "true";
const origin =
  process.env.AUTH_E2E_ORIGIN ||
  `${passkeys ? "https://localhost" : "http://127.0.0.1"}:${port}`;
const issuer = `${origin}${process.env.AUTH_E2E_CONTEXT || "/auth-server"}`;
module.exports = defineConfig({
  testDir: "./tests",
  ...(passkeys
    ? { testMatch: "passkeys.spec.cjs" }
    : cluster
      ? { testMatch: "cluster*.spec.cjs" }
      : { testIgnore: ["passkeys.spec.cjs", "cluster*.spec.cjs"] }),
  fullyParallel: false,
  workers: 1,
  forbidOnly: true,
  retries: 0,
  timeout: 120000,
  globalTimeout: 600000,
  expect: { timeout: 10000 },
  outputDir: "../target/e2e/results",
  reporter: [
    ["list"],
    [
      "html",
      {
        outputFolder: cluster
          ? "../target/e2e/cluster-report"
          : "../target/e2e/report",
        open: "never",
      },
    ],
    [
      "junit",
      {
        outputFile: passkeys
          ? `../target/e2e/passkeys-${(process.env.AUTH_E2E_TOKEN_FORMAT || "OPAQUE").toLowerCase()}-junit.xml`
          : cluster
            ? "../target/e2e/cluster-junit.xml"
            : "../target/e2e/junit.xml",
      },
    ],
  ],
  use: {
    baseURL: issuer + "/",
    ignoreHTTPSErrors: passkeys || cluster,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    ...(process.env.AUTH_E2E_STORAGE_STATE
      ? { storageState: process.env.AUTH_E2E_STORAGE_STATE }
      : {}),
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  ...(cluster
    ? {}
    : {
        webServer: {
          command: "node start-server.cjs",
          wait: { stdout: /BROWSER_E2E_READY https?:\/\/(127\.0\.0\.1|localhost):/ },
          // The fixture server needs ~75 s on an idle machine (Hibernate bootstrap, Argon2 hashes, key
          // generation) and more while the other Verify jobs share the runner.
          timeout: 240000,
          reuseExistingServer: false,
          env: { AUTH_E2E_PORT: String(port) },
          stdout: "pipe",
          stderr: "pipe",
        },
      }),
});
