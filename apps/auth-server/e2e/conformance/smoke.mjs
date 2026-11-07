// Lab acceptance only. These checks do not execute the OpenID Foundation suite.
import { chromium } from "@playwright/test";
import * as oauth from "oauth4webapi";
import { createHash, X509Certificate } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createServer } from "node:https";

const directory = path.resolve(process.argv[2]);
const lab = JSON.parse(fs.readFileSync(path.join(directory, "lab.private.json"), "utf8"));
const issuer = new URL(lab.issuer);
if (issuer.protocol !== "https:" || issuer.hostname !== "127.0.0.1")
  throw new Error("Expected loopback HTTPS lab");
const checks = [];
let activeCheck = "initialization";
let activeStep = "initialization";
function verify(condition, name) {
  if (!condition) throw new Error(name);
}
async function check(name, fn) {
  activeCheck = name;
  await fn();
  checks.push({ name, passed: true });
}
const options = {
  [oauth.customFetch]: async (url, init) => {
    verify(new URL(url).origin === issuer.origin, "Unexpected provider origin");
    return fetch(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(10000) });
  },
};
const certificate = new X509Certificate(fs.readFileSync(path.join(directory, "server.crt")));
const spki = createHash("sha256")
  .update(certificate.publicKey.export({ type: "spki", format: "der" }))
  .digest("base64");
let browser;
let page;
let callbackServer;
let metadata;
const observations = [];
const navigation = [];
try {
  await check("HTTPS discovery with explicit certificate trust", async () => {
    metadata = await oauth.processDiscoveryResponse(
      issuer, await oauth.discoveryRequest(issuer, options),
    );
    verify(metadata.issuer === lab.issuer, "Issuer mismatch");
    verify(JSON.stringify(metadata.response_types_supported) === '["code"]', "Unexpected response types");
    verify(metadata.id_token_signing_alg_values_supported.includes("RS256"), "RS256 missing");
  });
  browser = await chromium.launch({ args: ["--ignore-certificate-errors-spki-list=" + spki] });
  const context = await browser.newContext({ locale: "es-ES" });
  // A real loopback listener receives redirects, including redirects after POST.
  // It is a smoke-test stand-in, not an implementation of the official suite.
  const suite = new URL(lab.suite_base_url);
  verify(["localhost", "127.0.0.1"].includes(suite.hostname) && Number(suite.port) >= 1024,
    "Smoke requires a local unprivileged callback listener");
  callbackServer = createServer({ pfx: fs.readFileSync(path.join(directory, "server.p12")),
    passphrase: lab.keystore_password }, (request, response) => {
    const target = new URL(request.url, suite);
    response.writeHead(target.pathname === new URL(lab.callback).pathname ? 200 : 404,
      { "Content-Type": "text/html", "Cache-Control": "no-store" });
    response.end("<!doctype html><title>Lab callback</title>");
  });
  await new Promise((resolve, reject) => {
    callbackServer.once("error", reject);
    callbackServer.listen(Number(suite.port), "127.0.0.1", resolve);
  });
  page = await context.newPage();
  page.setDefaultTimeout(10000);
  page.on("response", response => {
    if (response.request().isNavigationRequest()) navigation.push({
      method: response.request().method(), status: response.status(),
      path: new URL(response.url()).pathname,
    });
  });
  await page.exposeFunction("recordLabCspViolation", (directive, blocked) => {
    navigation.push({ csp: directive, blocked_origin: new URL(blocked).origin });
  });
  await page.addInitScript(() => document.addEventListener("securitypolicyviolation", event => {
    if (event.blockedURI.startsWith("https://"))
      window.recordLabCspViolation(event.violatedDirective, event.blockedURI);
  }));
  for (const [index, definition] of lab.clients.entries()) {
    await check("Authorization, consent and independent ID-token validation: " + definition.method + " #" + index, async () => {
      const rp = { client_id: definition.client_id, id_token_signed_response_alg: "RS256" };
      const state = oauth.generateRandomState();
      const nonce = index === 1 ? undefined : oauth.generateRandomNonce();
      const verifier = definition.require_pkce ? oauth.generateRandomCodeVerifier() : oauth.nopkce;
      const request = new URL(metadata.authorization_endpoint);
      request.search = new URLSearchParams({ response_type: "code", client_id: rp.client_id,
        redirect_uri: lab.callback, scope: "openid profile email offline_access", state, prompt: "consent",
        display: "page", ui_locales: "es en", claims_locales: "es", acr_values: "urn:lab:unspecified" });
      if (nonce) request.searchParams.set("nonce", nonce);
      if (verifier !== oauth.nopkce) {
        request.searchParams.set("code_challenge", await oauth.calculatePKCECodeChallenge(verifier));
        request.searchParams.set("code_challenge_method", "S256");
      }
      activeStep = "authorization navigation";
      await page.goto(request.href);
      if (index === 0) {
        activeStep = "login form";
        await page.locator("#username").fill(lab.username);
        await page.locator("#password").fill(lab.password);
        await page.locator("#submitBtn").click();
      }
      activeStep = "consent form";
      await page.locator("#scopes h3").filter({ hasText: "offline_access" }).waitFor();
      await page.getByRole("button", { name: "Aceptar", exact: true }).click();
      activeStep = "callback";
      await page.waitForURL(url => url.origin + url.pathname === lab.callback && url.searchParams.has("code"));
      const parameters = oauth.validateAuthResponse(metadata, rp, new URL(page.url()), state);
      const authenticate = definition.method === "none" ? oauth.None()
        : definition.method === "client_secret_post" ? oauth.ClientSecretPost(definition.client_secret)
          : oauth.ClientSecretBasic(definition.client_secret);
      activeStep = "token exchange";
      const response = await oauth.authorizationCodeGrantRequest(
        metadata, rp, authenticate, parameters, lab.callback, verifier, options,
      );
      activeStep = "ID token claims";
      const tokens = await oauth.processAuthorizationCodeResponse(metadata, rp, response,
        { expectedNonce: nonce ?? oauth.expectNoNonce, requireIdToken: true });
      activeStep = "ID token signature";
      await oauth.validateApplicationLevelSignature(metadata, response, options);
      const identity = oauth.getValidatedIdTokenClaims(tokens);
      verify(identity && typeof identity.sub === "string", "Missing subject");
      verify(typeof identity.auth_time === "number", "Missing auth_time");
      verify(tokens.access_token.includes(".") === (lab.access_token_format === "JWT"), "Token format mismatch");
      verify(Boolean(tokens.refresh_token), "Missing refresh token");
      observations.push({ rp, definition, tokens, subject: identity.sub });
    });
  }
  await check("Secure and HttpOnly session cookie over HTTPS", async () => {
    const cookies = await context.cookies(lab.issuer);
    verify(cookies.some(c => c.name === "JSESSIONID" && c.secure && c.httpOnly), "Session cookie flags");
  });
  const { tokens, subject } = observations[0];
  for (const method of ["GET", "POST"]) {
    await check("UserInfo bearer header " + method, async () => {
      const response = await options[oauth.customFetch](metadata.userinfo_endpoint,
        { method, headers: { Authorization: "Bearer " + tokens.access_token } });
      verify(response.status === 200, "UserInfo header failed");
      const user = await response.json();
      verify(user.sub === subject && user.email_verified === false, "UserInfo subject or verification");
    });
  }
  await check("Optional UserInfo body transport remains rejected", async () => {
    const response = await options[oauth.customFetch](metadata.userinfo_endpoint, { method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ access_token: tokens.access_token }) });
    verify(response.status === 401, "Unexpected body transport behavior");
  });
  await check("Public client cannot omit PKCE", async () => {
    const request = new URL(metadata.authorization_endpoint);
    request.search = new URLSearchParams({ response_type: "code", client_id: lab.clients[3].client_id,
      redirect_uri: lab.callback, scope: "openid", state: "negative-pkce" });
    await page.goto(request.href);
    await page.waitForURL(url => url.origin + url.pathname === lab.callback && url.searchParams.has("error"));
    verify(!new URL(page.url()).searchParams.has("code"), "Code issued without PKCE");
  });
  await context.close();
  fs.writeFileSync(path.join(directory, "smoke-results.json"), JSON.stringify({
    status: "passed", official_suite: "not_run", certification: "not_requested",
    issuer: lab.issuer, access_token_format: lab.access_token_format,
    validator: "oauth4webapi@3.8.8", checks,
    notes: ["UserInfo body transport is optional and rejected; upstream can emit a warning.",
      "Only the lab certificate SPKI is excepted in Chromium; HTTP requests verify TLS with the generated certificate.",
      "A loopback HTTPS listener receives callbacks; no hosted suite was contacted."],
  }, null, 2) + "\n");
  console.log("OIDC lab smoke: " + checks.length + " checks passed (" + lab.access_token_format + "); official suite NOT RUN");
} catch (error) {
  checks.push({ name: activeCheck, passed: false });
  fs.writeFileSync(path.join(directory, "smoke-results.json"), JSON.stringify({
    status: "failed", official_suite: "not_run", checks, step: activeStep,
    error_type: error?.name,
    page: page && new URL(page.url()).origin + new URL(page.url()).pathname, navigation,
  }, null, 2) + "\n");
  // Browser errors may embed the token callback or page content: do not print them.
  console.error("OIDC lab smoke failed at: " + activeCheck + " / " + activeStep);
  process.exitCode = 1;
} finally {
  await browser?.close();
  if (callbackServer?.listening)
    await new Promise(resolve => callbackServer.close(resolve));
}
