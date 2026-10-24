// Test-only resource server. It shares no auth-server code, database or token state.
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import * as oauth from "oauth4webapi";

const config = JSON.parse(process.env.AUTH_CONSUMER_FIXTURE ?? "{}");
const issuer = new URL(config.issuer);
if (
  !["http:", "https:"].includes(issuer.protocol) ||
  issuer.hostname !== "127.0.0.1" ||
  !process.send
) {
  throw new Error("This fixture requires loopback and its parent IPC channel");
}
let expectedIssuer = config.issuer;
let expectedAudience = config.audience ?? "CONSUMER_API";
const requiredRole = config.requiredRole ?? "ROLE_CONSUMER_reader";
let algorithms = ["RS256"];
let tolerance = 0;
let fixedClock;
let offline = false;
const cacheTtlMs = 20000;
const cache = new Map();
const counts = { introspection: 0, jwks: 0 };
const now = () => fixedClock ?? Date.now();
class Unavailable extends Error {}
const options = {
  ...(issuer.protocol === "http:" ? { [oauth.allowInsecureRequests]: true } : {}),
  [oauth.customFetch]: async (url, options) => {
    if (new URL(url).origin !== issuer.origin)
      throw new Unavailable("Unexpected origin");
    if (String(url).endsWith("/introspect")) counts.introspection++;
    if (String(url).endsWith("/jwks")) counts.jwks++;
    if (offline) throw new Unavailable("Simulated transport outage");
    try {
      const response = await fetch(url, {
        ...options,
        redirect: "manual",
        signal: AbortSignal.timeout(1500),
      });
      if (response.status >= 300 && response.status < 400)
        throw new Unavailable("Redirect rejected");
      if (response.status >= 500) throw new Unavailable("Upstream unavailable");
      return response;
    } catch (cause) {
      throw new Unavailable("Transport failed", { cause });
    }
  },
};
const metadata = await oauth.processDiscoveryResponse(
  issuer,
  await oauth.discoveryRequest(issuer, options),
);
const client = { client_id: config.clientId ?? "consumer-introspection" };
function validClaims(claims) {
  return (
    claims.iss === expectedIssuer &&
    (Array.isArray(claims.aud)
      ? claims.aud.includes(expectedAudience)
      : claims.aud === expectedAudience) &&
    typeof claims.sub === "string" &&
    claims.sub.length > 0 &&
    Number.isFinite(claims.exp) &&
    claims.exp * 1000 > now()
  );
}
async function online(token, cached) {
  const key = createHash("sha256").update(token).digest("hex");
  const hit = cache.get(key);
  if (cached && hit && hit.until > now()) return hit.claims;
  if (cached) cache.delete(key);
  const started = now();
  const response = await oauth.introspectionRequest(
    metadata,
    client,
    oauth.ClientSecretBasic(config.secret),
    token,
    { ...options, additionalParameters: { token_type_hint: "access_token" } },
  );
  const claims = await oauth.processIntrospectionResponse(
    metadata,
    client,
    response,
  );
  if (
    !claims.active ||
    claims.token_type?.toLowerCase() !== "bearer" ||
    !validClaims(claims)
  )
    return null;
  const until = Math.min(started + cacheTtlMs, claims.exp * 1000);
  if (cached && until > now()) cache.set(key, { claims, until });
  return claims;
}
function isUnavailable(error) {
  for (let i = 0; error && i < 5; i++, error = error.cause)
    if (error instanceof Unavailable) return true;
  return false;
}
function send(response, status, body) {
  response.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
  });
  response.end(JSON.stringify(body));
}
const server = createServer(async (request, response) => {
  if (request.url === "/health")
    return send(response, 200, {
      processId: process.pid,
      counts,
      now: now(),
      cacheTtlMs,
      tolerance,
    });
  const mode = request.url?.slice(1);
  if (!["local", "online", "cached"].includes(mode))
    return send(response, 404, {});
  const token = /^Bearer ([A-Za-z0-9._~-]{20,8192})$/i.exec(
    request.headers.authorization ?? "",
  )?.[1];
  if (!token) return send(response, 401, { error: "invalid_token" });
  try {
    let claims;
    if (mode === "local") {
      claims = await oauth.validateJwtAccessToken(
        { ...metadata, issuer: expectedIssuer },
        new Request("http://127.0.0.1/resource", {
          headers: { Authorization: "Bearer " + token },
        }),
        expectedAudience,
        {
          ...options,
          signingAlgorithms: algorithms,
          [oauth.clockTolerance]: tolerance,
          [oauth.clockSkew]:
            Math.floor(now() / 1000) - Math.floor(Date.now() / 1000),
        },
      );
    } else claims = await online(token, mode === "cached");
    if (!claims) return send(response, 401, { error: "invalid_token" });
    const roles =
      mode === "local"
        ? claims["urn:construk:auth:authorization:v1"]?.roles
        : claims.roles;
    if (
      !claims.scope?.split(" ").includes("profile") ||
      !roles?.includes(requiredRole)
    )
      return send(response, 403, { error: "insufficient_permissions" });
    send(response, 200, {
      sub: claims.sub,
      exp: claims.exp,
      scope: claims.scope,
      roles,
    });
  } catch (error) {
    send(response, isUnavailable(error) ? 503 : 401, {
      error: isUnavailable(error) ? "temporarily_unavailable" : "invalid_token",
    });
  }
});
// Only the test parent can control time/outages/configuration. No HTTP control endpoint exists.
process.on("message", (message) => {
  if (message.operation === "configure") {
    fixedClock = message.clock ?? undefined;
    offline = message.offline ?? false;
    expectedIssuer = message.issuer ?? config.issuer;
    expectedAudience = message.audience ?? config.audience ?? "CONSUMER_API";
    algorithms = message.algorithms ?? ["RS256"];
    tolerance = message.tolerance ?? 0;
    if (!Number.isFinite(tolerance) || tolerance < 0 || tolerance > 60)
      return process.exit(2);
    process.send({ operation: "configured", id: message.id });
  }
});
process.on("disconnect", () => server.close(() => process.exit(0)));
server.listen(0, "127.0.0.1", () =>
  process.send({
    operation: "ready",
    origin: `http://127.0.0.1:${server.address().port}`,
    processId: process.pid,
  }),
);
