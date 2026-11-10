import { isAbsolute, relative, resolve, sep } from 'node:path';
import { createConnection, createServer } from 'node:net';

export const EXPECTED_NODE = '24.21.0';
export const EXPECTED_NPM = '11.19.0';
export const PLAYWRIGHT_VERSION = '1.64.1';
export const RUN_MARKER = 'construk-auth-monorepo-v1';

export function parseVersion(value) {
  const match = String(value).trim().replace(/^v/, '').match(/^(\d+)\.(\d+)\.(\d+)/);
  return match ? match.slice(1).map(Number) : null;
}

export function supportsNode(value) {
  const parsed = parseVersion(value);
  if (!parsed) return false;
  const [major, minor, patch] = parsed;
  return major === 24 && (minor > 21 || (minor === 21 && patch >= 0));
}

export function missingLinuxX64Optionals(lock) {
  const missing = [];
  for (const [parentPath, parent] of Object.entries(lock?.packages ?? {})) {
    for (const [name, version] of Object.entries(parent.optionalDependencies ?? {})) {
      if (!/linux-x64/.test(name)) continue;
      const segments = parentPath.split('/');
      let nearestNodeModules = -1;
      for (let index = 0; index < segments.length; index++) {
        if (segments[index] === 'node_modules') nearestNodeModules = index;
      }
      const localPath = `${segments.slice(0, nearestNodeModules + 1).join('/')}/${name}`;
      const entry = lock.packages?.[localPath] ?? lock.packages?.[`node_modules/${name}`];
      if (
        entry?.version !== version ||
        entry?.optional !== true ||
        !entry?.os?.includes('linux') ||
        !entry?.cpu?.includes('x64')
      ) missing.push(`${parentPath} -> ${name}@${version}`);
    }
  }
  return missing;
}

export function parseJavaMajor(output) {
  const match = String(output).match(/(?:version\s+"|openjdk\s+|java\s+)(\d+)(?:\.|\s|"|$)/i);
  return match ? Number(match[1]) : null;
}

export function dockerServerVersion(result) {
  if (result?.code !== 0) return null;
  const version = String(result.stdout ?? '').trim();
  return version || null;
}

export function dockerHostAddress(value) {
  const dockerHost = String(value ?? '').trim();
  if (!/^tcp:\/\//i.test(dockerHost)) return '127.0.0.1';
  let parsed;
  try { parsed = new URL(dockerHost); }
  catch { throw new Error('DOCKER_HOST TCP no contiene una dirección válida.'); }
  if (parsed.protocol !== 'tcp:' || !parsed.hostname) throw new Error('DOCKER_HOST TCP no contiene un host válido.');
  return parsed.hostname;
}

export function dockerHostBindAddress(value, override) {
  const explicit = String(override ?? '').trim();
  if (explicit) return explicit;
  const dockerHost = String(value ?? '').trim();
  if (!/^tcp:\/\//i.test(dockerHost)) return '127.0.0.1';
  const address = dockerHostAddress(dockerHost).toLowerCase();
  if (address === 'localhost' || address === '127.0.0.1' || address === '[::1]') return '127.0.0.1';
  return '0.0.0.0';
}

/** Opens a loopback listener and relays each connection to the published Docker-daemon port. */
export async function startTcpForwarder({ listenAddress = '127.0.0.1', listenPort, targetHost, targetPort }) {
  if (!Number.isInteger(listenPort) || listenPort < 0 || listenPort > 65535) throw new Error('El puerto local del reenvío TCP no es válido.');
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) throw new Error('El puerto remoto del reenvío TCP no es válido.');
  if (!String(targetHost ?? '').trim()) throw new Error('El host remoto del reenvío TCP está vacío.');
  const sockets = new Set();
  const server = createServer((client) => {
    const upstream = createConnection({ host: targetHost, port: targetPort });
    sockets.add(client);
    sockets.add(upstream);
    const closePair = () => {
      client.destroy();
      upstream.destroy();
    };
    client.once('error', closePair);
    upstream.once('error', closePair);
    client.once('close', () => { sockets.delete(client); upstream.destroy(); });
    upstream.once('close', () => { sockets.delete(upstream); client.destroy(); });
    client.pipe(upstream);
    upstream.pipe(client);
  });
  await new Promise((resolvePromise, reject) => {
    const onError = (error) => reject(error);
    server.once('error', onError);
    server.listen(listenPort, listenAddress, () => {
      server.removeListener('error', onError);
      resolvePromise();
    });
  });
  return {
    address: server.address(),
    close: () => new Promise((resolvePromise, reject) => {
      for (const socket of sockets) socket.destroy();
      server.close((error) => error ? reject(error) : resolvePromise());
    }),
  };
}

export function sanitizeDiagnosticLogs(value) {
  return String(value ?? '')
    .replace(/((?:authorization|cookie|set-cookie)\s*:\s*)[^\r\n]*/gi, '$1[REDACTED]')
    .replace(/([?&](?:code|state|nonce|access_token|refresh_token|id_token|client_secret|password|otp|token|user_code|reset_code|verification_code)=)[^&#\s"'<>]*/gi, '$1[REDACTED]')
    .replace(/((?:access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|password|secret|otp|verification[_-]?code|token)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]');
}

export function readDirectPomVersion(xml) {
  const withoutParent = String(xml).replace(/<parent(?:\s[^>]*)?>[\s\S]*?<\/parent>/, '');
  const match = withoutParent.match(/<version>\s*([^<\s]+)\s*<\/version>/);
  return match?.[1] ?? null;
}

export function readProperty(xml, property) {
  const escaped = property.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return String(xml).match(new RegExp(`<${escaped}>\\s*([^<\\s]+)\\s*</${escaped}>`))?.[1] ?? null;
}

export function makeRunId(now = new Date(), randomHex = Math.random().toString(16).slice(2, 10)) {
  const stamp = now.toISOString().replace(/[-:TZ.]/g, '').slice(0, 14);
  const suffix = String(randomHex).toLowerCase().replace(/[^a-f0-9]/g, '').slice(0, 8);
  if (suffix.length < 4) throw new Error('El sufijo aleatorio del entorno es demasiado corto.');
  return `${stamp}-${suffix}`;
}

const STACK_PROJECT = /^auth-mono-(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})-[0-9a-f]+$/;

/** Compose projects of this tool whose run id (a UTC timestamp) is older than `hours`. */
export function staleStackProjects(projects, now = new Date(), hours = 3) {
  const limit = now.getTime() - hours * 3_600_000;
  return [...new Set(projects)].filter((name) => {
    const m = STACK_PROJECT.exec(name);
    return m !== null && Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) < limit;
  });
}

export function makeComposeProject(runId) {
  if (!/^[a-z0-9][a-z0-9-]{3,48}$/.test(runId)) throw new Error('Identificador de ejecución inválido.');
  const value = `auth-mono-${runId}`;
  if (value.length > 63) throw new Error('El nombre de proyecto Compose supera 63 caracteres.');
  return value;
}

export function isPathWithin(parent, candidate) {
  const rel = relative(resolve(parent), resolve(candidate));
  return rel === '' || (!rel.startsWith(`..${sep}`) && rel !== '..' && !isAbsolute(rel));
}

export function validateRunManifest(manifest, expectedRoot) {
  if (!manifest || manifest.managedBy !== RUN_MARKER) throw new Error('El manifiesto no pertenece a esta herramienta.');
  if (resolve(manifest.repositoryRoot ?? '') !== resolve(expectedRoot)) throw new Error('La ejecución pertenece a otro checkout.');
  if (!/^[0-9]{14}-[a-f0-9]{4,8}$/.test(manifest.runId ?? '')) throw new Error('El ID de ejecución del manifiesto no es válido.');
  if (manifest.composeProject !== makeComposeProject(manifest.runId)) throw new Error('El proyecto Compose no coincide con el ID registrado.');
  const expectedRunRoot = resolve(expectedRoot, '.tmp', 'monorepo', 'runs', manifest.runId);
  if (resolve(manifest.runDirectory ?? '') !== expectedRunRoot) throw new Error('El directorio de ejecución no coincide con su manifiesto.');
  if (!isPathWithin(expectedRunRoot, manifest.workDirectory ?? '')) throw new Error('El directorio de trabajo sale del entorno de ejecución.');
  if (!Number.isInteger(manifest.port) || manifest.port < 1024 || manifest.port > 65535) throw new Error('El puerto del manifiesto no es válido.');
  if (!Number.isInteger(manifest.mailpitApiPort) || manifest.mailpitApiPort < 1024 || manifest.mailpitApiPort > 65535 || manifest.mailpitApiPort === manifest.port) {
    throw new Error('El puerto de API de Mailpit no es válido.');
  }
  const portsRoot = resolve(expectedRoot, '.tmp', 'monorepo', 'ports');
  const expectedPortLock = resolve(portsRoot, `${manifest.port}.json`);
  if (resolve(manifest.portLock ?? '') !== expectedPortLock) throw new Error('El archivo de reserva del puerto no coincide con su manifiesto.');
  if (resolve(manifest.mailpitApiPortLock ?? '') !== resolve(portsRoot, `${manifest.mailpitApiPort}.json`)) {
    throw new Error('El bloqueo del puerto de Mailpit no coincide con el manifiesto.');
  }
  if (manifest.serverImage !== `ghcr.io/construk/auth-server:local-${manifest.runId}`) throw new Error('La imagen del servidor no pertenece a esta ejecución.');
  if (manifest.portalImage !== `ghcr.io/construk/portal-admin:local-${manifest.runId}`) throw new Error('La imagen del portal no pertenece a esta ejecución.');
  if (manifest.resourceImage !== `auth-e2e/demo-resource-server:local-${manifest.runId}`) throw new Error('La imagen del consumidor no pertenece a esta ejecución.');
  return true;
}

export function quoteCmdArgument(value) {
  const text = String(value);
  if (!/[\s"&|<>^()%!]/.test(text)) return text;
  return `"${text.replace(/([\\]*)"/g, '$1$1\\"').replace(/([\\]+)$/g, '$1$1')}"`;
}
