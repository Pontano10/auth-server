import { isAbsolute, relative, resolve, sep } from 'node:path';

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

export function sanitizeDiagnosticLogs(value) {
  return String(value ?? '')
    .replace(/((?:authorization|cookie|set-cookie)\s*:\s*)[^\r\n]*/gi, '$1[REDACTED]')
    .replace(/([?&](?:code|state|nonce|access_token|refresh_token|id_token|client_secret|password|otp|verification_code)=)[^&#\s"'<>]*/gi, '$1[REDACTED]')
    .replace(/((?:access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|password|secret|otp|verification[_-]?code)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)/gi, '$1[REDACTED]')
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
  const expectedPortLock = resolve(expectedRoot, '.tmp', 'monorepo', 'ports', `${manifest.port}.json`);
  if (resolve(manifest.portLock ?? '') !== expectedPortLock) throw new Error('El archivo de reserva del puerto no coincide con su manifiesto.');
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
