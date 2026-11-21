import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

// `npm audit --audit-level=low` with the temporary exceptions of
// config/security/advisory-exceptions.json (decided by Cons, each one with an expiry date).
// Fails on any advisory that is not covered by a current exception, on an advisory whose package
// or installed version falls outside it, and once the exception expires.
const root = resolve(import.meta.dirname, '../../..');
const today = new Date().toISOString().slice(0, 10);
const exceptions = JSON.parse(
  readFileSync(resolve(root, 'config/security/advisory-exceptions.json'), 'utf8'),
).exceptions.filter((e) => e.ecosystem === 'npm' && e.expires >= today);
const lock = JSON.parse(readFileSync(resolve(root, 'package-lock.json'), 'utf8')).packages;

let report;
try {
  report = execFileSync('npm', ['audit', '--json'], { cwd: root, encoding: 'utf8' });
} catch (error) {
  // npm audit exits non-zero when it finds something; its JSON is still on stdout.
  report = error.stdout;
}
const vulnerabilities = JSON.parse(report).vulnerabilities ?? {};

const numbers = (version) => version.split(/[-+]/)[0].split('.').map(Number);
const notAbove = (version, max) => {
  const [a, b] = [numbers(version), numbers(max)];
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) < (b[i] ?? 0);
  }
  return true;
};

const accepted = [];
const failing = [];
for (const [name, vulnerability] of Object.entries(vulnerabilities)) {
  // Entries whose `via` is only other package names are carriers; the advisories live in objects.
  for (const advisory of vulnerability.via.filter((via) => typeof via === 'object')) {
    const id = advisory.url?.split('/').pop();
    const versions = (vulnerability.nodes ?? []).map((node) => lock[node]?.version ?? '');
    const entry = exceptions.find(
      (e) =>
        e.id === id &&
        e.packages.includes(advisory.name) &&
        versions.length > 0 &&
        versions.every((v) => v && notAbove(v, e.maxVersion)),
    );
    (entry ? accepted : failing).push(
      `${name} ${versions.join(',')} ${id} ${advisory.severity}` +
        (entry ? ` (excepción hasta ${entry.expires}: ${entry.decision})` : ''),
    );
  }
}

for (const line of accepted) console.warn('Aceptado temporalmente: ' + line);
if (failing.length) {
  for (const line of failing) console.error('Aviso sin excepción: ' + line);
  process.exit(1);
}
console.log(`npm audit: ${accepted.length} aviso(s) con excepción vigente, ninguno más.`);
