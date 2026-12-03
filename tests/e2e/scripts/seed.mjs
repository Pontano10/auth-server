// Generates the bootstrap data of the e2e stack: fresh secrets for this run, an encrypted
// RS256 signing key and the applications, users and clients the specs use.
//
//   node scripts/seed.mjs <work-dir> [mariadb|postgresql]
//
// Writes <work-dir>/initdb/02-seed.sql (loaded by the database after the schema) and
// <work-dir>/auth-server.env. Everything is test-only and recreated on every run.
import { createCipheriv, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const work = process.argv[2];
const engine = process.argv[3] ?? 'mariadb';
if (!work || !['mariadb', 'postgresql'].includes(engine)) {
  throw new Error('Usage: node scripts/seed.mjs <work-dir> [mariadb|postgresql]');
}
const pg = engine === 'postgresql';
const schema = readFileSync(join(work, 'initdb', '01-schema.sql'), 'utf8');
// Older server images predate the registered token-endpoint authentication method column.
const supportsClientAuthMethod = /\btoken_endpoint_auth_method\b/i.test(schema);
// Multigrupo (P2.22): images before 2026-11-27 have no group mode on the client.
const supportsGroupMode = /\bgroup_mode\b/i.test(schema);

const ORIGIN = process.env.E2E_ORIGIN ?? 'http://localhost:8080';
const ISSUER = `${ORIGIN}/auth-server`;

// Test-only credentials (also in tests/support/identities.ts). The hashes are Argon2id with
// the parameters of auth-server's PasswordEncoder (16, 32, 1, 65536, 3).
const PASSWORD_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$Jdvimwqpl5vwe0u60jPofg$yHpYZknYBQ6iuicTCRx2XiHPfsc5Ogo1dGwmG3qfIkQ'; // PortalE2e!2026
const DEMO_API_SECRET = 'demo-api-e2e-secret';
const DEMO_API_SECRET_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$+dn7I88G4REek4tjtGwjtg$vKcF1dhq5oSJZuLvzNt74X4fvTaqPmUraCm+kRNAXE8';
// Confidential client of the portal BFF inside auth-server (ADR 0018); images without the BFF
// ignore it.
const BFF_SECRET = 'portal-admin-bff-e2e-secret-0123456789';
const BFF_SECRET_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$SpVFSKTZuczIEAAjjI4FeQ$ZuNCskbpXu0OMg3om+4JhEPN3nCAzLW+gfXOJng8jUI';

const kek = randomBytes(32);
const pepper = randomBytes(32).toString('base64');
const dbPassword = randomBytes(18).toString('base64url');

// Same envelope as auth-server's SecretEnvelope/KeyEncryptionService: AES-256-GCM, 12-byte
// nonce, the context as AAD and base64(nonce || ciphertext || tag) after "enc:v1:".
function seal(value, context) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', kek, nonce);
  cipher.setAAD(Buffer.from(context, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return 'enc:v1:' + Buffer.concat([nonce, encrypted]).toString('base64');
}

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicPem = publicKey.export({ type: 'spki', format: 'pem' });
const privatePem = seal(
  privateKey.export({ type: 'pkcs8', format: 'pem' }),
  'auth-server/signing-key/v1',
);

// Booleans as TRUE/FALSE work on both engines; only MariaDB treats backslash as an escape.
const q = (value) =>
  value === null
    ? 'NULL'
    : typeof value === 'number' || typeof value === 'boolean'
      ? String(value).toUpperCase()
      : `'${(pg ? String(value) : String(value).replace(/\\/g, '\\\\')).replace(/'/g, "''")}'`;
const ident = (name) => (pg ? `"${name}"` : `\`${name}\``);
const insert = (table, row) =>
  `INSERT INTO ${ident(table)} (${Object.keys(row).map(ident).join(', ')}) VALUES (${Object.values(row).map(q).join(', ')});`;
// Explicit ids leave PostgreSQL identity sequences behind; move them past the seeded rows.
const resync = (table) =>
  `SELECT setval(pg_get_serial_sequence('${table}', 'id'), (SELECT max(id) FROM ${ident(table)}));`;

const users = {
  superadmin: { id: '00000000-0000-4000-8000-000000000001', username: 'superadmin-e2e' },
  admin: { id: '00000000-0000-4000-8000-000000000002', username: 'admin-e2e' },
  reader: { id: '00000000-0000-4000-8000-000000000003', username: 'reader-e2e' },
  mailRecovery: { id: '00000000-0000-4000-8000-000000000004', username: 'mail-recovery-e2e', email: 'mail-recovery-e2e@example.test' },
  mailVerification: { id: '00000000-0000-4000-8000-000000000005', username: 'mail-verification-e2e', email: 'mail-verification-e2e@example.test' },
  mailMfa: { id: '00000000-0000-4000-8000-000000000006', username: 'mail-mfa-e2e', email: 'mail-mfa-e2e@example.test' },
  mailOutbox: { id: '00000000-0000-4000-8000-000000000007', username: 'mail-outbox-e2e', email: 'mail-outbox-e2e@example.test' },
  // P2.29: an existing, verified account that a machine invites to DEMO («Aceptar el acceso»).
  mailJoin: { id: '00000000-0000-4000-8000-000000000008', username: 'mail-join-e2e', email: 'mail-join-e2e@example.test' },
  // P2.22: member of two groups, signs in to a client in mode CHOOSE.
  groups: { id: '00000000-0000-4000-8000-000000000009', username: 'groups-e2e' },
};

const sql = [
  pg ? '' : 'SET NAMES utf8mb4;',
  'START TRANSACTION;',
  insert('oidc_global_security_policy', { id: 1 }),
  insert('oidc_app', { id: 1, code: 'GLOBAL', name: 'Identidad global' }),
  insert('oidc_app', { id: 2, code: 'DEMO', name: 'API de ejemplo e2e' }),
  insert('oidc_aud', { id: 1, app_id: 1, aud: 'GLOBAL_ADMIN', description: 'Administración' }),
  insert('oidc_aud', { id: 2, app_id: 2, aud: 'DEMO_API', description: 'API de ejemplo' }),
  insert('oidc_aud', { id: 3, app_id: 2, aud: 'auth-server-machine:DEMO', description: 'Administración por máquina' }),
  insert('oidc_role', { id: 1, app_id: 1, name: 'admin' }),
  insert('oidc_role', { id: 2, app_id: 1, name: 'superadmin' }),
  insert('oidc_role', { id: 3, app_id: 2, name: 'reader' }),
  insert('oidc_role', { id: 4, app_id: 1, name: 'user' }),
];
for (const [key, user] of Object.entries(users)) {
  sql.push(
    insert('oidc_user', {
      user_id: user.id,
      username: user.username,
      password_hash: PASSWORD_HASH,
      email: user.email ?? `${key}@example.test`,
    }),
  );
}
sql.push(
  insert('oidc_user_role', { user_id: users.superadmin.id, role_id: 2 }),
  insert('oidc_user_role', { user_id: users.admin.id, role_id: 1 }),
  insert('oidc_app_admin_user', { app_id: 2, user_id: users.admin.id }),
  insert('oidc_user_role', { user_id: users.reader.id, role_id: 3 }),
  ...['mailRecovery', 'mailVerification', 'mailMfa', 'mailOutbox', 'mailJoin'].map((key) =>
    insert('oidc_user_role', { user_id: users[key].id, role_id: 4 }),
  ),
);

for (const key of ['mailRecovery', 'mailMfa', 'mailOutbox', 'mailJoin']) {
  const userId = q(users[key].id);
  sql.push(
    `UPDATE ${ident('oidc_user')} SET ${ident('email_version')} = 1, ${ident('verified_email_version')} = 1, ${ident('email_verified_at')} = CURRENT_TIMESTAMP WHERE ${ident('user_id')} = ${userId};`,
  );
}
sql.push(
  `UPDATE ${ident('oidc_user')} SET ${ident('email_factor_enrolled')} = TRUE, ${ident('require_mfa')} = TRUE, ${ident('mfa_method')} = 'EMAIL_CODE' WHERE ${ident('user_id')} = ${q(users.mailMfa.id)};`,
);

function client({
  id,
  app,
  confidential = false,
  tokenEndpointAuthMethod = confidential ? 'client_secret_basic' : 'none',
  requirePkce = !confidential,
  secretHash = null,
  redirects = [],
  logouts = [],
  scopes = [],
  grants = [],
  audiences = [],
  groupMode = null,
}) {
  sql.push(
    insert('oidc_client', {
      client_id: id,
      client_secret_hash: secretHash,
      ...(supportsClientAuthMethod
        ? { token_endpoint_auth_method: tokenEndpointAuthMethod }
        : {}),
      require_pkce: requirePkce,
      confidential,
      access_token_ttl: 300,
      id_token_ttl: 120,
      refresh_token_ttl: 600,
      app_id: app,
      ...(groupMode && supportsGroupMode ? { group_mode: groupMode } : {}),
    }),
  );
  for (const uri of redirects) sql.push(insert('oidc_client_redirect_uri', { id: randomUUID(), client_id: id, uri }));
  for (const uri of logouts) sql.push(insert('oidc_client_post_logout_uri', { id: randomUUID(), client_id: id, uri }));
  for (const scope of scopes) sql.push(insert('oidc_client_scope', { id: randomUUID(), client_id: id, scope }));
  for (const grant_type of grants) sql.push(insert('oidc_client_grant', { id: randomUUID(), client_id: id, grant_type }));
  for (const aud_id of audiences) sql.push(insert('oidc_client_audience', { client_id: id, aud_id }));
}
client({
  id: 'portal-admin-bff',
  app: 1,
  confidential: true,
  requirePkce: true,
  secretHash: BFF_SECRET_HASH,
  redirects: [`${ISSUER}/bff/portal-admin/callback`],
  logouts: [`${ISSUER}/portal-admin/login`],
  scopes: ['openid', 'profile', 'email', 'offline_access'],
  grants: ['authorization_code', 'refresh_token'],
  audiences: [1],
});
client({
  id: 'demo-spa',
  app: 2,
  redirects: [`${ORIGIN}/demo/callback`],
  scopes: ['openid', 'profile'],
  grants: ['authorization_code'],
  audiences: [2],
});
client({
  id: 'identity-test-spa',
  app: 1,
  redirects: [`${ORIGIN}/demo/callback`],
  scopes: ['openid', 'profile', 'email'],
  grants: ['authorization_code'],
  audiences: [1],
});
client({ id: 'demo-api', app: 2, confidential: true, secretHash: DEMO_API_SECRET_HASH, audiences: [2] });
// P2.22: public client of DEMO whose login asks people with several groups to pick one.
client({
  id: 'groups-spa',
  app: 2,
  redirects: [`${ORIGIN}/demo/callback`],
  scopes: ['openid', 'profile'],
  grants: ['authorization_code'],
  audiences: [2],
  groupMode: 'CHOOSE',
});
// P2.29: machine client of DEMO that invites by mail (same test secret as demo-api).
client({
  id: 'demo-maquina',
  app: 2,
  confidential: true,
  secretHash: DEMO_API_SECRET_HASH,
  scopes: ['users.invite'],
  grants: ['client_credentials'],
  audiences: [3],
});

sql.push(insert('oidc_user_role', { user_id: users.groups.id, role_id: 3 }));
if (supportsGroupMode) sql.push(
  insert('oidc_group', { id: 1, slug: 'e2e-norte', name: 'Sede Norte' }),
  insert('oidc_group', { id: 2, slug: 'e2e-sur', name: 'Sede Sur' }),
  insert('oidc_group_member', { group_id: 1, user_id: users.groups.id }),
  insert('oidc_group_member', { group_id: 2, user_id: users.groups.id }),
);
sql.push(
  insert('oidc_endpoint_policy', { id: 1, aud_id: 2, http_method: 'GET', path_pattern: '/api/greeting', description: 'Saludo de ejemplo' }),
  insert('oidc_role_permission', { role_id: 3, endpoint_policy_id: 1 }),
  // P2.13/P2.19: open registration on the demo app only (role «reader»); every other app stays off.
  insert('oidc_app_self_registration', { app_id: 2, enabled: true, default_role_id: 3 }),
  insert('oidc_key', {
    kid: randomUUID(),
    alg: 'RS256',
    active: true,
    published: true,
    public_pem: publicPem,
    private_pem: privatePem,
    created_at: new Date().toISOString().replace('T', ' ').replace('Z', ''),
  }),
);
if (pg) for (const table of ['oidc_app', 'oidc_aud', 'oidc_role', 'oidc_endpoint_policy', ...(supportsGroupMode ? ['oidc_group'] : [])]) sql.push(resync(table));
sql.push('COMMIT;', '');

mkdirSync(join(work, 'initdb'), { recursive: true });
writeFileSync(join(work, 'initdb', '02-seed.sql'), sql.join('\n'), { mode: 0o644 });
writeFileSync(
  join(work, 'auth-server.env'),
  [
    `AUTH_DB_PASSWORD=${dbPassword}`,
    `AUTH_AUDIT_PEPPER=${pepper}`,
    `AUTH_KEY_ENCRYPTION_KEY=${kek.toString('base64')}`,
    `AUTH_CLIENT_SECRET=${DEMO_API_SECRET}`,
    `BFF_PORTAL_ADMIN_CLIENT_SECRET=${BFF_SECRET}`,
    `BFF_PORTAL_ADMIN_ORIGIN=${ORIGIN}`,
    '',
  ].join('\n'),
  { mode: 0o600 },
);
writeFileSync(
  join(work, 'database.env'),
  [`MARIADB_PASSWORD=${dbPassword}`, `POSTGRES_PASSWORD=${dbPassword}`, ''].join('\n'),
  { mode: 0o600 },
);
writeFileSync(join(work, 'resource-server.env'), `AUTH_CLIENT_SECRET=${DEMO_API_SECRET}\n`, { mode: 0o600 });
console.log(`Seed written to ${work}`);
