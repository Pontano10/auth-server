// Siembra de DESARROLLO de auth-server a partir de documentos de configuración oficiales
// (P2.17, STARGOLD AS-5). Solo para un entorno local desechable: nunca contra una base con datos.
//
//   node deploy/dev/semilla.mjs <salida> [config/apps/marketplace.json ...]
//
// Escribe en <salida>:
//   initdb/02-seed.sql   aplicación GLOBAL, superadministrador, clave de firma, cada aplicación del
//                        documento (roles, audiencias, clientes, marca, registro abierto) y un
//                        usuario de prueba por rol
//   secrets/AUTH_*       secretos de auth-server para leer con configtree (AUTH_SECRETS_DIR)
//   usuarios.txt         usuarios y clientes creados (sin contraseñas reales: son de desarrollo)
//
// Variables (todas opcionales): DEV_ISSUER_ORIGIN (http://localhost:9000), DEV_USERS_PASSWORD y
// DEV_CLIENT_SECRET (valores de desarrollo por defecto; cambiarlos exige Node ≥ 24.7, que trae
// Argon2id), DEV_DB_ENGINE (postgresql).
//
// El documento se traduce a filas con el mismo significado que la importación del portal
// (TRANSFERENCIA_CONFIGURACION.md). Lo que esta siembra no sabe traducir (políticas de endpoints,
// atributos, webhook) se rechaza o se avisa: para eso está la importación con step-up del portal.
import { createCipheriv, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import * as crypto from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const out = process.argv[2];
const documents = process.argv.slice(3);
if (!out) throw new Error('Uso: node deploy/dev/semilla.mjs <salida> [documento.json ...]');
if (existsSync(join(out, '.hecho'))) {
  console.log(`Semilla ya generada en ${out}; bórrala para regenerarla.`);
  process.exit(0);
}

// Valores de desarrollo con su hash Argon2id precalculado (parámetros del PasswordEncoder de
// auth-server: sal 16, hash 32, p=1, m=65536, t=3), para que funcione con cualquier Node.
const DEFAULT_PASSWORD = 'Dev-Local-2026!';
const DEFAULT_PASSWORD_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$Jy9yq1vGasy8ba0X9cbuuw$ivkXQD2RWOEdqCGteBeZaXuNZaklH3ZAu91EDzy46mo';
const DEFAULT_SECRET = 'dev-client-secret-0123456789-local';
const DEFAULT_SECRET_HASH =
  '$argon2id$v=19$m=65536,t=3,p=1$UExt8EwiPAo8V26b2zRJFA$cK0AdpyQegPXdY+4kIZBxP2Vk0kPG0NAOE1WZw7Reg4';

function argon2id(value) {
  if (typeof crypto.argon2Sync !== 'function')
    throw new Error('Para cambiar la contraseña o el secreto de desarrollo hace falta Node ≥ 24.7 (Argon2id).');
  const salt = randomBytes(16);
  const hash = crypto.argon2Sync('argon2id', {
    message: Buffer.from(value, 'utf8'),
    nonce: salt,
    parallelism: 1,
    tagLength: 32,
    memory: 65536,
    passes: 3,
  });
  const b64 = (b) => b.toString('base64').replace(/=+$/, '');
  return `$argon2id$v=19$m=65536,t=3,p=1$${b64(salt)}$${b64(hash)}`;
}

// Por defecto, contraseña y secreto aleatorios (solo quedan en usuarios.txt): una semilla cargada
// por error fuera de desarrollo no deja un superadministrador con una contraseña publicada. Los
// valores fijos de la documentación solo con DEV_FIXED_CREDENTIALS=1, o si Node no trae Argon2id.
// El compose pasa las variables vacías cuando no se fijan: vacío cuenta como no fijado.
const env = (name) => (process.env[name] ? process.env[name] : undefined);
const canHash = typeof crypto.argon2Sync === 'function';
const fixed = env('DEV_FIXED_CREDENTIALS') === '1' || !canHash;
if (!canHash && !env('DEV_FIXED_CREDENTIALS'))
  console.warn('Aviso: Node sin Argon2id; se usan la contraseña y el secreto fijos de desarrollo.');
const randomValue = (prefix) => `${prefix}-${randomBytes(18).toString('base64url')}`;
const password = env('DEV_USERS_PASSWORD') ?? (fixed ? DEFAULT_PASSWORD : randomValue('Dev'));
const passwordHash = password === DEFAULT_PASSWORD ? DEFAULT_PASSWORD_HASH : argon2id(password);
const secret = env('DEV_CLIENT_SECRET') ?? (fixed ? DEFAULT_SECRET : randomValue('dev-secret'));
const secretHash = secret === DEFAULT_SECRET ? DEFAULT_SECRET_HASH : argon2id(secret);
const given = (name) => env(name) !== undefined;
const pg = (process.env.DEV_DB_ENGINE ?? 'postgresql') === 'postgresql';

// Mismo sobre que SecretEnvelope de auth-server: AES-256-GCM, nonce de 12 bytes, contexto como AAD.
const kek = randomBytes(32);
function seal(value, context) {
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', kek, nonce);
  cipher.setAAD(Buffer.from(context, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return 'enc:v1:' + Buffer.concat([nonce, encrypted]).toString('base64');
}

const q = (v) =>
  v === null || v === undefined
    ? 'NULL'
    : typeof v === 'number' || typeof v === 'boolean'
      ? String(v).toUpperCase()
      : `'${(pg ? String(v) : String(v).replace(/\\/g, '\\\\')).replace(/'/g, "''")}'`;
const ident = (n) => (pg ? `"${n}"` : `\`${n}\``);
const insert = (table, row) =>
  `INSERT INTO ${ident(table)} (${Object.keys(row).map(ident).join(', ')}) VALUES (${Object.values(row).map(q).join(', ')});`;
const resync = (table) =>
  `SELECT setval(pg_get_serial_sequence('${table}', 'id'), (SELECT max(id) FROM ${ident(table)}));`;

const sql = [pg ? '' : 'SET NAMES utf8mb4;', 'START TRANSACTION;'];
const created = [];
let ids = { app: 0, aud: 0, role: 0 };
const next = (kind) => ++ids[kind];

function user(username, roleIds) {
  const id = randomUUID();
  const email = `${username}@example.test`;
  sql.push(insert('oidc_user', { user_id: id, username, password_hash: passwordHash, email }));
  sql.push(
    `UPDATE ${ident('oidc_user')} SET ${ident('email_version')} = 1, ${ident('verified_email_version')} = 1, ${ident('email_verified_at')} = CURRENT_TIMESTAMP WHERE ${ident('user_id')} = ${q(id)};`,
  );
  for (const role of roleIds) sql.push(insert('oidc_user_role', { user_id: id, role_id: role }));
  created.push(`usuario ${username} <${email}>`);
}

// --- Base: administración global (como la instalación de pruebas e2e) ---
sql.push(insert('oidc_global_security_policy', { id: 1 }));
const globalApp = next('app');
sql.push(insert('oidc_app', { id: globalApp, code: 'GLOBAL', name: 'Identidad global' }));
sql.push(insert('oidc_aud', { id: next('aud'), app_id: globalApp, aud: 'GLOBAL_ADMIN', description: 'Administración' }));
const globalRoles = {};
for (const name of ['admin', 'superadmin', 'user']) {
  globalRoles[name] = next('role');
  sql.push(insert('oidc_role', { id: globalRoles[name], app_id: globalApp, name }));
}
user('superadmin-dev', [globalRoles.superadmin]);

const text = (v) => (v == null ? null : String(v).trim());
const blank = (v) => v == null || String(v).trim() === '';

function importApp(app, source) {
  if (blank(app.code) || blank(app.name)) throw new Error(`${source}: aplicación sin código o nombre`);
  const code = app.code.trim();
  if (code === 'GLOBAL') throw new Error(`${source}: la aplicación GLOBAL la crea la siembra`);
  if ((app.attributes ?? []).length)
    throw new Error(`${source}: ${code} tiene atributos; impórtalo desde el portal`);
  const appId = next('app');
  const branding = app.branding ?? {};
  sql.push(
    insert('oidc_app', {
      id: appId,
      code,
      name: app.name.trim(),
      description: text(app.description),
      access_token_format: blank(app.accessTokenFormat) ? 'INHERIT' : app.accessTokenFormat.trim().toUpperCase(),
      branding_title: text(branding.title),
      branding_color: text(branding.color),
      branding_message: text(branding.message),
      branding_logo: text(branding.logo),
      branding_lang: text(branding.lang),
      branding_title_es: text(branding.texts?.es?.title) || null,
      branding_message_es: text(branding.texts?.es?.message) || null,
      branding_title_en: text(branding.texts?.en?.title) || null,
      branding_message_en: text(branding.texts?.en?.message) || null,
    }),
  );
  const roles = {};
  for (const name of app.roles ?? []) {
    roles[name] = next('role');
    sql.push(insert('oidc_role', { id: roles[name], app_id: appId, name }));
  }
  const audiences = {};
  for (const aud of app.audiences ?? []) {
    if ((aud.endpoints ?? []).length)
      throw new Error(`${source}: la audiencia ${aud.aud} tiene políticas de endpoints; impórtala desde el portal`);
    audiences[aud.aud] = next('aud');
    sql.push(insert('oidc_aud', { id: audiences[aud.aud], app_id: appId, aud: aud.aud, description: text(aud.description) }));
  }
  for (const c of app.clients ?? []) {
    const confidential = c.confidential === true;
    const clientAudiences = c.audiences ?? [];
    if (c.firstParty === true && !confidential)
      throw new Error(`${source}: ${c.clientId} es público y no puede ser cliente propio`);
    sql.push(
      insert('oidc_client', {
        client_id: c.clientId,
        client_secret_hash: confidential ? secretHash : null,
        token_endpoint_auth_method: blank(c.tokenEndpointAuthMethod)
          ? confidential ? 'client_secret_basic' : 'none'
          : c.tokenEndpointAuthMethod.trim(),
        token_endpoint_auth_signing_alg: blank(c.tokenEndpointAuthSigningAlg) ? 'RS256' : c.tokenEndpointAuthSigningAlg.trim(),
        id_token_signed_response_alg: blank(c.idTokenSignedResponseAlg) ? 'RS256' : c.idTokenSignedResponseAlg.trim(),
        client_jwks: text(c.clientJwks),
        require_pkce: !confidential || c.requirePkce === true,
        confidential,
        access_token_ttl: c.accessTokenTtl > 0 ? c.accessTokenTtl : 900,
        id_token_ttl: c.idTokenTtl > 0 ? c.idTokenTtl : 900,
        refresh_token_ttl: c.refreshTokenTtl > 0 ? c.refreshTokenTtl : 2592000,
        require_mfa: c.requireMfa === true,
        mfa_method: text(c.mfaMethod),
        access_token_format: blank(c.accessTokenFormat) ? 'INHERIT' : c.accessTokenFormat.trim().toUpperCase(),
        backchannel_logout_uri: text(c.backchannelLogoutUri),
        backchannel_logout_session_required: c.backchannelLogoutSessionRequired === true,
        subject_type: blank(c.subjectType) ? 'PUBLIC' : c.subjectType.trim().toUpperCase(),
        sector_identifier_uri: text(c.sectorIdentifierUri),
        audience_policy_configured: clientAudiences.length > 0,
        first_party: c.firstParty === true,
        app_id: appId,
      }),
    );
    const child = (table, row) => sql.push(insert(table, { id: randomUUID(), client_id: c.clientId, ...row }));
    for (const uri of c.redirectUris ?? []) child('oidc_client_redirect_uri', { uri });
    for (const uri of c.postLogoutRedirectUris ?? []) child('oidc_client_post_logout_uri', { uri });
    for (const scope of c.scopes ?? []) child('oidc_client_scope', { scope });
    for (const grant_type of c.grantTypes ?? []) child('oidc_client_grant', { grant_type });
    for (const claim of c.allowedClaims ?? []) sql.push(insert('oidc_client_claim', { client_id: c.clientId, claim }));
    for (const aud of clientAudiences) {
      if (!audiences[aud]) throw new Error(`${source}: la audiencia ${aud} de ${c.clientId} no existe en ${code}`);
      sql.push(insert('oidc_client_audience', { client_id: c.clientId, aud_id: audiences[aud] }));
    }
    created.push(`cliente ${c.clientId}${confidential ? ' (confidencial)' : ''}${c.firstParty ? ', propio' : ''}`);
  }
  const reg = app.selfRegistration;
  if (reg) {
    if (reg.enabled && !roles[reg.defaultRole])
      throw new Error(`${source}: el rol por defecto ${reg.defaultRole} no existe en ${code}`);
    sql.push(
      insert('oidc_app_self_registration', {
        app_id: appId,
        enabled: reg.enabled === true,
        default_role_id: roles[reg.defaultRole] ?? null,
        terms_version: text(reg.termsVersion),
        terms_url: text(reg.termsUrl),
      }),
    );
  }
  if (app.webhook) console.warn(`${source}: el webhook de ${code} no se siembra (su secreto no viaja); actívalo desde el portal.`);
  // Un usuario de prueba por rol, con el rol «user» global para el portal de cuenta.
  for (const [name, roleId] of Object.entries(roles))
    user(`${code.toLowerCase()}-${name}`, [globalRoles.user, roleId]);
}

for (const file of documents) {
  const document = JSON.parse(readFileSync(file, 'utf8'));
  if (document.formato !== 1) throw new Error(`${file}: formato no soportado (se espera 1)`);
  for (const app of document.apps ?? []) importApp(app, file);
}

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
sql.push(
  insert('oidc_key', {
    kid: randomUUID(),
    alg: 'RS256',
    active: true,
    published: true,
    public_pem: publicKey.export({ type: 'spki', format: 'pem' }),
    private_pem: seal(privateKey.export({ type: 'pkcs8', format: 'pem' }), 'auth-server/signing-key/v1'),
    created_at: new Date().toISOString().replace('T', ' ').replace('Z', ''),
  }),
);
if (pg) for (const table of ['oidc_app', 'oidc_aud', 'oidc_role']) sql.push(resync(table));
sql.push('COMMIT;', '');

mkdirSync(join(out, 'initdb'), { recursive: true });
mkdirSync(join(out, 'secrets'), { recursive: true });
writeFileSync(join(out, 'initdb', '02-seed.sql'), sql.join('\n'), { mode: 0o644 });
// Legibles por el usuario sin privilegios del contenedor (solo desarrollo).
writeFileSync(join(out, 'secrets', 'AUTH_KEY_ENCRYPTION_KEY'), kek.toString('base64'), { mode: 0o644 });
writeFileSync(join(out, 'secrets', 'AUTH_AUDIT_PEPPER'), randomBytes(32).toString('base64'), { mode: 0o644 });
writeFileSync(
  join(out, 'usuarios.txt'),
  [
    `# Entorno de desarrollo. Contraseña de los usuarios: ${given('DEV_USERS_PASSWORD') ? '(DEV_USERS_PASSWORD)' : password}`,
    `# Secreto de los clientes confidenciales: ${given('DEV_CLIENT_SECRET') ? '(DEV_CLIENT_SECRET)' : secret}`,
    ...created,
    '',
  ].join('\n'),
  { mode: 0o600 },
);
writeFileSync(join(out, '.hecho'), new Date().toISOString());
console.log(`Semilla de desarrollo escrita en ${out}: ${created.length} usuarios y clientes.`);
