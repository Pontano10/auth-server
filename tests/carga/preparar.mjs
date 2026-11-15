// Prepara los datos de un entorno de carga aislado: secretos nuevos, clave de firma, usuarios
// sintéticos (parte con TOTP), aplicaciones y clientes. Todo es desechable y se rehace en cada
// ensayo; nunca se carga en la base `auth` real.
//
//   node tests/carga/preparar.mjs <dir-trabajo> [--usuarios 2000] [--mfa 0.3] [--admins 5]
//        [--clientes 20] [--origen http://127.0.0.1:18094] [--esquema ruta/schema.sql]
//
// --esquema: el schema.sql de la imagen que se ensaya (por defecto, el de este checkout).
//
// Requiere Node 24.7 o superior (crypto.argon2Sync). Escribe en <dir-trabajo>:
//   initdb/01-schema.sql, initdb/02-datos.sql   esquema y datos para PostgreSQL
//   auth-server.env, database.env               secretos del stack (modo 600)
//   datos-k6.json                               credenciales sintéticas para k6 (modo 600)
import { argon2Sync, createCipheriv, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { copyFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const raiz = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const args = process.argv.slice(2);
const trabajo = args[0];
if (!trabajo || trabajo.startsWith('--')) {
  console.error('Uso: node tests/carga/preparar.mjs <dir-trabajo> [--usuarios N] [--mfa 0.3] [--admins N] [--clientes N] [--origen URL]');
  process.exit(2);
}
const opcion = (nombre, porDefecto) => {
  const i = args.indexOf(`--${nombre}`);
  return i > 0 && args[i + 1] ? args[i + 1] : porDefecto;
};
const USUARIOS = Number(opcion('usuarios', 2000));
const FRACCION_MFA = Number(opcion('mfa', 0.3));
const ADMINS = Number(opcion('admins', 5));
const CLIENTES = Number(opcion('clientes', 20));
const ORIGEN = opcion('origen', 'http://127.0.0.1:18094');
const EMISOR = `${ORIGEN}/auth-server`;
const CON_MFA = Math.round(USUARIOS * FRACCION_MFA);
const SIN_MFA = USUARIOS - CON_MFA;

// Argon2id con los parámetros del PasswordEncoder de auth-server (16, 32, 1, 65536, 3): cada login
// cuesta en el ensayo lo mismo que en el servidor real.
function argon2(valor) {
  const sal = randomBytes(16);
  const hash = argon2Sync('argon2id', {
    message: valor,
    nonce: sal,
    parallelism: 1,
    tagLength: 32,
    memory: 65536,
    passes: 3,
  });
  const b64 = (b) => b.toString('base64').replace(/=+$/, '');
  return `$argon2id$v=19$m=65536,t=3,p=1$${b64(sal)}$${b64(hash)}`;
}

const kek = randomBytes(32);
const pimienta = randomBytes(32).toString('base64');
const claveBd = randomBytes(18).toString('base64url');
const contrasena = `Carga-${randomBytes(9).toString('base64url')}!7a`;
const hashContrasena = argon2(contrasena);

// Mismo sobre que SecretEnvelope (formato heredado enc:v1, que el servidor sigue leyendo).
function sellar(valor, contexto) {
  const nonce = randomBytes(12);
  const cifrador = createCipheriv('aes-256-gcm', kek, nonce);
  cifrador.setAAD(Buffer.from(contexto, 'utf8'));
  const cifrado = Buffer.concat([cifrador.update(valor, 'utf8'), cifrador.final(), cifrador.getAuthTag()]);
  return 'enc:v1:' + Buffer.concat([nonce, cifrado]).toString('base64');
}

const ALFABETO = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32(bytes) {
  let bits = 0;
  let acumulado = 0;
  let salida = '';
  for (const byte of bytes) {
    acumulado = (acumulado << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      salida += ALFABETO[(acumulado >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) salida += ALFABETO[(acumulado << (5 - bits)) & 31];
  return salida;
}

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

const q = (v) =>
  v === null
    ? 'NULL'
    : typeof v === 'number' || typeof v === 'boolean'
      ? String(v).toUpperCase()
      : `'${String(v).replace(/'/g, "''")}'`;
const insertar = (tabla, fila) =>
  `INSERT INTO "${tabla}" (${Object.keys(fila).map((c) => `"${c}"`).join(', ')}) VALUES (${Object.values(fila).map(q).join(', ')});`;

const sql = [
  'BEGIN;',
  insertar('oidc_global_security_policy', { id: 1 }),
  insertar('oidc_app', { id: 1, code: 'GLOBAL', name: 'Identidad global' }),
  insertar('oidc_app', { id: 2, code: 'CARGA', name: 'Aplicación de carga' }),
  insertar('oidc_aud', { id: 1, app_id: 1, aud: 'GLOBAL_ADMIN', description: 'Administración' }),
  insertar('oidc_aud', { id: 2, app_id: 2, aud: 'CARGA_API', description: 'API de carga' }),
  insertar('oidc_role', { id: 1, app_id: 1, name: 'admin' }),
  insertar('oidc_role', { id: 2, app_id: 1, name: 'superadmin' }),
  insertar('oidc_role', { id: 3, app_id: 1, name: 'user' }),
  insertar('oidc_role', { id: 4, app_id: 2, name: 'usuario' }),
];

const id = (prefijo, n) => `00000000-0000-4000-${prefijo}-${String(n).padStart(12, '0')}`;
const mfa = [];
const filasUsuario = [];
const filasRol = [];
const filasTotp = [];
function usuario(userId, username, extra = {}) {
  filasUsuario.push(
    `(${[userId, username, hashContrasena, `${username}@example.test`, extra.requireMfa ?? false, extra.mfaMethod ?? null].map(q).join(', ')})`,
  );
}
for (let n = 1; n <= SIN_MFA; n++) {
  const userId = id('9000', n);
  usuario(userId, `carga-u${String(n).padStart(5, '0')}`);
  filasRol.push(`(${q(userId)}, 3)`, `(${q(userId)}, 4)`);
}
const ahora = new Date().toISOString();
for (let n = 1; n <= CON_MFA; n++) {
  const userId = id('9100', n);
  const username = `carga-m${String(n).padStart(5, '0')}`;
  const secreto = base32(randomBytes(20));
  usuario(userId, username, { requireMfa: true, mfaMethod: 'TOTP' });
  filasRol.push(`(${q(userId)}, 3)`, `(${q(userId)}, 4)`);
  filasTotp.push(`(${[userId, sellar(secreto, `totp:${userId}`), ahora, ahora].map(q).join(', ')})`);
  mfa.push({ u: username, s: secreto });
}
for (let n = 1; n <= ADMINS; n++) {
  const userId = id('9200', n);
  usuario(userId, `carga-admin${String(n).padStart(2, '0')}`);
  filasRol.push(`(${q(userId)}, 2)`);
}
// Inserciones por bloques: miles de usuarios cargan en segundos.
const porBloques = (cabecera, filas) => {
  for (let i = 0; i < filas.length; i += 500) sql.push(`${cabecera} VALUES\n${filas.slice(i, i + 500).join(',\n')};`);
};
porBloques('INSERT INTO "oidc_user" ("user_id", "username", "password_hash", "email", "require_mfa", "mfa_method")', filasUsuario);
porBloques('INSERT INTO "oidc_user_role" ("user_id", "role_id")', filasRol);
porBloques('INSERT INTO "oidc_user_totp" ("user_id", "secret", "created_at", "confirmed_at")', filasTotp);

function cliente({ clientId, app, confidencial, secretoHash = null, redirecciones = [], ambitos = [], concesiones = [], audiencias = [] }) {
  sql.push(
    insertar('oidc_client', {
      client_id: clientId,
      client_secret_hash: secretoHash,
      token_endpoint_auth_method: confidencial ? 'client_secret_basic' : 'none',
      require_pkce: true,
      confidential: confidencial,
      // Tokens largos: el ensayo de resistencia (1 h) no debe medir caducidades.
      access_token_ttl: 7200,
      id_token_ttl: 300,
      refresh_token_ttl: 86400,
      app_id: app,
    }),
  );
  for (const uri of redirecciones) sql.push(insertar('oidc_client_redirect_uri', { id: randomUUID(), client_id: clientId, uri }));
  for (const scope of ambitos) sql.push(insertar('oidc_client_scope', { id: randomUUID(), client_id: clientId, scope }));
  for (const grant_type of concesiones) sql.push(insertar('oidc_client_grant', { id: randomUUID(), client_id: clientId, grant_type }));
  for (const aud_id of audiencias) sql.push(insertar('oidc_client_audience', { client_id: clientId, aud_id }));
}

// Clientes «web» confidenciales como el BFF de Gestión. El servidor limita /token e /introspect por
// cliente confidencial (120 y 600 por minuto): con un solo cliente se mide ese tope; repartiendo la
// carga entre varios se mide la capacidad del servidor.
const callback = `${ORIGEN}/carga/callback`;
const secretoWeb = randomBytes(24).toString('base64url');
const hashWeb = argon2(secretoWeb);
const web = [];
for (let n = 1; n <= CLIENTES; n++) {
  const clientId = `carga-web-${String(n).padStart(2, '0')}`;
  web.push(clientId);
  cliente({
    clientId,
    app: 2,
    confidencial: true,
    secretoHash: hashWeb,
    redirecciones: [callback],
    ambitos: ['openid', 'profile', 'email', 'offline_access'],
    concesiones: ['authorization_code', 'refresh_token'],
    audiencias: [2],
  });
}
// Portal de usuario y administración: cliente público con audiencia GLOBAL_ADMIN.
cliente({
  clientId: 'carga-portal',
  app: 1,
  confidencial: false,
  redirecciones: [callback],
  ambitos: ['openid', 'profile', 'email'],
  concesiones: ['authorization_code'],
  audiencias: [1],
});
// Servidor de recursos que introspecciona los tokens de carga-web-*.
const secretoApi = randomBytes(24).toString('base64url');
const api = [];
for (let n = 1; n <= CLIENTES; n++) {
  const clientId = `carga-api-${String(n).padStart(2, '0')}`;
  api.push(clientId);
  cliente({ clientId, app: 2, confidencial: true, secretoHash: argon2(secretoApi), audiencias: [2] });
}

sql.push(
  insertar('oidc_key', {
    kid: randomUUID(),
    alg: 'RS256',
    active: true,
    published: true,
    public_pem: publicKey.export({ type: 'spki', format: 'pem' }),
    private_pem: sellar(privateKey.export({ type: 'pkcs8', format: 'pem' }), 'auth-server/signing-key/v1'),
    created_at: ahora,
  }),
);
for (const tabla of ['oidc_app', 'oidc_aud', 'oidc_role'])
  sql.push(`SELECT setval(pg_get_serial_sequence('${tabla}', 'id'), (SELECT max(id) FROM "${tabla}"));`);
sql.push('COMMIT;', '');

mkdirSync(join(trabajo, 'initdb'), { recursive: true });
copyFileSync(opcion('esquema', join(raiz, 'apps', 'auth-server', 'db', 'schema.sql')), join(trabajo, 'initdb', '01-schema.sql'));
writeFileSync(join(trabajo, 'initdb', '02-datos.sql'), sql.join('\n'), { mode: 0o644 });
writeFileSync(
  join(trabajo, 'auth-server.env'),
  [
    `AUTH_DB_PASSWORD=${claveBd}`,
    `AUTH_AUDIT_PEPPER=${pimienta}`,
    `AUTH_KEY_ENCRYPTION_KEY=${kek.toString('base64')}`,
    '',
  ].join('\n'),
  { mode: 0o600 },
);
writeFileSync(join(trabajo, 'database.env'), `POSTGRES_PASSWORD=${claveBd}\n`, { mode: 0o600 });
writeFileSync(
  join(trabajo, 'datos-k6.json'),
  JSON.stringify(
    {
      emisor: EMISOR,
      callback,
      contrasena,
      usuarios: { sinMfa: SIN_MFA, admins: ADMINS },
      mfa,
      web: { clientes: web, secreto: secretoWeb },
      api: { clientes: api, secreto: secretoApi },
      portal: 'carga-portal',
    },
    null,
    1,
  ),
  { mode: 0o600 },
);
console.log(`Datos de carga en ${trabajo}: ${SIN_MFA} usuarios sin MFA, ${CON_MFA} con TOTP, ${ADMINS} admins, ${CLIENTES} clientes web.`);
