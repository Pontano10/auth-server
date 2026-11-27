import {
  ClientResponse,
  EmailLoginScope,
  GlobalSecurityPolicyResponse,
  SecurityPolicyConfigResponse,
} from '../../services/admin-api.service';

export type AsvsScope = 'global' | 'app' | 'client';

/**
 * Effective settings the evaluation reads for one scope (global, application or client).
 * Mirrors docs/security/asvs-ajustes.csv. Password strength is always global (one password
 * per user); limits, MFA, session and e-mail login resolve client > app > global.
 */
export type AsvsInput = {
  password: Pick<
    GlobalSecurityPolicyResponse,
    | 'pwdMinLength'
    | 'pwdMaxLength'
    | 'pwdRequireUpper'
    | 'pwdRequireLower'
    | 'pwdRequireDigit'
    | 'pwdRequireSymbol'
  >;
  limits: Pick<
    SecurityPolicyConfigResponse,
    'maxPwdAttempts' | 'maxMfaAttempts' | 'lockMfaMinutes' | 'pwdMaxAgeDays'
  >;
  /** MFA required for this scope, global caps included. */
  requireMfa: boolean;
  /** One-time e-mail code login usable in this scope. */
  emailLogin: boolean;
  /**
   * The mailed code can be the second factor: MFA is required, the scope accepts the e-mail
   * factor (client > app > global switch) and no stronger method is fixed (the server falls
   * back to EMAIL_CODE, MfaPolicyService.preferredMethod).
   */
  emailMfa: boolean;
  /** Only for the client scope: access tokens bound to the client's key with DPoP (RFC 9449). */
  dpop?: boolean;
  /** Only for the client scope: authorization requests only through PAR (RFC 9126). */
  par?: boolean;
  sessionMaxSeconds: number;
  sessionIdleSeconds: number;
  /** Only for the client scope: OAuth settings of that client. */
  client?: Pick<
    ClientResponse,
    | 'confidential'
    | 'requirePkce'
    | 'grantTypes'
    | 'refreshTokenTtl'
    | 'tokenEndpointAuthMethod'
    | 'mfaMethod'
  > | null;
};

export type AsvsRule = {
  id: string;
  level: 1 | 2 | 3;
  title: string;
  setting: string;
  /** Required value, shown when the rule is not met. */
  target: string;
  /** Plain-language reason behind the requirement, shown next to it in the panel. */
  why?: string;
  /** Rules without it apply to every scope; OAuth rules apply only to a client. */
  applies?: (i: AsvsInput) => boolean;
  met: (i: AsvsInput) => boolean;
  actual: (i: AsvsInput) => string;
};

const hours = (s: number) => (s % 3600 === 0 ? `${s / 3600} h` : `${Math.round(s / 60)} min`);
const composition = (i: AsvsInput) =>
  [
    i.password.pwdRequireUpper && 'mayúscula',
    i.password.pwdRequireLower && 'minúscula',
    i.password.pwdRequireDigit && 'número',
    i.password.pwdRequireSymbol && 'símbolo',
  ].filter((x): x is string => !!x);
const minutes = (s: number) => `${Math.round(s / 60)} min`;
const isClient = (i: AsvsInput) => !!i.client;
const grants = (i: AsvsInput) => i.client?.grantTypes ?? [];
const has = (i: AsvsInput, g: string) => grants(i).includes(g);
/** The server enforces PKCE S256 for public clients even if the flag is off. */
const pkce = (i: AsvsInput) => !!i.client && (i.client.requirePkce || !i.client.confidential);
const LEGACY_GRANTS = ['implicit', 'password'];
const AUTH_METHODS: Record<string, string> = {
  client_secret_basic: 'secreto (Basic)',
  client_secret_post: 'secreto (POST)',
  private_key_jwt: 'clave privada (private_key_jwt)',
  none: 'ninguna (cliente público)',
};

/** Only controls whose ASVS requirement maps directly to a setting. Not a conformance claim. */
export const ASVS_RULES: readonly AsvsRule[] = [
  {
    id: 'v5.0.0-6.2.1',
    level: 1,
    title: 'Longitud mínima de contraseña',
    setting: 'Contraseñas (global) · longitud mínima',
    target: '8 caracteres o más',
    why: 'La longitud es lo que más protege una contraseña. ASVS pide 8 como mínimo; si no hay MFA obligatorio conviene 15.',
    met: (i) => i.password.pwdMinLength >= 8,
    actual: (i) => `${i.password.pwdMinLength} caracteres`,
  },
  {
    id: 'v5.0.0-6.2.9',
    level: 1,
    title: 'Contraseñas largas admitidas',
    setting: 'Contraseñas (global) · longitud máxima',
    target: '64 caracteres o más',
    why: 'Permite frases de contraseña y gestores de contraseñas sin recortarlas.',
    met: (i) => i.password.pwdMaxLength >= 64,
    actual: (i) => `${i.password.pwdMaxLength} caracteres`,
  },
  {
    id: 'v5.0.0-6.2.5',
    level: 1,
    title: 'Contraseñas sin reglas de composición',
    setting: 'Contraseñas (global) · exigir mayúscula, minúscula, número y símbolo',
    target: 'Todas desactivadas',
    why: 'ASVS prohíbe obligar a usar mayúsculas, números o símbolos: la gente acaba con patrones previsibles (Verano2026!) que no son más seguros. Lo que protege es la longitud y rechazar contraseñas filtradas.',
    met: (i) => composition(i).length === 0,
    actual: (i) => (composition(i).length === 0 ? 'Sin reglas' : composition(i).join(', ')),
  },
  {
    id: 'v5.0.0-6.3.1',
    level: 1,
    title: 'Límite de intentos de contraseña',
    setting: 'Límites · intentos de contraseña antes de bloquear',
    target: '10 intentos o menos',
    met: (i) => i.limits.maxPwdAttempts > 0 && i.limits.maxPwdAttempts <= 10,
    actual: (i) => `${i.limits.maxPwdAttempts} intentos`,
  },
  {
    id: 'v5.0.0-10.4.4',
    level: 1,
    title:
      'Sin flujos OAuth obsoletos (comprobación parcial: no mide si cada concesión hace falta)',
    setting: 'Cliente · tipos de concesión',
    target: 'Ni implicit ni password',
    applies: isClient,
    met: (i) => !grants(i).some((g) => LEGACY_GRANTS.includes(g)),
    actual: (i) => grants(i).join(', ') || 'ninguno',
  },
  {
    id: 'v5.0.0-6.3.3',
    level: 2,
    title: 'Segundo factor obligatorio',
    setting: 'Límites · MFA obligatorio (o topes globales)',
    target: 'Activado',
    met: (i) => i.requireMfa,
    actual: (i) => (i.requireMfa ? 'Activado' : 'Desactivado'),
  },
  {
    id: 'v5.0.0-6.2.10',
    level: 2,
    title: 'Contraseña sin caducidad periódica',
    setting: 'Límites · caducidad de la contraseña (días)',
    target: '0 (no caduca)',
    met: (i) => i.limits.pwdMaxAgeDays === 0,
    actual: (i) => (i.limits.pwdMaxAgeDays === 0 ? 'No caduca' : `${i.limits.pwdMaxAgeDays} días`),
  },
  {
    id: 'v5.0.0-6.6.3',
    level: 2,
    title: 'Límite de intentos de códigos de segundo factor',
    setting: 'Límites · intentos de MFA y bloqueo de MFA',
    target: '10 intentos o menos y bloqueo mayor que 0 min',
    met: (i) =>
      i.limits.maxMfaAttempts > 0 && i.limits.maxMfaAttempts <= 10 && i.limits.lockMfaMinutes > 0,
    actual: (i) => `${i.limits.maxMfaAttempts} intentos, bloqueo ${i.limits.lockMfaMinutes} min`,
  },
  {
    id: 'v5.0.0-7.3.2',
    level: 2,
    title: 'Duración máxima de la sesión',
    setting: 'Sesión · duración máxima',
    target: '24 h o menos (L3: 12 h)',
    met: (i) => i.sessionMaxSeconds <= 24 * 3600,
    actual: (i) => hours(i.sessionMaxSeconds),
  },
  {
    id: 'v5.0.0-7.3.1',
    level: 2,
    title: 'Inactividad de la sesión',
    setting: 'Sesión · inactividad',
    target: '30 min o menos (L3: 15 min)',
    met: (i) => i.sessionIdleSeconds <= 30 * 60,
    actual: (i) => minutes(i.sessionIdleSeconds),
  },
  {
    id: 'v5.0.0-10.4.6',
    level: 2,
    title: 'PKCE obligatorio en el flujo con código (protege el código de autorización)',
    setting: 'Cliente · exigir PKCE',
    target: 'Activado (los clientes públicos lo llevan siempre)',
    applies: (i) => isClient(i) && has(i, 'authorization_code'),
    met: pkce,
    actual: (i) => (pkce(i) ? 'Exigido (S256)' : 'No exigido'),
  },
  {
    id: 'v5.0.0-10.4.8',
    level: 2,
    title: 'Caducidad absoluta del token de renovación (refresh token)',
    setting: 'Cliente · vida del token de renovación',
    target: 'Mayor que 0 (la rotación no la alarga)',
    applies: (i) => isClient(i) && has(i, 'refresh_token'),
    met: (i) => (i.client?.refreshTokenTtl ?? 0) > 0,
    actual: (i) => hours(i.client?.refreshTokenTtl ?? 0),
  },
  {
    id: 'v5.0.0-7.3.2-l3',
    level: 3,
    title: 'Duración máxima de la sesión (alta garantía)',
    setting: 'Sesión · duración máxima',
    target: '12 h o menos',
    met: (i) => i.sessionMaxSeconds <= 12 * 3600,
    actual: (i) => hours(i.sessionMaxSeconds),
  },
  {
    id: 'v5.0.0-7.3.1-l3',
    level: 3,
    title: 'Inactividad de la sesión (alta garantía)',
    setting: 'Sesión · inactividad',
    target: '15 min o menos',
    met: (i) => i.sessionIdleSeconds <= 15 * 60,
    actual: (i) => minutes(i.sessionIdleSeconds),
  },
  {
    id: 'v5.0.0-6.3.6',
    level: 3,
    title: 'El correo no es un factor de autenticación',
    setting: 'Entrar con un código por correo y aceptar el correo como segundo paso',
    target: 'Los dos apagados (o un segundo factor fijado que no sea el correo)',
    met: (i) => !i.emailLogin && !i.emailMfa,
    actual: (i) =>
      [
        i.emailLogin && 'inicio por correo activado',
        i.emailMfa && 'el segundo factor puede ser el correo',
      ]
        .filter(Boolean)
        .join('; ') || 'El correo no es factor',
  },
  {
    id: 'v5.0.0-10.4.16',
    level: 3,
    title: 'Autenticación fuerte del cliente',
    setting: 'Cliente · confidencial y método de autenticación',
    target: 'Confidencial con private_key_jwt',
    applies: isClient,
    met: (i) => !!i.client?.confidential && i.client.tokenEndpointAuthMethod === 'private_key_jwt',
    actual: (i) => AUTH_METHODS[i.client?.tokenEndpointAuthMethod ?? 'none'] ?? '-',
  },
  {
    id: 'v5.0.0-10.4.14',
    level: 3,
    title: 'Tokens ligados a quien los recibe (DPoP o mTLS)',
    setting: 'Cliente · Exigir DPoP',
    target: 'Tokens con prueba de posesión (DPoP)',
    applies: isClient,
    met: (i) => !!i.dpop,
    actual: (i) =>
      i.dpop ? 'Tokens ligados con DPoP' : 'Tokens al portador (sin prueba de posesión)',
  },
  {
    id: 'v5.0.0-10.4.13',
    level: 3,
    title: 'Autorización solo con PAR',
    setting: 'Cliente · Exigir PAR',
    target: 'Cada inicio de sesión empieza con una petición empujada (PAR)',
    why: 'Los parámetros de la petición viajan por el canal trasero y no se pueden cambiar en el navegador.',
    applies: (i) => isClient(i) && has(i, 'authorization_code'),
    met: (i) => !!i.par,
    actual: (i) => (i.par ? 'PAR obligatorio' : 'Se admite /authorize sin PAR'),
  },
];

export type AsvsResult = {
  /** Highest level whose applicable rules are all met; 0 if some L1 rule fails. */
  level: 0 | 1 | 2 | 3;
  rows: { rule: AsvsRule; met: boolean; actual: string }[];
  /** Unmet rules that block the next level and can be fixed with a setting. */
  missing: { rule: AsvsRule; actual: string }[];
};

/** Public control id: the "-l3" suffix only tells apart the stricter variant of a rule. */
export const controlId = (rule: AsvsRule) => rule.id.replace(/-l3$/, '').replace(/^v5\.0\.0-/, '');

export function evaluateAsvs(input: AsvsInput): AsvsResult {
  const rows = ASVS_RULES.filter((rule) => !rule.applies || rule.applies(input)).map((rule) => ({
    rule,
    met: rule.met(input),
    actual: rule.actual(input),
  }));
  let level: 0 | 1 | 2 | 3 = 0;
  for (const n of [1, 2, 3] as const) {
    if (rows.filter((r) => r.rule.level <= n).every((r) => r.met)) level = n;
    else break;
  }
  const next = Math.min(level + 1, 3);
  const missing =
    level === 3
      ? []
      : rows
          .filter((r) => r.rule.level <= next && !r.met)
          .map(({ rule, actual }) => ({ rule, actual }));
  return { level, rows, missing };
}

/** Responses the panel loads; the scope decides which of them are present. */
export type AsvsSources = {
  global: GlobalSecurityPolicyResponse;
  /** Effective limits of the app or client (absent for the global scope). */
  effective?: SecurityPolicyConfigResponse | null;
  session: { effectiveMaxSeconds: number; effectiveIdleSeconds: number };
  emailOverrides?: EmailLoginScope[];
  /** Exceptions to the global "e-mail code as second factor" switch. */
  emailMfaOverrides?: EmailLoginScope[];
  appCode?: string;
  client?: ClientResponse | null;
  /** Client scope: DPoP requirement of the client. */
  dpop?: { dpopBoundAccessTokens: boolean } | null;
  /** Client scope: PAR requirement of the client. */
  par?: { requirePushedAuthorizationRequests: boolean } | null;
};

/**
 * Builds the input for one scope. E-mail login: the global switch is the master; a client
 * override beats its application's one (docs/EMAIL_LOGIN.md). E-mail as second factor resolves
 * client > app > global.
 */
export function asvsInput(scope: AsvsScope, s: AsvsSources): AsvsInput {
  const limits = scope === 'global' || !s.effective ? s.global : s.effective;
  const scopedIn = (list?: EmailLoginScope[]) => {
    const find = (kind: 'app' | 'client', code?: string) =>
      code ? list?.find((o) => o.scope === kind && o.code === code) : undefined;
    return (
      (scope === 'client' ? find('client', s.client?.clientId) : undefined) ??
      (scope !== 'global' ? find('app', s.client?.appCode ?? s.appCode) : undefined)
    );
  };
  const scoped = scopedIn(s.emailOverrides);
  // E-mail as second factor: the most specific exception wins over the global switch.
  const mfaScoped = scopedIn(s.emailMfaOverrides);
  const emailFactor = mfaScoped ? mfaScoped.enabled : s.global.emailMfaEnabled !== false;
  const emailLogin = !!s.global.emailLoginEnabled && (scoped ? scoped.enabled : true);
  const requireMfa =
    !!s.global.guardrails?.requireMfa ||
    !!(scope !== 'global' && s.effective?.requireMfa) ||
    !!(scope === 'client' && s.client?.requireMfa);
  // Only a client fixes its MFA method; elsewhere the e-mail fallback is assumed.
  const method = scope === 'client' ? (s.client?.mfaMethod ?? null) : null;
  const emailMfa =
    requireMfa && emailFactor && (!method || method === 'NONE' || method === 'EMAIL_CODE');
  return {
    password: s.global,
    limits,
    requireMfa,
    emailLogin,
    emailMfa,
    sessionMaxSeconds: s.session.effectiveMaxSeconds,
    sessionIdleSeconds: s.session.effectiveIdleSeconds,
    client: scope === 'client' ? (s.client ?? null) : null,
    dpop: scope === 'client' ? !!s.dpop?.dpopBoundAccessTokens : undefined,
    par: scope === 'client' ? !!s.par?.requirePushedAuthorizationRequests : undefined,
  };
}
