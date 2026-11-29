import {
  ClientResponse,
  GlobalSecurityPolicyResponse,
  LoginMethodsView,
  MfaFactorId,
  MfaPolicySetting,
  MfaPolicyView,
  SecurityPolicyConfigResponse,
  SessionSecurityResponse,
} from '../../services/admin-api.service';

export type AsvsScope = 'global' | 'app' | 'client';

/**
 * Effective settings the evaluation reads for one scope (global, application or client).
 * Mirrors docs/security/asvs-ajustes.csv. Password strength is always global (one password
 * per user); limits, MFA, sign-in methods and session resolve client > app > global, as the
 * server resolves them for a sign-in (P1.4-A, DA-35).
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
  /**
   * False for a client that only uses client_credentials: nobody signs in through it, so the
   * rules about people (password, MFA, session, e-mail) do not apply. Absent means true.
   */
  person?: boolean;
  /** MFA required for this scope, global caps included. */
  requireMfa: boolean;
  /** Second-factor methods a sign-in may use (policy methods at or above the minimum level). */
  mfaMethods?: MfaFactorId[];
  /** Every accepted second factor is phishing-resistant and hardware-bound (level 3). */
  mfaPhishingResistant?: boolean;
  /** One-time e-mail code offered as a sign-in method in this scope. */
  emailLogin: boolean;
  /** MFA is required and the e-mail code is one of the accepted second factors. */
  emailMfa: boolean;
  /** Only for the client scope: access tokens bound to the client's key with DPoP (RFC 9449). */
  dpop?: boolean;
  /** Only for the client scope: authorization requests only through PAR (RFC 9126). */
  par?: boolean;
  /**
   * How long a person can stay signed in: the longer of the single sign-on session (after the
   * server ceiling) and the application session kept by refresh tokens.
   */
  sessionMaxSeconds: number;
  sessionIdleSeconds: number;
  /** Which layer sets the value above, when the two differ («sesión de la aplicación»). */
  sessionMaxLayer?: string;
  sessionIdleLayer?: string;
  /** Absolute lifetime of the refresh token (application session); client scope only. */
  refreshMaxSeconds?: number;
  /** Only for the client scope: OAuth settings of that client. */
  client?: Pick<
    ClientResponse,
    'confidential' | 'requirePkce' | 'grantTypes' | 'refreshTokenTtl' | 'tokenEndpointAuthMethod'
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

const hours = (s: number) =>
  s >= 2 * 86400 && s % 86400 === 0
    ? `${s / 86400} días`
    : s % 3600 === 0
      ? `${s / 3600} h`
      : `${Math.round(s / 60)} min`;
const composition = (i: AsvsInput) =>
  [
    i.password.pwdRequireUpper && 'mayúscula',
    i.password.pwdRequireLower && 'minúscula',
    i.password.pwdRequireDigit && 'número',
    i.password.pwdRequireSymbol && 'símbolo',
  ].filter((x): x is string => !!x);
const isClient = (i: AsvsInput) => !!i.client;
/** Rules about how a person signs in; a machine-only client has none. */
const forPerson = (i: AsvsInput) => i.person !== false;
const layer = (name?: string) => (name ? ` (${name})` : '');
const MFA_SHORT: Record<MfaFactorId, string> = {
  EMAIL_CODE: 'correo',
  SMS_CODE: 'SMS',
  COORDINATE_CARD: 'tarjeta de coordenadas',
  TOTP: 'app autenticadora',
  PUSH: 'push',
  WEBAUTHN_PLATFORM: 'passkey del dispositivo',
  WEBAUTHN_KEY: 'llave de seguridad',
};
const grants = (i: AsvsInput) => i.client?.grantTypes ?? [];
const has = (i: AsvsInput, g: string) => grants(i).includes(g);
/** The server enforces PKCE S256 for public clients even if the flag is off. */
const pkce = (i: AsvsInput) => !!i.client && (i.client.requirePkce || !i.client.confidential);
const refreshMax = (i: AsvsInput) => i.refreshMaxSeconds ?? i.client?.refreshTokenTtl ?? 0;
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
    applies: forPerson,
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
    applies: forPerson,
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
    applies: forPerson,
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
    applies: forPerson,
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
    applies: forPerson,
    setting: 'MFA · exigir segundo factor (o topes globales)',
    target: 'Activado',
    met: (i) => i.requireMfa,
    actual: (i) => (i.requireMfa ? 'Activado' : 'Desactivado'),
  },
  {
    id: 'v5.0.0-6.2.10',
    level: 2,
    title: 'Contraseña sin caducidad periódica',
    applies: forPerson,
    setting: 'Límites · caducidad de la contraseña (días)',
    target: '0 (no caduca)',
    met: (i) => i.limits.pwdMaxAgeDays === 0,
    actual: (i) => (i.limits.pwdMaxAgeDays === 0 ? 'No caduca' : `${i.limits.pwdMaxAgeDays} días`),
  },
  {
    id: 'v5.0.0-6.6.3',
    level: 2,
    title: 'Límite de intentos de códigos de segundo factor',
    applies: forPerson,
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
    setting: 'Sesión · duración máxima del inicio único y de la sesión de la aplicación',
    target: '24 h o menos (L3: 12 h)',
    why: 'Cuenta la más larga de las dos: mientras la aplicación pueda renovar sus tokens, la persona sigue dentro sin volver a identificarse.',
    applies: forPerson,
    met: (i) => i.sessionMaxSeconds <= 24 * 3600,
    actual: (i) => hours(i.sessionMaxSeconds) + layer(i.sessionMaxLayer),
  },
  {
    id: 'v5.0.0-7.3.1',
    level: 2,
    title: 'Inactividad de la sesión',
    setting: 'Sesión · inactividad del inicio único y de la sesión de la aplicación',
    target: '30 min o menos (L3: 15 min)',
    applies: forPerson,
    met: (i) => i.sessionIdleSeconds <= 30 * 60,
    actual: (i) => hours(i.sessionIdleSeconds) + layer(i.sessionIdleLayer),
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
    setting: 'Sesión · duración máxima de la sesión de la aplicación',
    target: 'Mayor que 0 (la rotación no la alarga)',
    applies: (i) => isClient(i) && has(i, 'refresh_token'),
    met: (i) => refreshMax(i) > 0,
    actual: (i) => (refreshMax(i) > 0 ? hours(refreshMax(i)) : 'Sin caducidad'),
  },
  {
    id: 'v5.0.0-7.3.2-l3',
    level: 3,
    title: 'Duración máxima de la sesión (alta garantía)',
    setting: 'Sesión · duración máxima del inicio único y de la sesión de la aplicación',
    target: '12 h o menos',
    applies: forPerson,
    met: (i) => i.sessionMaxSeconds <= 12 * 3600,
    actual: (i) => hours(i.sessionMaxSeconds) + layer(i.sessionMaxLayer),
  },
  {
    id: 'v5.0.0-7.3.1-l3',
    level: 3,
    title: 'Inactividad de la sesión (alta garantía)',
    setting: 'Sesión · inactividad del inicio único y de la sesión de la aplicación',
    target: '15 min o menos',
    applies: forPerson,
    met: (i) => i.sessionIdleSeconds <= 15 * 60,
    actual: (i) => hours(i.sessionIdleSeconds) + layer(i.sessionIdleLayer),
  },
  {
    id: 'v5.0.0-6.3.3-l3',
    level: 3,
    title: 'Segundo factor resistente al phishing (alta garantía)',
    setting: 'MFA · métodos aceptados y nivel mínimo',
    target: 'MFA obligatorio y solo llaves de seguridad o passkeys (nivel mínimo Alto)',
    why: 'En el nivel 3 uno de los factores debe ser un dispositivo que no se deja engañar por una web falsa. Si se acepta también otro método, quien entra puede elegir el más débil.',
    applies: forPerson,
    met: (i) => i.requireMfa && !!i.mfaPhishingResistant,
    actual: (i) =>
      !i.requireMfa
        ? 'MFA no obligatorio'
        : (i.mfaMethods ?? []).map((m) => MFA_SHORT[m] ?? m).join(', ') || 'Sin métodos',
  },
  {
    id: 'v5.0.0-6.3.6',
    level: 3,
    title: 'El correo no es un factor de autenticación',
    applies: forPerson,
    setting: 'Métodos de inicio · código por correo, y MFA · métodos aceptados',
    target: 'Ni inicio por correo ni el correo como segundo factor',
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
  session: Pick<
    SessionSecurityResponse,
    | 'enforcedMaxSeconds'
    | 'effectiveIdleSeconds'
    | 'effectiveAppMaxSeconds'
    | 'effectiveAppIdleSeconds'
    | 'machine'
  >;
  /** Unified MFA policy of the scope (P2.25): methods, minimum level and factors. */
  mfa: Pick<MfaPolicyView, 'effective' | 'catalog' | 'guardrailRequireMfa'>;
  /** Sign-in methods of the scope. */
  loginMethods: Pick<LoginMethodsView, 'effective'>;
  /**
   * Only with a person in context: the MFA policies of the roles that person holds. They only
   * harden (DA-25); the scope panels have no person, so they leave it out and measure someone
   * without an administration role.
   */
  roles?: MfaPolicySetting[];
  appCode?: string;
  client?: ClientResponse | null;
  /** Client scope: DPoP requirement of the client. */
  dpop?: { dpopBoundAccessTokens: boolean } | null;
  /** Client scope: PAR requirement of the client. */
  par?: { requirePushedAuthorizationRequests: boolean } | null;
};

/**
 * Builds the input for one scope from the values the server applies to a sign-in
 * (MfaPolicyService.plan): MFA is required when the scope, the limits, the client, a global
 * cap or a role asks for it, or when the policy asks for more than one factor or a minimum
 * level above 1. Sessions use the longer of the single sign-on session, after the server
 * ceiling, and the application session (refresh tokens), when the client can refresh.
 */
export function asvsInput(scope: AsvsScope, s: AsvsSources): AsvsInput {
  const limits = scope === 'global' || !s.effective ? s.global : s.effective;
  const isClientScope = scope === 'client';
  const client = isClientScope ? (s.client ?? null) : null;
  const person = !(isClientScope && s.session.machine);
  const roles = s.roles ?? [];
  const mfa = s.mfa.effective;
  const minLevel = Math.max(mfa.minLevel, ...roles.map((r) => r.minLevel ?? 1));
  const factors = Math.max(mfa.factors, ...roles.map((r) => r.factors ?? 1));
  const catalog = new Map(s.mfa.catalog.map((c) => [c.id, c]));
  const mfaMethods = mfa.allowed.filter((id) => {
    const entry = catalog.get(id);
    return !!entry && entry.available && entry.level >= minLevel;
  });
  const requireMfa =
    mfa.requireMfa ||
    s.mfa.guardrailRequireMfa ||
    !!s.global.guardrails?.requireMfa ||
    !!(scope !== 'global' && s.effective?.requireMfa) ||
    !!client?.requireMfa ||
    roles.some((r) => r.requireMfa === true) ||
    factors > 1 ||
    minLevel > 1;
  const mfaPhishingResistant =
    mfaMethods.length > 0 &&
    mfaMethods.every((id) => {
      const entry = catalog.get(id);
      return !!entry?.phishingResistant && entry.level >= 3;
    });
  // Without refresh tokens the application session never outlives single sign-on.
  const refreshes = !client || (client.grantTypes ?? []).includes('refresh_token');
  const sso = { max: s.session.enforcedMaxSeconds, idle: s.session.effectiveIdleSeconds };
  const app = { max: s.session.effectiveAppMaxSeconds, idle: s.session.effectiveAppIdleSeconds };
  const longer = (k: 'max' | 'idle') => {
    if (!refreshes || app[k] <= sso[k]) return { seconds: sso[k], layer: undefined };
    return { seconds: app[k], layer: 'sesión de la aplicación' };
  };
  const max = longer('max');
  const idle = longer('idle');
  return {
    password: s.global,
    limits,
    person,
    requireMfa,
    mfaMethods,
    mfaPhishingResistant,
    emailLogin: s.loginMethods.effective.allowed.includes('EMAIL_CODE'),
    emailMfa: requireMfa && mfaMethods.includes('EMAIL_CODE'),
    sessionMaxSeconds: max.seconds,
    sessionIdleSeconds: idle.seconds,
    sessionMaxLayer: max.layer,
    sessionIdleLayer: idle.layer,
    refreshMaxSeconds: isClientScope ? s.session.effectiveAppMaxSeconds : undefined,
    client,
    dpop: isClientScope ? !!s.dpop?.dpopBoundAccessTokens : undefined,
    par: isClientScope ? !!s.par?.requirePushedAuthorizationRequests : undefined,
  };
}
