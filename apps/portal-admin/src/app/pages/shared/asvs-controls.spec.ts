import {
  ClientResponse,
  GlobalSecurityPolicyResponse,
  MfaCatalogEntry,
  MfaPolicyResolved,
  SecurityPolicyConfigResponse,
} from '../../services/admin-api.service';
import { AsvsInput, AsvsSources, asvsInput, controlId, evaluateAsvs } from './asvs-controls';

const base = (over: Partial<AsvsInput> = {}): AsvsInput => ({
  password: {
    pwdMinLength: 12,
    pwdMaxLength: 128,
    pwdRequireUpper: false,
    pwdRequireLower: false,
    pwdRequireDigit: false,
    pwdRequireSymbol: false,
  },
  limits: { maxPwdAttempts: 5, maxMfaAttempts: 5, lockMfaMinutes: 15, pwdMaxAgeDays: 0 },
  requireMfa: true,
  mfaMethods: ['WEBAUTHN_KEY'],
  mfaPhishingResistant: true,
  emailLogin: false,
  emailMfa: false,
  sessionMaxSeconds: 12 * 3600,
  sessionIdleSeconds: 15 * 60,
  ...over,
});

const client = (over: Partial<ClientResponse> = {}): ClientResponse =>
  ({
    clientId: 'web',
    appCode: 'shop',
    confidential: true,
    requirePkce: true,
    accessTokenTtl: 300,
    idTokenTtl: 300,
    refreshTokenTtl: 86400,
    requireMfa: false,
    redirectUris: [],
    postLogoutRedirectUris: [],
    scopes: [],
    grantTypes: ['authorization_code', 'refresh_token'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    tokenEndpointAuthSigningAlg: 'RS256',
    ...over,
  }) as ClientResponse;

const ids = (r: ReturnType<typeof evaluateAsvs>) => r.missing.map((m) => m.rule.id);

describe('evaluateAsvs', () => {
  it('llega a L3 en el ámbito global cuando se cumplen todos los ajustes', () => {
    const r = evaluateAsvs(base());
    expect(r.level).toBe(3);
    expect(r.missing).toEqual([]);
  });

  it('stays at L1 when session limits only meet the L1 rules and lists what blocks L2', () => {
    const r = evaluateAsvs(base({ sessionMaxSeconds: 7 * 86400, sessionIdleSeconds: 3600 }));
    expect(r.level).toBe(1);
    expect(ids(r)).toEqual(['v5.0.0-7.3.2', 'v5.0.0-7.3.1']);
  });

  it('exige el segundo factor para L2 y un límite de intentos para L1', () => {
    const noMfa = evaluateAsvs(base({ requireMfa: false }));
    expect(noMfa.level).toBe(1);
    expect(ids(noMfa)).toEqual(['v5.0.0-6.3.3']);
    const noLimit = evaluateAsvs(base({ limits: { ...base().limits, maxPwdAttempts: 0 } }));
    expect(noLimit.level).toBe(0);
  });

  it('penaliza las reglas de composición de contraseña (6.2.5) y las lista', () => {
    const r = evaluateAsvs(
      base({ password: { ...base().password, pwdRequireUpper: true, pwdRequireDigit: true } }),
    );
    expect(r.level).toBe(0);
    expect(r.missing[0].rule.id).toBe('v5.0.0-6.2.5');
    expect(r.missing[0].actual).toBe('mayúscula, número');
    expect(r.missing[0].rule.why).toContain('longitud');
  });

  it('is below L1 when a password rule fails', () => {
    const r = evaluateAsvs(base({ password: { ...base().password, pwdMinLength: 6 } }));
    expect(r.level).toBe(0);
    expect(r.missing[0].rule.id).toBe('v5.0.0-6.2.1');
  });

  it('exige que la contraseña no caduque (6.2.10) y límite de intentos de MFA con bloqueo (6.6.3) para L2', () => {
    const aging = evaluateAsvs(base({ limits: { ...base().limits, pwdMaxAgeDays: 90 } }));
    expect(aging.level).toBe(1);
    expect(ids(aging)).toEqual(['v5.0.0-6.2.10']);
    const noLock = evaluateAsvs(base({ limits: { ...base().limits, lockMfaMinutes: 0 } }));
    expect(noLock.level).toBe(1);
    expect(ids(noLock)).toEqual(['v5.0.0-6.6.3']);
    const many = evaluateAsvs(base({ limits: { ...base().limits, maxMfaAttempts: 50 } }));
    expect(many.level).toBe(1);
  });

  it('el correo como inicio o como segundo factor incumple 6.3.6 sin afectar a L2', () => {
    for (const over of [{ emailLogin: true }, { emailMfa: true }]) {
      const r = evaluateAsvs(base(over));
      expect(r.level).toBe(2);
      expect(r.rows.find((row) => row.rule.id === 'v5.0.0-6.3.6')?.met).toBe(false);
      expect(ids(r)).toEqual(['v5.0.0-6.3.6']);
    }
  });

  it('sin cliente no evalúa los controles de OAuth', () => {
    const r = evaluateAsvs(base());
    expect(r.rows.filter((row) => row.rule.id.startsWith('v5.0.0-10.'))).toEqual([]);
  });
});

describe('evaluateAsvs en un cliente', () => {
  it('un cliente con secreto llega a L2; L3 pide private_key_jwt, DPoP y PAR', () => {
    const r = evaluateAsvs(base({ client: client() }));
    expect(r.level).toBe(2);
    expect(ids(r)).toEqual(['v5.0.0-10.4.16', 'v5.0.0-10.4.14', 'v5.0.0-10.4.13']);
    const strong = evaluateAsvs(
      base({ client: client({ tokenEndpointAuthMethod: 'private_key_jwt' }) }),
    );
    expect(strong.level).toBe(2);
    expect(ids(strong)).toEqual(['v5.0.0-10.4.14', 'v5.0.0-10.4.13']);
    const bound = evaluateAsvs(
      base({ client: client({ tokenEndpointAuthMethod: 'private_key_jwt' }), dpop: true }),
    );
    expect(ids(bound)).toEqual(['v5.0.0-10.4.13']);
    const pushed = evaluateAsvs(
      base({
        client: client({ tokenEndpointAuthMethod: 'private_key_jwt' }),
        dpop: true,
        par: true,
      }),
    );
    expect(pushed.level).toBe(3);
    expect(pushed.rows.find((row) => row.rule.id === 'v5.0.0-10.4.13')?.met).toBe(true);
    expect(pushed.rows.find((row) => row.rule.id === 'v5.0.0-10.4.14')?.actual).toBe(
      'Tokens ligados con DPoP',
    );
  });

  it('un cliente confidencial sin PKCE no pasa de L1 (10.4.6)', () => {
    const r = evaluateAsvs(base({ client: client({ requirePkce: false }) }));
    expect(r.level).toBe(1);
    expect(ids(r)).toEqual(['v5.0.0-10.4.6']);
  });

  it('un cliente público lleva PKCE aunque el indicador esté apagado', () => {
    const r = evaluateAsvs(
      base({
        client: client({
          confidential: false,
          requirePkce: false,
          tokenEndpointAuthMethod: 'none',
        }),
      }),
    );
    expect(r.rows.find((row) => row.rule.id === 'v5.0.0-10.4.6')?.met).toBe(true);
    expect(r.level).toBe(2);
  });

  it('PKCE y refresh solo aplican si el cliente usa esos flujos', () => {
    const m2m = evaluateAsvs(
      base({ client: client({ grantTypes: ['client_credentials'], requirePkce: false }) }),
    );
    const applied = m2m.rows.map((row) => row.rule.id);
    expect(applied).not.toContain('v5.0.0-10.4.6');
    expect(applied).not.toContain('v5.0.0-10.4.8');
    expect(m2m.level).toBe(2);
  });

  it('rechaza los flujos obsoletos (10.4.4) y el refresh sin caducidad (10.4.8)', () => {
    const legacy = evaluateAsvs(base({ client: client({ grantTypes: ['password'] }) }));
    expect(legacy.level).toBe(0);
    expect(ids(legacy)).toEqual(['v5.0.0-10.4.4']);
    const forever = evaluateAsvs(base({ client: client({ refreshTokenTtl: 0 }) }));
    expect(forever.level).toBe(1);
    expect(ids(forever)).toEqual(['v5.0.0-10.4.8']);
  });
});

describe('controlId', () => {
  it('muestra el identificador de ASVS sin prefijo ni sufijo interno', () => {
    const r = evaluateAsvs(base());
    expect(r.rows.map((row) => controlId(row.rule))).toContain('7.3.2');
    expect(r.rows.map((row) => controlId(row.rule))).not.toContain('7.3.2-l3');
  });
});

describe('asvsInput con la configuración efectiva (P1.4-A)', () => {
  const global = {
    pwdMinLength: 12,
    pwdMaxLength: 128,
    pwdRequireUpper: false,
    pwdRequireLower: false,
    pwdRequireDigit: false,
    pwdRequireSymbol: false,
    pwdAllowedSymbols: '',
    maxPwdAttempts: 5,
    maxMfaAttempts: 5,
    lockPwdMinutes: 15,
    lockMfaMinutes: 15,
    pwdHistorySize: 5,
    pwdMaxAgeDays: 0,
    emailLoginEnabled: false,
    guardrails: {
      attemptsMin: 1,
      attemptsMax: 10,
      lockMinutesMin: 1,
      lockMinutesMax: 60,
      maxAgeDaysCap: 0,
      requireMfa: false,
    },
  } as GlobalSecurityPolicyResponse;
  const effective: SecurityPolicyConfigResponse = {
    maxPwdAttempts: 3,
    maxMfaAttempts: 3,
    pwdHistorySize: 5,
    pwdMaxAgeDays: 90,
    lockPwdMinutes: 30,
    lockMfaMinutes: 30,
    requireMfa: false,
  };
  const catalog: MfaCatalogEntry[] = [
    { id: 'EMAIL_CODE', level: 1, available: true, phishingResistant: false },
    { id: 'SMS_CODE', level: 1, available: false, phishingResistant: false },
    { id: 'COORDINATE_CARD', level: 1, available: true, phishingResistant: false },
    { id: 'TOTP', level: 2, available: true, phishingResistant: false },
    { id: 'PUSH', level: 2, available: false, phishingResistant: false },
    { id: 'WEBAUTHN_PLATFORM', level: 3, available: true, phishingResistant: true },
    { id: 'WEBAUTHN_KEY', level: 3, available: true, phishingResistant: true },
  ];
  const resolved = (over: Partial<MfaPolicyResolved> = {}): MfaPolicyResolved => ({
    requireMfa: false,
    requireSource: 'DEFAULT',
    minLevel: 1,
    minLevelSource: 'DEFAULT',
    factors: 1,
    factorsSource: 'DEFAULT',
    methods: {},
    methodSources: {},
    allowed: ['EMAIL_CODE', 'COORDINATE_CARD', 'TOTP', 'WEBAUTHN_PLATFORM', 'WEBAUTHN_KEY'],
    ...over,
  });
  const mfa = (over: Partial<MfaPolicyResolved> = {}, guardrailRequireMfa = false) => ({
    effective: resolved(over),
    catalog,
    guardrailRequireMfa,
  });
  const login = (allowed: string[] = ['PASSWORD', 'PASSKEY']) => ({
    effective: {
      methods: {},
      methodSources: {},
      allowed,
      defaultMethod: null,
      defaultSource: 'DEFAULT',
    },
  });
  const session = (over: Partial<AsvsSources['session']> = {}): AsvsSources['session'] => ({
    enforcedMaxSeconds: 12 * 3600,
    effectiveIdleSeconds: 15 * 60,
    effectiveAppMaxSeconds: 12 * 3600,
    effectiveAppIdleSeconds: 15 * 60,
    machine: false,
    ...over,
  });
  const src = (over: Partial<AsvsSources> = {}): AsvsSources => ({
    global,
    session: session(),
    mfa: mfa(),
    loginMethods: login(),
    ...over,
  });
  const levelOf = (scope: 'global' | 'app' | 'client', s: AsvsSources) =>
    evaluateAsvs(asvsInput(scope, s)).level;

  it('el global usa sus límites; la aplicación y el cliente, los efectivos', () => {
    expect(asvsInput('global', src({ effective })).limits.maxPwdAttempts).toBe(5);
    const app = asvsInput('app', src({ effective, appCode: 'shop' }));
    expect(app.limits.maxPwdAttempts).toBe(3);
    expect(app.limits.pwdMaxAgeDays).toBe(90);
    expect(app.password.pwdMinLength).toBe(12);
    expect(app.client).toBeNull();
  });

  it('el MFA es obligatorio si lo pide la política, el tope, los límites, el cliente o el plan', () => {
    expect(asvsInput('client', src({ client: client() })).requireMfa).toBe(false);
    expect(asvsInput('app', src({ mfa: mfa({ requireMfa: true }) })).requireMfa).toBe(true);
    expect(asvsInput('app', src({ mfa: mfa({}, true) })).requireMfa).toBe(true);
    const capped = { ...global, guardrails: { ...global.guardrails, requireMfa: true } };
    expect(asvsInput('app', src({ global: capped })).requireMfa).toBe(true);
    expect(
      asvsInput('client', src({ effective: { ...effective, requireMfa: true }, client: client() }))
        .requireMfa,
    ).toBe(true);
    expect(asvsInput('client', src({ client: client({ requireMfa: true }) })).requireMfa).toBe(
      true,
    );
    // Two factors or a minimum level above «Bajo» make the server ask for MFA too.
    expect(asvsInput('app', src({ mfa: mfa({ factors: 2 }) })).requireMfa).toBe(true);
    expect(asvsInput('app', src({ mfa: mfa({ minLevel: 2, allowed: ['TOTP'] }) })).requireMfa).toBe(
      true,
    );
  });

  it('el correo como segundo factor solo cuenta si la política lo acepta y el MFA es obligatorio', () => {
    expect(asvsInput('global', src({ mfa: mfa({ requireMfa: true }) })).emailMfa).toBe(true);
    expect(asvsInput('global', src()).emailMfa).toBe(false);
    const noEmail = mfa({ requireMfa: true, allowed: ['TOTP', 'WEBAUTHN_KEY'] });
    expect(asvsInput('client', src({ mfa: noEmail, client: client() })).emailMfa).toBe(false);
  });

  it('un nivel mínimo Medio quita el correo aunque la lista lo traiga', () => {
    const i = asvsInput('app', src({ mfa: mfa({ requireMfa: true, minLevel: 2 }) }));
    expect(i.mfaMethods).toEqual(['TOTP', 'WEBAUTHN_PLATFORM', 'WEBAUTHN_KEY']);
    expect(i.emailMfa).toBe(false);
    expect(i.mfaPhishingResistant).toBe(false);
  });

  it('el inicio por correo se lee de los métodos de inicio efectivos', () => {
    expect(asvsInput('client', src({ client: client() })).emailLogin).toBe(false);
    // Turned on in one scope even with the old global switch off (DA-26).
    const on = src({ client: client(), loginMethods: login(['PASSWORD', 'EMAIL_CODE']) });
    expect(asvsInput('client', on).emailLogin).toBe(true);
  });

  it('antes sobreestimaba: MFA con TOTP no llega a L3 (6.3.3 pide un factor resistente al phishing)', () => {
    const totp = mfa({ requireMfa: true, minLevel: 2, allowed: ['TOTP', 'WEBAUTHN_KEY'] });
    const r = evaluateAsvs(asvsInput('global', src({ mfa: totp })));
    expect(r.level).toBe(2);
    expect(r.missing.map((m) => m.rule.id)).toEqual(['v5.0.0-6.3.3-l3']);
    expect(r.missing[0].actual).toBe('app autenticadora, llave de seguridad');
    const keys = mfa({
      requireMfa: true,
      minLevel: 3,
      allowed: ['WEBAUTHN_PLATFORM', 'WEBAUTHN_KEY'],
    });
    expect(levelOf('global', src({ mfa: keys }))).toBe(3);
  });

  it('las exigencias de rol solo endurecen y se aplican cuando hay una persona', () => {
    const scope = mfa({ requireMfa: false });
    expect(asvsInput('app', src({ mfa: scope })).requireMfa).toBe(false);
    const admin = { requireMfa: true, methods: {}, minLevel: 3, factors: null };
    const withRole = asvsInput('app', src({ mfa: scope, roles: [admin] }));
    expect(withRole.requireMfa).toBe(true);
    expect(withRole.mfaMethods).toEqual(['WEBAUTHN_PLATFORM', 'WEBAUTHN_KEY']);
    expect(withRole.mfaPhishingResistant).toBe(true);
    // A role never loosens a stricter scope.
    const strict = mfa({ requireMfa: true, minLevel: 3, allowed: ['WEBAUTHN_KEY'] });
    const lax = { requireMfa: false, methods: {}, minLevel: 1, factors: 1 };
    const i = asvsInput('app', src({ mfa: strict, roles: [lax] }));
    expect(i.requireMfa).toBe(true);
    expect(i.mfaMethods).toEqual(['WEBAUTHN_KEY']);
  });

  it('antes sobreestimaba: la sesión de la aplicación más larga que el inicio único manda', () => {
    const mobile = session({
      effectiveAppMaxSeconds: 90 * 86400,
      effectiveAppIdleSeconds: 30 * 86400,
    });
    const i = asvsInput('client', src({ session: mobile, client: client() }));
    expect(i.sessionMaxSeconds).toBe(90 * 86400);
    expect(i.sessionIdleSeconds).toBe(30 * 86400);
    const r = evaluateAsvs({ ...i, requireMfa: true });
    expect(r.rows.find((row) => row.rule.id === 'v5.0.0-7.3.2')?.actual).toBe(
      '90 días (sesión de la aplicación)',
    );
    // Without refresh tokens the application session does not outlive single sign-on.
    const noRefresh = client({ grantTypes: ['authorization_code'] });
    expect(asvsInput('client', src({ session: mobile, client: noRefresh })).sessionMaxSeconds).toBe(
      12 * 3600,
    );
    // Global and application scopes always count the application session.
    expect(asvsInput('app', src({ session: mobile })).sessionMaxSeconds).toBe(90 * 86400);
  });

  it('usa la duración con el techo del servidor y la vida del refresco efectiva', () => {
    const capped = session({
      enforcedMaxSeconds: 8 * 3600,
      effectiveAppMaxSeconds: 8 * 3600,
    });
    const i = asvsInput('client', src({ session: capped, client: client({ refreshTokenTtl: 0 }) }));
    expect(i.sessionMaxSeconds).toBe(8 * 3600);
    expect(i.refreshMaxSeconds).toBe(8 * 3600);
    expect(evaluateAsvs(i).rows.find((r) => r.rule.id === 'v5.0.0-10.4.8')?.met).toBe(true);
  });

  it('un cliente con duraciones antiguas y refresco sin inactividad no llega a L2', () => {
    // Legacy clients: the refresh token has no idle limit, so idle equals its lifetime.
    const legacy = session({
      effectiveAppMaxSeconds: 30 * 86400,
      effectiveAppIdleSeconds: 30 * 86400,
    });
    const s = src({ session: legacy, client: client(), mfa: mfa({ requireMfa: true }) });
    expect(levelOf('client', s)).toBe(1);
  });

  it('un cliente de máquina solo se mide por sus controles de OAuth', () => {
    const m2m = client({ grantTypes: ['client_credentials'], requirePkce: false });
    const i = asvsInput('client', src({ client: m2m, session: session({ machine: true }) }));
    expect(i.person).toBe(false);
    const r = evaluateAsvs(i);
    expect(r.rows.map((row) => row.rule.id)).toEqual([
      'v5.0.0-10.4.4',
      'v5.0.0-10.4.16',
      'v5.0.0-10.4.14',
    ]);
    expect(r.level).toBe(2);
    // The machine flag only matters for a client.
    expect(asvsInput('app', src({ session: session({ machine: true }) })).person).toBe(true);
  });

  it('DPoP y PAR solo cuentan en el ámbito de cliente', () => {
    const dpop = { dpopBoundAccessTokens: true };
    const par = { requirePushedAuthorizationRequests: true };
    const c = asvsInput('client', src({ client: client(), dpop, par }));
    expect([c.dpop, c.par]).toEqual([true, true]);
    expect(asvsInput('client', src({ client: client() })).dpop).toBe(false);
    const g = asvsInput('global', src({ dpop, par }));
    expect([g.dpop, g.par]).toEqual([undefined, undefined]);
  });
});
