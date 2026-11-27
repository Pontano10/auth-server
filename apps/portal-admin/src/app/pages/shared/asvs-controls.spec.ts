import {
  ClientResponse,
  GlobalSecurityPolicyResponse,
  SecurityPolicyConfigResponse,
} from '../../services/admin-api.service';
import { AsvsInput, asvsInput, controlId, evaluateAsvs } from './asvs-controls';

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

describe('asvsInput', () => {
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
    emailLoginEnabled: true,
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
    requireMfa: true,
  };
  const session = { effectiveMaxSeconds: 3600, effectiveIdleSeconds: 600 };

  it('el ámbito global usa los ajustes globales y el interruptor global del correo', () => {
    const i = asvsInput('global', { global, session, effective });
    expect(i.limits.maxPwdAttempts).toBe(5);
    expect(i.requireMfa).toBe(false);
    expect(i.emailLogin).toBe(true);
    expect(i.client).toBeNull();
  });

  it('la aplicación usa sus límites efectivos y su excepción de correo', () => {
    const i = asvsInput('app', {
      global,
      session,
      effective,
      appCode: 'shop',
      emailOverrides: [{ scope: 'app', code: 'shop', enabled: false }],
    });
    expect(i.limits.maxPwdAttempts).toBe(3);
    expect(i.limits.pwdMaxAgeDays).toBe(90);
    expect(i.requireMfa).toBe(true);
    expect(i.emailLogin).toBe(false);
    expect(i.password.pwdMinLength).toBe(12);
  });

  it('la excepción del cliente prevalece sobre la de su aplicación; ninguna enciende el correo si el global está apagado', () => {
    const overrides = [
      { scope: 'app' as const, code: 'shop', enabled: false },
      { scope: 'client' as const, code: 'web', enabled: true },
    ];
    const c = client();
    expect(
      asvsInput('client', { global, session, effective, client: c, emailOverrides: overrides })
        .emailLogin,
    ).toBe(true);
    const off = { ...global, emailLoginEnabled: false };
    expect(
      asvsInput('client', { global: off, session, effective, client: c, emailOverrides: overrides })
        .emailLogin,
    ).toBe(false);
  });

  it('el MFA del cliente o de los topes globales cuenta como obligatorio', () => {
    const noMfa = { ...effective, requireMfa: false };
    expect(
      asvsInput('client', { global, session, effective: noMfa, client: client() }).requireMfa,
    ).toBe(false);
    expect(
      asvsInput('client', {
        global,
        session,
        effective: noMfa,
        client: client({ requireMfa: true }),
      }).requireMfa,
    ).toBe(true);
    const capped = { ...global, guardrails: { ...global.guardrails, requireMfa: true } };
    expect(
      asvsInput('app', { global: capped, session, effective: noMfa, appCode: 'shop' }).requireMfa,
    ).toBe(true);
  });
});

describe('controlId', () => {
  it('muestra el identificador de ASVS sin prefijo ni sufijo interno', () => {
    const r = evaluateAsvs(base());
    expect(r.rows.map((row) => controlId(row.rule))).toContain('7.3.2');
    expect(r.rows.map((row) => controlId(row.rule))).not.toContain('7.3.2-l3');
  });
});

describe('asvsInput: el correo como segundo factor', () => {
  const g = {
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
      requireMfa: true,
    },
  } as GlobalSecurityPolicyResponse;
  const session = { effectiveMaxSeconds: 3600, effectiveIdleSeconds: 600 };

  it('con MFA obligatorio y sin método fijado se cuenta el código por correo', () => {
    expect(asvsInput('global', { global: g, session }).emailMfa).toBe(true);
    expect(asvsInput('client', { global: g, session, client: client() }).emailMfa).toBe(true);
    expect(
      asvsInput('client', { global: g, session, client: client({ mfaMethod: 'EMAIL_CODE' }) })
        .emailMfa,
    ).toBe(true);
  });

  it('un cliente con TOTP fijado no usa el correo como factor', () => {
    expect(
      asvsInput('client', { global: g, session, client: client({ mfaMethod: 'TOTP' }) }).emailMfa,
    ).toBe(false);
  });

  it('el interruptor del correo como segundo paso se resuelve cliente > aplicación > global', () => {
    const off = { ...g, emailMfaEnabled: false };
    expect(asvsInput('global', { global: off, session }).emailMfa).toBe(false);
    const appOn = [{ scope: 'app', code: 'shop', enabled: true }] as const;
    expect(
      asvsInput('client', {
        global: off,
        session,
        client: client(),
        emailMfaOverrides: [...appOn],
      }).emailMfa,
    ).toBe(true);
    expect(
      asvsInput('client', {
        global: off,
        session,
        client: client(),
        emailMfaOverrides: [...appOn, { scope: 'client', code: 'web', enabled: false }],
      }).emailMfa,
    ).toBe(false);
    expect(
      asvsInput('app', { global: off, session, appCode: 'shop', emailMfaOverrides: [...appOn] })
        .emailMfa,
    ).toBe(true);
  });

  it('el estado DPoP solo cuenta en el ámbito de cliente', () => {
    const dpop = { dpopBoundAccessTokens: true };
    expect(asvsInput('client', { global: g, session, client: client(), dpop }).dpop).toBe(true);
    expect(asvsInput('client', { global: g, session, client: client() }).dpop).toBe(false);
    expect(asvsInput('global', { global: g, session, dpop }).dpop).toBeUndefined();
  });

  it('el estado PAR solo cuenta en el ámbito de cliente', () => {
    const par = { requirePushedAuthorizationRequests: true };
    expect(asvsInput('client', { global: g, session, client: client(), par }).par).toBe(true);
    expect(asvsInput('client', { global: g, session, client: client() }).par).toBe(false);
    expect(asvsInput('global', { global: g, session, par }).par).toBeUndefined();
  });

  it('sin MFA obligatorio el correo no es segundo factor', () => {
    const noMfa = { ...g, guardrails: { ...g.guardrails, requireMfa: false } };
    expect(asvsInput('global', { global: noMfa, session }).emailMfa).toBe(false);
  });
});
