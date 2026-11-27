import { describe, expect, it } from 'vitest';
import {
  AppResponse,
  AppSecurityPolicyViewResponse,
  AttributeDefinition,
  ClientResponse,
  ClientSecurityPolicyViewResponse,
  GroupDetail,
  SecurityPolicyConfigResponse,
  SessionSecurityResponse,
  UserAttributeValue,
  UserProfileResponse,
} from '../../services/admin-api.service';
import { attributeRows, securityRows, sessionRows, tokenFormatRow } from './effective-config';

const policy = (
  over: Partial<SecurityPolicyConfigResponse> = {},
): SecurityPolicyConfigResponse => ({
  maxPwdAttempts: 5,
  maxMfaAttempts: 5,
  pwdHistorySize: 5,
  pwdMaxAgeDays: 0,
  lockPwdMinutes: 15,
  lockMfaMinutes: 15,
  requireMfa: false,
  ...over,
});

const guardrails = (requireMfa = false) => ({
  attemptsMin: 1,
  attemptsMax: 10,
  lockMinutesMin: 1,
  lockMinutesMax: 60,
  maxAgeDaysCap: 0,
  requireMfa,
});

const appView = (
  over: Partial<AppSecurityPolicyViewResponse> = {},
): AppSecurityPolicyViewResponse => ({
  globalDefaults: policy(),
  appOverride: null,
  effective: policy(),
  hasOverride: false,
  guardrails: guardrails(),
  ...over,
});

const row = <T extends { key: string }>(rows: T[], key: string) => rows.find((r) => r.key === key)!;

describe('securityRows', () => {
  it('inherits from global when nobody overrides', () => {
    const rows = securityRows(appView(), null, null);
    const attempts = row(rows, 'maxPwdAttempts');
    expect(attempts.source).toBe('GLOBAL');
    expect(attempts.effective).toBe('5');
    expect(attempts.levels.APP).toBeUndefined();
    expect(row(rows, 'pwdMaxAgeDays').effective).toBe('No caduca');
  });

  it('client beats app and app beats global', () => {
    const app = appView({
      hasOverride: true,
      appOverride: policy({ maxPwdAttempts: 3, lockPwdMinutes: 30 }),
      effective: policy({ maxPwdAttempts: 3, lockPwdMinutes: 30 }),
    });
    const client: ClientSecurityPolicyViewResponse = {
      appEffective: app.effective,
      override: { maxPwdAttempts: 2 },
      effective: policy({ maxPwdAttempts: 2, lockPwdMinutes: 30 }),
      hasOverride: true,
      guardrails: guardrails(),
    };
    const rows = securityRows(app, client, null);
    expect(row(rows, 'maxPwdAttempts')).toMatchObject({ source: 'CLIENT', effective: '2' });
    expect(row(rows, 'lockPwdMinutes')).toMatchObject({ source: 'APP', effective: '30 min' });
    expect(row(rows, 'maxPwdAttempts').capped).toBe(false);
  });

  it('marks a value limited by the global cap', () => {
    const app = appView({
      hasOverride: true,
      appOverride: policy({ lockPwdMinutes: 600 }),
      effective: policy({ lockPwdMinutes: 60 }),
    });
    const lock = row(securityRows(app, null, null), 'lockPwdMinutes');
    expect(lock).toMatchObject({ source: 'APP', effective: '60 min', capped: true });
  });

  it('global mandatory MFA wins over an app that turns it off', () => {
    const app = appView({
      guardrails: guardrails(true),
      hasOverride: true,
      appOverride: policy({ requireMfa: false }),
      effective: policy({ requireMfa: true }),
    });
    const mfa = row(securityRows(app, null, null), 'requireMfa');
    expect(mfa).toMatchObject({ source: 'GLOBAL', capped: true, effective: 'Sí' });
    expect(mfa.levels.GLOBAL).toBe('Obligatorio en todo');
  });

  it('a person who asks for MFA gets it even if the rules do not', () => {
    const user = { requireMfa: true } as UserProfileResponse;
    const mfa = row(securityRows(appView(), null, user), 'requireMfa');
    expect(mfa).toMatchObject({ source: 'USER', effective: 'Sí' });
    expect(mfa.levels.USER).toBe('Lo pide');
  });
});

const session = (over: Partial<SessionSecurityResponse>): SessionSecurityResponse => ({
  scope: 'global',
  ownMaxSeconds: null,
  ownIdleSeconds: null,
  effectiveMaxSeconds: 8 * 3600,
  enforcedMaxSeconds: 8 * 3600,
  maxSource: 'GLOBAL',
  effectiveIdleSeconds: 1800,
  idleSource: 'GLOBAL',
  level: 'L2',
  nextLevel: null,
  improvements: [],
  warnings: [],
  ownAppMaxSeconds: null,
  ownAppIdleSeconds: null,
  ownAccessSeconds: null,
  appMaxSetting: 0,
  appMaxSource: 'GLOBAL',
  effectiveAppMaxSeconds: 8 * 3600,
  appIdleSetting: 0,
  appIdleSource: 'GLOBAL',
  effectiveAppIdleSeconds: 1800,
  effectiveAccessSeconds: 300,
  accessSource: 'GLOBAL',
  enforcedAccessSeconds: 300,
  profile: 'CUSTOM',
  ownProfile: null,
  legacyTokenLifetimes: false,
  machine: false,
  ...over,
});

describe('sessionRows', () => {
  it('returns nothing without data', () => {
    expect(sessionRows(null, null, null)).toEqual([]);
  });

  it('shows each level and the winner, capped by the server', () => {
    const global = session({ ownMaxSeconds: 8 * 3600, ownIdleSeconds: 1800 });
    const app = session({
      scope: 'app',
      ownMaxSeconds: 48 * 3600,
      effectiveMaxSeconds: 48 * 3600,
      enforcedMaxSeconds: 24 * 3600,
      maxSource: 'APP',
    });
    const client = session({
      scope: 'client',
      ownIdleSeconds: 600,
      effectiveMaxSeconds: 48 * 3600,
      enforcedMaxSeconds: 24 * 3600,
      maxSource: 'APP',
      effectiveIdleSeconds: 600,
      idleSource: 'CLIENT',
    });
    const [max, idle] = sessionRows(global, app, client);
    expect(max).toMatchObject({ source: 'APP', effective: '24 h', capped: true });
    expect(max.levels).toEqual({ GLOBAL: '8 h', APP: '48 h' });
    expect(idle).toMatchObject({ source: 'CLIENT', effective: '10 min' });
    expect(idle.levels.CLIENT).toBe('10 min');
  });

  it('formats fractional hours', () => {
    const [max] = sessionRows(
      session({ effectiveMaxSeconds: 5400, enforcedMaxSeconds: 5400 }),
      null,
      null,
    );
    expect(max.effective).toBe('1.5 h');
    expect(max.capped).toBe(false);
  });
});

describe('tokenFormatRow', () => {
  it('falls back to the server setting', () => {
    expect(tokenFormatRow(null, null)).toMatchObject({
      source: 'GLOBAL',
      effective: 'Config. del servidor',
    });
  });

  it('client format beats the app one', () => {
    const app = { accessTokenFormat: 'OPAQUE' } as AppResponse;
    expect(tokenFormatRow(app, { accessTokenFormat: 'INHERIT' } as ClientResponse)).toMatchObject({
      source: 'APP',
      effective: 'Opaco',
    });
    expect(tokenFormatRow(app, { accessTokenFormat: 'JWT' } as ClientResponse)).toMatchObject({
      source: 'CLIENT',
      effective: 'JWT firmado',
    });
  });
});

describe('attributeRows', () => {
  const defs: AttributeDefinition[] = [
    { id: 1, appCode: 'APP', key: 'pool', label: 'Pool', type: 'STRING', defaultValue: 'main' },
    { id: 2, appCode: 'APP', key: 'zone', label: '', type: 'STRING', defaultValue: null },
  ];
  const value = (defId: number, v: string | null, appCode = 'APP'): UserAttributeValue => ({
    defId,
    appCode,
    key: 'k',
    label: 'k',
    type: 'STRING',
    value: v,
  });

  it('uses the app default when nothing else is set', () => {
    const rows = attributeRows(defs, [], null, [], 'APP');
    expect(rows[0]).toMatchObject({ source: 'APP', effective: 'main', label: 'Pool' });
    expect(rows[1]).toMatchObject({ effective: 'Sin valor', label: 'zone' });
  });

  it('resolves user > active group > client > app default', () => {
    const group = { attributes: [{ defId: 1, value: 'group-pool' }] } as unknown as GroupDetail;
    const client = [value(1, 'client-pool'), value(2, 'south')];
    expect(attributeRows(defs, client, null, [], 'APP')[0].source).toBe('CLIENT');
    expect(attributeRows(defs, client, group, [], 'APP')[0]).toMatchObject({
      source: 'GROUP',
      effective: 'group-pool',
    });
    const user = [value(1, 'mine'), value(2, 'other-app', 'OTHER'), value(2, '')];
    const rows = attributeRows(defs, client, group, user, 'APP');
    expect(rows[0]).toMatchObject({ source: 'USER', effective: 'mine' });
    expect(rows[1]).toMatchObject({ source: 'CLIENT', effective: 'south' });
  });
});
