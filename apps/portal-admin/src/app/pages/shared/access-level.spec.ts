import { accessLevel } from './access-level';

const base = {
  maxPwdAttempts: 5,
  maxMfaAttempts: 5,
  lockPwdMinutes: 15,
  lockMfaMinutes: 15,
  requireMfa: true,
};

describe('accessLevel', () => {
  it('is L3 with MFA, few attempts and long lockout', () => {
    expect(accessLevel(base)).toEqual({ level: 3, missing: [] });
  });

  it('is L1 without MFA and says what is missing', () => {
    expect(accessLevel({ ...base, requireMfa: false })).toEqual({
      level: 1,
      missing: ['Exigir MFA'],
    });
  });

  it('is L2 when attempts or lockout exceed the L3 limits', () => {
    expect(accessLevel({ ...base, maxMfaAttempts: 8 }).level).toBe(2);
    expect(accessLevel({ ...base, lockPwdMinutes: 5 })).toEqual({
      level: 2,
      missing: ['Bloqueo: 15 min o más'],
    });
  });

  it('is L1 when attempts or lockout are too lax even with MFA', () => {
    expect(accessLevel({ ...base, maxPwdAttempts: 50 }).level).toBe(1);
    expect(accessLevel({ ...base, lockMfaMinutes: 0 }).level).toBe(1);
  });
});
