import { AsvsInput, evaluateAsvs } from './asvs-controls';

const base = (over: Partial<AsvsInput> = {}): AsvsInput => ({
  policy: {
    pwdMinLength: 12,
    pwdMaxLength: 128,
    pwdRequireUpper: false,
    pwdRequireLower: false,
    pwdRequireDigit: false,
    pwdRequireSymbol: false,
    maxPwdAttempts: 5,
    guardrails: { requireMfa: true },
  },
  sessionMaxSeconds: 12 * 3600,
  sessionIdleSeconds: 15 * 60,
  ...over,
});

describe('evaluateAsvs', () => {
  it('reaches L3 when every mapped rule is met', () => {
    const r = evaluateAsvs(base());
    expect(r.level).toBe(3);
    expect(r.missing).toEqual([]);
  });

  it('stays at L1 when session limits only meet the L1 rules and lists what blocks L2', () => {
    const r = evaluateAsvs(base({ sessionMaxSeconds: 7 * 86400, sessionIdleSeconds: 3600 }));
    expect(r.level).toBe(1);
    expect(r.missing.map((m) => m.rule.id)).toEqual(['v5.0.0-7.3.2', 'v5.0.0-7.3.1']);
  });

  it('exige el segundo factor global para L2 y un límite de intentos para L1', () => {
    const noMfa = evaluateAsvs(
      base({ policy: { ...base().policy, guardrails: { requireMfa: false } } }),
    );
    expect(noMfa.level).toBe(1);
    expect(noMfa.missing.map((m) => m.rule.id)).toEqual(['v5.0.0-6.3.3']);
    const noLimit = evaluateAsvs(base({ policy: { ...base().policy, maxPwdAttempts: 0 } }));
    expect(noLimit.level).toBe(0);
  });

  it('penaliza las reglas de composición de contraseña (6.2.5) y las lista', () => {
    const r = evaluateAsvs(
      base({ policy: { ...base().policy, pwdRequireUpper: true, pwdRequireDigit: true } }),
    );
    expect(r.level).toBe(0);
    expect(r.missing[0].rule.id).toBe('v5.0.0-6.2.5');
    expect(r.missing[0].actual).toBe('mayúscula, número');
  });

  it('is below L1 when a password rule fails', () => {
    const r = evaluateAsvs(base({ policy: { ...base().policy, pwdMinLength: 6 } }));
    expect(r.level).toBe(0);
    expect(r.missing[0].rule.id).toBe('v5.0.0-6.2.1');
  });
});
