import { GlobalSecurityPolicyResponse } from '../../services/admin-api.service';

/** Settings the evaluation reads (global scope). Mirrors docs/security/asvs-ajustes.csv. */
export type AsvsInput = {
  policy: Pick<
    GlobalSecurityPolicyResponse,
    | 'pwdMinLength'
    | 'pwdMaxLength'
    | 'pwdRequireUpper'
    | 'pwdRequireLower'
    | 'pwdRequireDigit'
    | 'pwdRequireSymbol'
    | 'maxPwdAttempts'
    | 'maxMfaAttempts'
    | 'lockMfaMinutes'
    | 'pwdMaxAgeDays'
  > & { guardrails: Pick<GlobalSecurityPolicyResponse['guardrails'], 'requireMfa'> };
  sessionMaxSeconds: number;
  sessionIdleSeconds: number;
};

export type AsvsRule = {
  id: string;
  level: 1 | 2 | 3;
  title: string;
  setting: string;
  /** Required value, shown when the rule is not met. */
  target: string;
  met: (i: AsvsInput) => boolean;
  actual: (i: AsvsInput) => string;
};

const hours = (s: number) => (s % 3600 === 0 ? `${s / 3600} h` : `${Math.round(s / 60)} min`);
const composition = (i: AsvsInput) =>
  [
    i.policy.pwdRequireUpper && 'mayúscula',
    i.policy.pwdRequireLower && 'minúscula',
    i.policy.pwdRequireDigit && 'número',
    i.policy.pwdRequireSymbol && 'símbolo',
  ].filter((x): x is string => !!x);
const minutes = (s: number) => `${Math.round(s / 60)} min`;

/** Only controls whose ASVS requirement maps directly to a setting. Not a conformance claim. */
export const ASVS_RULES: readonly AsvsRule[] = [
  {
    id: 'v5.0.0-6.2.1',
    level: 1,
    title: 'Longitud mínima de contraseña',
    setting: 'Contraseñas · longitud mínima',
    target: '8 caracteres o más',
    met: (i) => i.policy.pwdMinLength >= 8,
    actual: (i) => `${i.policy.pwdMinLength} caracteres`,
  },
  {
    id: 'v5.0.0-6.2.9',
    level: 1,
    title: 'Contraseñas largas admitidas',
    setting: 'Contraseñas · longitud máxima',
    target: '64 caracteres o más',
    met: (i) => i.policy.pwdMaxLength >= 64,
    actual: (i) => `${i.policy.pwdMaxLength} caracteres`,
  },
  {
    id: 'v5.0.0-6.2.5',
    level: 1,
    title: 'Contraseñas sin reglas de composición',
    setting: 'Contraseñas · exigir mayúscula, minúscula, número y símbolo',
    target: 'Todas desactivadas',
    met: (i) => composition(i).length === 0,
    actual: (i) => (composition(i).length === 0 ? 'Sin reglas' : composition(i).join(', ')),
  },
  {
    id: 'v5.0.0-6.3.1',
    level: 1,
    title: 'Límite de intentos de contraseña',
    setting: 'Contraseñas · intentos antes de bloquear',
    target: '10 intentos o menos',
    met: (i) => i.policy.maxPwdAttempts > 0 && i.policy.maxPwdAttempts <= 10,
    actual: (i) => `${i.policy.maxPwdAttempts} intentos`,
  },
  {
    id: 'v5.0.0-6.3.3',
    level: 2,
    title: 'Segundo factor obligatorio',
    setting: 'Topes globales · MFA obligatorio',
    target: 'Activado',
    met: (i) => i.policy.guardrails.requireMfa,
    actual: (i) => (i.policy.guardrails.requireMfa ? 'Activado' : 'Desactivado'),
  },
  {
    id: 'v5.0.0-6.2.10',
    level: 2,
    title: 'Contraseña sin caducidad periódica',
    setting: 'Contraseñas · caducidad (días)',
    target: '0 (no caduca)',
    met: (i) => i.policy.pwdMaxAgeDays === 0,
    actual: (i) => (i.policy.pwdMaxAgeDays === 0 ? 'No caduca' : `${i.policy.pwdMaxAgeDays} días`),
  },
  {
    id: 'v5.0.0-6.6.3',
    level: 2,
    title: 'Límite de intentos de códigos de segundo factor',
    setting: 'Contraseñas · intentos de MFA y bloqueo de MFA',
    target: '10 intentos o menos y bloqueo mayor que 0 min',
    met: (i) =>
      i.policy.maxMfaAttempts > 0 && i.policy.maxMfaAttempts <= 10 && i.policy.lockMfaMinutes > 0,
    actual: (i) => `${i.policy.maxMfaAttempts} intentos, bloqueo ${i.policy.lockMfaMinutes} min`,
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
];

export type AsvsResult = {
  /** Highest level whose mapped rules are all met; 0 if some L1 rule fails. */
  level: 0 | 1 | 2 | 3;
  rows: { rule: AsvsRule; met: boolean; actual: string }[];
  /** Unmet rules that block the next level. */
  missing: { rule: AsvsRule; actual: string }[];
};

export function evaluateAsvs(input: AsvsInput): AsvsResult {
  const rows = ASVS_RULES.map((rule) => ({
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
