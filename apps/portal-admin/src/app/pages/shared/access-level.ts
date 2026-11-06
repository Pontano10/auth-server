import { SecurityPolicyConfigResponse } from '../../services/admin-api.service';

export type AccessLevel = { level: 1 | 2 | 3; missing: string[] };

type Limits = Pick<
  SecurityPolicyConfigResponse,
  'maxPwdAttempts' | 'maxMfaAttempts' | 'lockPwdMinutes' | 'lockMfaMinutes' | 'requireMfa'
>;

/**
 * Access level (L1-L3) that results from the effective limits of an application or client.
 * L1: password only. L2: MFA required, at most 10 attempts and lockout of 5 min or more.
 * L3: L2 plus at most 5 attempts (password and MFA) and lockout of 15 min or more.
 * `missing` lists what blocks the next level. It is an estimate, not a certification.
 */
export function accessLevel(p: Limits): AccessLevel {
  const l2 = [
    ...(p.requireMfa ? [] : ['Exigir MFA']),
    ...(p.maxPwdAttempts <= 10 && p.maxMfaAttempts <= 10 ? [] : ['Intentos: 10 o menos']),
    ...(p.lockPwdMinutes >= 5 && p.lockMfaMinutes >= 5 ? [] : ['Bloqueo: 5 min o más']),
  ];
  if (l2.length) return { level: 1, missing: l2 };
  const l3 = [
    ...(p.maxPwdAttempts <= 5 && p.maxMfaAttempts <= 5 ? [] : ['Intentos: 5 o menos']),
    ...(p.lockPwdMinutes >= 15 && p.lockMfaMinutes >= 15 ? [] : ['Bloqueo: 15 min o más']),
  ];
  return { level: l3.length ? 2 : 3, missing: l3 };
}
