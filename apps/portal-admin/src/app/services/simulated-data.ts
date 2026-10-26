/**
 * Simulated data for screens whose backend does not exist yet. Every screen that uses it shows
 * <app-simulated-banner>, and nothing here calls the server. Replace each function with a real
 * API call when the backend lands (see the "pending" note on each one).
 */

/** Small deterministic generator so simulated screens look the same on every visit. */
function seeded(seed: string): () => number {
  let h = 2166136261;
  for (const ch of seed) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  return () => {
    h = Math.imul(h ^ (h >>> 15), 2246822507);
    h = Math.imul(h ^ (h >>> 13), 3266489909);
    return ((h ^= h >>> 16) >>> 0) / 4294967296;
  };
}

export interface ActivitySummary {
  loginsOk: number;
  loginsFailed: number;
  loginsBlocked: number;
  tokensIssued: number;
  refreshReuse: number;
  rateLimited: number;
  /** Successful logins per hour, oldest first, last 24 h. */
  hourly: number[];
}

/** Pending: a JSON summary endpoint over the OPS-02 metrics (today only Prometheus exposes them). */
export function simulatedActivity(now = new Date()): ActivitySummary {
  const rnd = seeded(now.toISOString().slice(0, 13));
  const hourly = Array.from({ length: 24 }, (_, i) => {
    const hour = (now.getHours() - 23 + i + 24) % 24;
    const base = hour >= 8 && hour <= 19 ? 40 : 6;
    return Math.round(base + rnd() * base * 0.6);
  });
  const loginsOk = hourly.reduce((a, b) => a + b, 0);
  return {
    loginsOk,
    loginsFailed: Math.round(loginsOk * (0.04 + rnd() * 0.03)),
    loginsBlocked: Math.round(rnd() * 4),
    tokensIssued: Math.round(loginsOk * (2.5 + rnd())),
    refreshReuse: Math.round(rnd() * 2),
    rateLimited: Math.round(rnd() * 12),
    hourly,
  };
}

export type LoginOutcome = 'OK' | 'BAD_PASSWORD' | 'MFA_FAILED' | 'BLOCKED' | 'RATE_LIMITED';

export interface LoginEvent {
  at: string;
  outcome: LoginOutcome;
  method: string;
  clientId: string;
  ip: string;
  browser: string;
}

const BROWSERS = [
  'Firefox 141 · Windows',
  'Chrome 140 · macOS',
  'Safari 19 · iOS',
  'Edge 140 · Windows',
];
const CLIENTS = ['portal-admin', 'gestion-web', 'gestion-mobile'];
const METHODS = ['Contraseña + passkey', 'Contraseña + tarjeta', 'Passkey', 'Contraseña'];

/** Pending: a read API over the login events kept for 180 days (OPS-04 retention). */
export function simulatedLoginHistory(userId: string, now = new Date(), count = 12): LoginEvent[] {
  const rnd = seeded(userId);
  let t = now.getTime();
  return Array.from({ length: count }, () => {
    t -= Math.round((1 + rnd() * 30) * 3600 * 1000);
    const r = rnd();
    const outcome: LoginOutcome =
      r < 0.78
        ? 'OK'
        : r < 0.88
          ? 'BAD_PASSWORD'
          : r < 0.94
            ? 'MFA_FAILED'
            : r < 0.97
              ? 'RATE_LIMITED'
              : 'BLOCKED';
    return {
      at: new Date(t).toISOString(),
      outcome,
      method: METHODS[Math.floor(rnd() * METHODS.length)],
      clientId: CLIENTS[Math.floor(rnd() * CLIENTS.length)],
      ip: `83.${40 + Math.floor(rnd() * 20)}.${Math.floor(rnd() * 255)}.${Math.floor(rnd() * 255)}`,
      browser: BROWSERS[Math.floor(rnd() * BROWSERS.length)],
    };
  });
}

export type DeliveryState = 'DELIVERED' | 'RETRYING' | 'DEAD';

export interface LogoutDelivery {
  id: string;
  createdAt: string;
  clientId: string;
  appCode: string;
  target: string;
  state: DeliveryState;
  attempts: number;
  lastError: string | null;
}

/** Pending: a read API over the back-channel logout outbox (SES-05); only failures reach audit. */
export function simulatedLogoutDeliveries(now = new Date(), count = 25): LogoutDelivery[] {
  const rnd = seeded('outbox' + now.toISOString().slice(0, 10));
  const targets = [
    {
      clientId: 'gestion-web',
      appCode: 'GESTION',
      target: 'https://gestion.construk.es/backchannel-logout',
    },
    {
      clientId: 'portal-admin',
      appCode: 'PORTAL',
      target: 'https://auth.construk.es/auth-server/portal-admin/bff/backchannel-logout',
    },
    { clientId: 'informes', appCode: 'INFORMES', target: 'https://informes.construk.es/logout/bc' },
  ];
  let t = now.getTime();
  return Array.from({ length: count }, (_, i) => {
    t -= Math.round((5 + rnd() * 90) * 60 * 1000);
    const dest = targets[Math.floor(rnd() * targets.length)];
    const r = rnd();
    const state: DeliveryState = r < 0.85 ? 'DELIVERED' : r < 0.95 ? 'RETRYING' : 'DEAD';
    return {
      id: `sim-${i + 1}`,
      createdAt: new Date(t).toISOString(),
      ...dest,
      state,
      attempts: state === 'DELIVERED' ? 1 : state === 'RETRYING' ? 2 + Math.floor(rnd() * 3) : 8,
      lastError:
        state === 'DELIVERED'
          ? null
          : state === 'RETRYING'
            ? 'Tiempo de espera agotado (5 s)'
            : 'HTTP 404 en el destino',
    };
  });
}
