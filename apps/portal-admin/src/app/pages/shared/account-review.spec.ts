import { buildAccountReview, pendingCount, staleSessionCount } from './account-review';

const base = {
  hasEmail: true,
  emailVerified: true,
  requireMfa: true,
  totpEnabled: true,
  activeSessions: 2,
  staleSessions: 0,
  consents: 0,
};

describe('Revisión de seguridad de la cuenta', () => {
  it('no marca avisos cuando todo está en orden', () => {
    const items = buildAccountReview(base);
    expect(pendingCount(items)).toBe(0);
    expect(items.find((i) => i.id === 'mfa')?.status).toBe('ok');
  });

  it('enlaza cada aviso con su acción correctiva', () => {
    const items = buildAccountReview({
      ...base,
      emailVerified: false,
      requireMfa: false,
      totpEnabled: false,
      staleSessions: 1,
    });
    expect(pendingCount(items)).toBe(3);
    expect(items.find((i) => i.id === 'email')?.action?.tab).toBe('email');
    expect(items.find((i) => i.id === 'mfa')?.action?.tab).toBe('security');
    expect(items.find((i) => i.id === 'sessions')?.action?.tab).toBe('sessions');
  });

  it('pide correo cuando no hay ninguno', () => {
    const items = buildAccountReview({ ...base, hasEmail: false, emailVerified: false });
    expect(items[0].title).toBe('Correo');
    expect(items[0].status).toBe('warn');
  });

  it('no puntúa lo que no puede verificar', () => {
    const items = buildAccountReview({ ...base, activeSessions: null, staleSessions: null });
    expect(items.find((i) => i.id === 'sessions')?.status).toBe('info');
    expect(items.find((i) => i.id === 'passkeys')?.status).toBe('info');
  });

  it('cuenta las sesiones sin uso reciente e ignora fechas inválidas', () => {
    const now = Date.parse('2026-11-07T00:00:00Z');
    expect(
      staleSessionCount(['2026-09-01T00:00:00Z', '2026-11-06T00:00:00Z', 'no-es-fecha'], now),
    ).toBe(1);
  });
});
