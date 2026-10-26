import { AuditEntry } from '../../services/admin-api.service';
import { actionLabel, auditTargetLink } from './audit-target';

const entry = (over: Partial<AuditEntry>): AuditEntry => ({
  id: '1',
  createdAt: '2026-10-25T10:00:00Z',
  actor: 'root',
  action: 'UPDATE_USER',
  targetType: 'USER',
  targetId: 'u-1',
  appCode: null,
  requestId: null,
  details: null,
  ...over,
});

describe('Enlaces de auditoría', () => {
  it('lleva a la ficha del usuario o a la pestaña de la app afectada', () => {
    expect(auditTargetLink(entry({}))).toEqual({ link: '/app/users', query: { user: 'u-1' } });
    expect(auditTargetLink(entry({ targetType: 'ROLE', appCode: 'BILL' }))).toEqual({
      link: '/app/apps/BILL',
      query: { tab: 'roles' },
    });
    expect(auditTargetLink(entry({ targetType: 'KEY' }))).toEqual({ link: '/app/security' });
  });

  it('no enlaza lo que ya no existe o no tiene página', () => {
    expect(auditTargetLink(entry({ targetType: 'APP', action: 'DELETE_APP' }))).toBeNull();
    expect(auditTargetLink(entry({ targetType: 'CLIENT' }))).toBeNull();
    expect(auditTargetLink(entry({ targetType: 'OUTBOX' }))).toBeNull();
  });

  it('traduce acciones conocidas y conserva las desconocidas', () => {
    expect(actionLabel('BLOCK_USER')).toBe('Bloquea usuario');
    expect(actionLabel('SOMETHING_NEW')).toBe('SOMETHING_NEW');
  });
});
