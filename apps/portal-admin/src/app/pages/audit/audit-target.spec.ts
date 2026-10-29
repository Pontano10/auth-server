import { AuditEntry } from '../../services/admin-api.service';
import {
  actionLabel,
  auditCategory,
  auditDetail,
  auditHasObject,
  auditTargetLink,
} from './audit-target';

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
    expect(actionLabel('BLOCK_USER')).toBe('Bloquea a un usuario');
    expect(actionLabel('ENCRYPT_SIGNING_KEYS')).toBe('Recifra las claves privadas');
    expect(actionLabel('SOMETHING_NEW')).toBe('SOMETHING_NEW');
  });
});

describe('Textos de auditoría', () => {
  it('explica en palabras lo que antes eran códigos', () => {
    const exported = entry({
      action: 'AUDIT_EXPORT',
      targetType: 'AUDIT',
      targetId: '1',
      details: '2026-10-26T22:41:04.769Z/2026-10-27T22:41:04.769Z rows=8',
    });
    expect(auditDetail(exported)).toContain('8 registros');
    expect(auditHasObject(exported)).toBe(false);
    expect(auditDetail(entry({ action: 'CREATE_USER', details: 'ana' }))).toBe('Usuario «ana»');
    expect(
      auditDetail(entry({ action: 'ENCRYPT_SIGNING_KEYS', details: 'count=2 kek=next' })),
    ).toBe('2 claves recifradas');
    expect(auditDetail(entry({ action: 'UPDATE_ROLE', details: 'from=a,to=b' }))).toBe(
      '«a» pasa a «b»',
    );
    expect(auditDetail(entry({ action: 'PASSKEY_REMOVED', details: 'opaque-id' }))).toBe('');
    expect(auditDetail(entry({ action: 'SOMETHING_NEW', details: 'raw' }))).toBe('raw');
    expect(
      auditDetail(entry({ action: 'STEP_UP', targetType: 'ACTION', targetId: 'USER_CREATE' })),
    ).toBe('Para crear un usuario');
    expect(
      auditDetail(
        entry({ action: 'STEP_UP', targetType: 'ACTION', targetId: 'KEY_ENCRYPT_EXISTING' }),
      ),
    ).toBe('Para recifrar las claves privadas');
  });

  it('agrupa por familias y conserva los códigos desconocidos', () => {
    expect(auditCategory(entry({}))).toBe('Usuarios');
    expect(auditCategory(entry({ action: 'PASSKEY_REGISTERED' }))).toBe('Seguridad');
    expect(auditCategory(entry({ targetType: 'KEY', action: 'CREATE_SIGNING_KEY' }))).toBe(
      'Claves',
    );
    expect(auditCategory(entry({ targetType: 'OUTBOX', action: 'OUTBOX_DEAD' }))).toBe('Sistema');
    expect(actionLabel('SOMETHING_NEW')).toBe('SOMETHING_NEW');
  });
});
