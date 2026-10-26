import { AuditEntry } from '../../services/admin-api.service';

export interface AuditLink {
  link: string;
  query?: Record<string, string>;
}

const ACTION_LABELS: Record<string, string> = {
  ACTIVATE_SIGNING_KEY: 'Activa clave de firma',
  AUDIT_EXPORT: 'Consulta la auditoría',
  BLOCK_USER: 'Bloquea usuario',
  CHANGE_PASSWORD: 'Cambia contraseña',
  CREATE_APP: 'Crea aplicación',
  CREATE_AUD: 'Crea audiencia',
  CREATE_CLIENT: 'Crea cliente',
  CREATE_ROLE: 'Crea rol',
  CREATE_SIGNING_KEY: 'Crea clave de firma',
  CREATE_USER: 'Crea usuario',
  DELETE_APP: 'Elimina aplicación',
  DELETE_AUD: 'Elimina audiencia',
  DELETE_CLIENT: 'Elimina cliente',
  DELETE_ROLE: 'Elimina rol',
  EMAIL_CHANGED: 'Cambia email',
  EMAIL_VERIFIED: 'Verifica email',
  FACTOR_RECOVERY_APPROVED: 'Aprueba recuperación de factor',
  FACTOR_RECOVERY_REQUESTED: 'Solicita recuperación de factor',
  OUTBOX_DEAD: 'Notificación descartada',
  PASSKEY_REGISTERED: 'Registra passkey',
  PASSKEY_REMOVED: 'Elimina passkey',
  PUBLISH_SIGNING_KEY: 'Publica clave de firma',
  REVOKE_ALL_SESSIONS: 'Cierra todas las sesiones',
  REVOKE_CONSENT: 'Revoca consentimiento',
  REVOKE_OP_SESSION: 'Cierra sesión de navegador',
  UNBLOCK_USER: 'Desbloquea usuario',
  UPDATE_APP: 'Modifica aplicación',
  UPDATE_CLIENT_AUDIENCES: 'Modifica audiencias del cliente',
  UPDATE_ROLE: 'Modifica rol',
  UPDATE_USER: 'Modifica usuario',
};

/** Readable label; unknown actions fall back to the raw code so nothing is hidden. */
export function actionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action;
}

/** Where the affected entity lives in the portal, if it has a page. */
export function auditTargetLink(entry: AuditEntry): AuditLink | null {
  const id = entry.targetId;
  const app = entry.appCode;
  switch (entry.targetType) {
    case 'USER':
      return id ? { link: '/app/users', query: { user: id } } : null;
    case 'APP':
      return id && !entry.action.startsWith('DELETE') ? { link: `/app/apps/${id}` } : null;
    case 'CLIENT':
      return app ? { link: `/app/apps/${app}`, query: { tab: 'clients' } } : null;
    case 'ROLE':
      return app ? { link: `/app/apps/${app}`, query: { tab: 'roles' } } : null;
    case 'AUD':
      return app ? { link: `/app/apps/${app}`, query: { tab: 'audiences' } } : null;
    case 'KEY':
      return { link: '/app/security' };
    default:
      return null;
  }
}
