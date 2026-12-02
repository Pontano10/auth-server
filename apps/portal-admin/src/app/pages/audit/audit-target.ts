import { AuditEntry } from '../../services/admin-api.service';

export interface AuditLink {
  link: string;
  query?: Record<string, string>;
}

const ACTION_LABELS: Record<string, string> = {
  ACTIVATE_SIGNING_KEY: 'Activa una clave de firma',
  AUDIT_EXPORT: 'Consulta la auditoría',
  BLOCK_USER: 'Bloquea a un usuario',
  CHANGE_PASSWORD: 'Cambia la contraseña de un usuario',
  CLEAR_LOCKS: 'Quita los bloqueos temporales de un usuario',
  CREATE_APP: 'Crea una aplicación',
  CREATE_AUD: 'Crea una audiencia',
  CREATE_CLIENT: 'Crea un cliente',
  CREATE_ENDPOINT_POLICY: 'Crea una regla de acceso',
  CREATE_ROLE: 'Crea un rol',
  CREATE_SIGNING_KEY: 'Crea una clave de firma',
  CREATE_USER: 'Crea un usuario',
  DELETE_APP: 'Elimina una aplicación',
  DELETE_AUD: 'Elimina una audiencia',
  DELETE_CLIENT: 'Elimina un cliente',
  DELETE_ENDPOINT_POLICY: 'Elimina una regla de acceso',
  DELETE_ROLE: 'Elimina un rol',
  DESCRIBE_OP_SESSION: 'Pone nombre a una sesión de navegador',
  EMAIL_CHANGED: 'Cambia su correo',
  EMAIL_VERIFICATION_REJECTED: 'Rechaza la verificación de correo',
  EMAIL_VERIFICATION_REQUEST: 'Pide verificar su correo',
  EMAIL_VERIFIED: 'Verifica su correo',
  ENCRYPT_SIGNING_KEYS: 'Recifra las claves privadas',
  FACTOR_RECOVERY_APPROVED: 'Aprueba la recuperación del segundo factor',
  FACTOR_RECOVERY_CODES_GENERATED: 'Genera códigos de respaldo',
  FACTOR_RECOVERY_CODE_USED: 'Usa un código de respaldo',
  FACTOR_RECOVERY_REJECTED: 'Rechaza la recuperación del segundo factor',
  FACTOR_RECOVERY_REQUESTED: 'Pide recuperar el segundo factor',
  FACTOR_REPLACED: 'Sustituye el segundo factor',
  OUTBOX_DEAD: 'Aviso a una aplicación descartado',
  PASSKEY_AUTHENTICATED: 'Inicia sesión con passkey',
  PASSKEY_RECOVERED: 'Recupera el acceso con passkey',
  PASSKEY_REGISTERED: 'Registra una passkey',
  PASSKEY_REMOVED: 'Elimina una passkey',
  PASSWORD_RECOVERED: 'Recupera su contraseña',
  PASSWORD_RECOVERY_REJECTED: 'Rechaza recuperar la contraseña',
  PASSWORD_RECOVERY_REQUEST: 'Pide recuperar su contraseña',
  PUBLISH_SIGNING_KEY: 'Publica o retira una clave de firma',
  REVOKE_ALL_SESSIONS: 'Cierra todas las sesiones de un usuario',
  REVOKE_CONSENT: 'Revoca un acceso autorizado',
  REVOKE_OP_SESSION: 'Cierra una sesión de navegador',
  REVOKE_SESSION: 'Cierra una sesión de una aplicación',
  RISK_STEP_UP: 'Se le pide un segundo factor por un acceso inusual',
  SET_APP_ADMINS: 'Cambia los administradores de la aplicación',
  STEP_UP: 'Confirma su identidad para una operación sensible',
  UNBLOCK_USER: 'Desbloquea a un usuario',
  UPDATE_APP: 'Modifica una aplicación',
  UPDATE_AUD: 'Modifica una audiencia',
  UPDATE_CLIENT: 'Modifica un cliente',
  UPDATE_CLIENT_AUDIENCES: 'Cambia las audiencias de un cliente',
  UPDATE_ENDPOINT_POLICY: 'Modifica una regla de acceso',
  UPDATE_ROLE: 'Modifica un rol',
  UPDATE_ROLE_PERMISSION: 'Cambia los permisos de un rol',
  UPDATE_SESSION_SECURITY: 'Cambia los límites de sesión',
  UPDATE_USER: 'Modifica un usuario',
  UPDATE_USER_ROLES: 'Cambia los roles de un usuario',
};

const STEP_UP_LABELS: Record<string, string> = {
  CLIENT_CREATE: 'crear un cliente',
  CLIENT_UPDATE: 'modificar un cliente',
  KEY_ENCRYPT_EXISTING: 'recifrar las claves privadas',
  USER_CREATE: 'crear un usuario',
  USER_UPDATE: 'modificar un usuario',
  SESSION_SECURITY_GLOBAL: 'cambiar los límites de sesión globales',
  SESSION_SECURITY_APP: 'cambiar los límites de sesión de una aplicación',
  SESSION_SECURITY_CLIENT: 'cambiar los límites de sesión de un cliente',
};

/** Readable label; unknown actions fall back to the raw code so nothing is hidden. */
export function actionLabel(action: string): string {
  return ACTION_LABELS[action] ?? action;
}

const CATEGORY_BY_TARGET: Record<string, string> = {
  USER: 'Usuarios',
  APP: 'Aplicaciones',
  CLIENT: 'Aplicaciones',
  ROLE: 'Aplicaciones',
  AUD: 'Aplicaciones',
  ENDPOINT_POLICY: 'Aplicaciones',
  KEY: 'Claves',
  SESSION: 'Sesiones',
  OP_SESSION: 'Sesiones',
  CONSENT: 'Sesiones',
};

/** Coarse family used to group and filter entries. */
export function auditCategory(entry: AuditEntry): string {
  if (entry.action.startsWith('PASSKEY') || entry.action.startsWith('FACTOR')) return 'Seguridad';
  if (entry.action === 'STEP_UP' || entry.action === 'UPDATE_SESSION_SECURITY') return 'Seguridad';
  return CATEGORY_BY_TARGET[entry.targetType ?? ''] ?? 'Sistema';
}

function shortDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleString('es-ES', { dateStyle: 'short', timeStyle: 'short' });
}

/**
 * What the entry means in plain words. Opaque identifiers (passkey and request ids) are left out;
 * unknown formats are shown as they are so nothing is hidden.
 */
export function auditDetail(entry: AuditEntry): string {
  const d = entry.details ?? '';
  switch (entry.action) {
    case 'AUDIT_EXPORT': {
      const m = /^(\S+)\/(\S+) rows=(\d+)$/.exec(d);
      return m ? `Periodo del ${shortDate(m[1])} al ${shortDate(m[2])} · ${m[3]} registros` : d;
    }
    case 'STEP_UP': {
      const what = STEP_UP_LABELS[entry.targetId ?? ''];
      return what ? `Para ${what}` : d;
    }
    case 'CREATE_USER':
      return d ? `Usuario «${d}»` : '';
    case 'CREATE_SIGNING_KEY':
      return d.startsWith('alg=') ? `Algoritmo ${d.slice(4)}` : d;
    case 'PUBLISH_SIGNING_KEY':
      return d === 'published=true' ? 'Ahora es pública' : d === 'published=false' ? 'Retirada' : d;
    case 'ENCRYPT_SIGNING_KEYS': {
      const m = /^count=(\d+)/.exec(d);
      return m ? `${m[1]} claves recifradas` : d;
    }
    case 'OUTBOX_DEAD':
      return d ? `Motivo: ${d}` : '';
    case 'REVOKE_ALL_SESSIONS':
      return d ? `Motivo: ${d}` : '';
    case 'UPDATE_ROLE':
    case 'UPDATE_AUD': {
      const m = /^from=(.*),to=(.*)$/.exec(d);
      return m ? `«${m[1]}» pasa a «${m[2]}»` : d;
    }
    case 'UPDATE_USER_ROLES':
      return d ? `Roles: ${d.split(',').join(', ')}` : 'Sin roles';
    case 'SET_APP_ADMINS':
      return d ? `Administradores: ${d.split(',').join(', ')}` : 'Sin administradores';
    case 'PASSWORD_RECOVERED':
      return 'Se cerraron las sesiones por precaución';
    case 'PASSKEY_AUTHENTICATED':
    case 'PASSKEY_RECOVERED':
    case 'PASSKEY_REGISTERED':
    case 'PASSKEY_REMOVED':
    case 'FACTOR_RECOVERY_CODES_GENERATED':
    case 'FACTOR_RECOVERY_CODE_USED':
    case 'FACTOR_RECOVERY_REQUESTED':
    case 'FACTOR_RECOVERY_APPROVED':
    case 'FACTOR_REPLACED':
      return '';
    default:
      return d;
  }
}

/** Whether "Sobre" names a real object; some entries (a query, a confirmation) have none. */
export function auditHasObject(entry: AuditEntry): boolean {
  return (
    !!entry.targetId &&
    !['AUDIT', 'ACTION'].includes(entry.targetType ?? '') &&
    entry.action !== 'STEP_UP'
  );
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
