/** Resumen de la seguridad de la cuenta propia: solo puntúa lo que el portal puede comprobar. */
export type ReviewStatus = 'ok' | 'warn' | 'info';
export type ReviewTab = 'email' | 'security' | 'passkeys' | 'sessions' | 'consents';

export interface ReviewItem {
  id: string;
  status: ReviewStatus;
  title: string;
  detail: string;
  action?: { label: string; tab: ReviewTab };
}

export interface ReviewInput {
  hasEmail: boolean;
  emailVerified: boolean;
  requireMfa: boolean;
  totpEnabled: boolean | null;
  /** Sesiones del navegador activas; null si no se pudieron leer. */
  activeSessions: number | null;
  /** Sesiones sin actividad en los últimos staleDays días. */
  staleSessions: number | null;
  consents: number;
}

export const STALE_SESSION_DAYS = 30;

export function buildAccountReview(input: ReviewInput): ReviewItem[] {
  const items: ReviewItem[] = [];
  if (!input.hasEmail) {
    items.push({
      id: 'email',
      status: 'warn',
      title: 'Correo',
      detail: 'No tienes correo. Sin él no podrás recuperar la cuenta.',
      action: { label: 'Añadir correo', tab: 'email' },
    });
  } else if (!input.emailVerified) {
    items.push({
      id: 'email',
      status: 'warn',
      title: 'Correo sin verificar',
      detail: 'Verifícalo para poder recuperar la cuenta y recibir avisos.',
      action: { label: 'Verificar correo', tab: 'email' },
    });
  } else {
    items.push({
      id: 'email',
      status: 'ok',
      title: 'Correo verificado',
      detail: 'Es la vía de recuperación y de avisos de tu cuenta.',
    });
  }

  if (input.requireMfa || input.totpEnabled) {
    items.push({
      id: 'mfa',
      status: 'ok',
      title: 'Segundo factor activado',
      detail: input.totpEnabled
        ? 'Usas una aplicación de códigos además de la contraseña.'
        : 'Se te pide un segundo paso al entrar.',
    });
  } else {
    items.push({
      id: 'mfa',
      status: 'warn',
      title: 'Sin segundo factor',
      detail: 'Activa una aplicación de códigos para que la contraseña sola no baste.',
      action: { label: 'Activar segundo factor', tab: 'security' },
    });
  }

  // Las passkeys viven en otro servicio: se muestran como información, sin puntuar.
  items.push({
    id: 'passkeys',
    status: 'info',
    title: 'Passkeys',
    detail: 'Revisa tus llaves de acceso y retira las que ya no uses.',
    action: { label: 'Gestionar passkeys', tab: 'passkeys' },
  });

  if (input.staleSessions === null || input.activeSessions === null) {
    items.push({
      id: 'sessions',
      status: 'info',
      title: 'Sesiones',
      detail: 'No se pudieron comprobar tus sesiones.',
      action: { label: 'Ver sesiones', tab: 'sessions' },
    });
  } else if (input.staleSessions > 0) {
    items.push({
      id: 'sessions',
      status: 'warn',
      title: `${input.staleSessions} sesión(es) sin uso reciente`,
      detail: `Llevan más de ${STALE_SESSION_DAYS} días sin actividad. Ciérralas si no las reconoces.`,
      action: { label: 'Revisar sesiones', tab: 'sessions' },
    });
  } else {
    items.push({
      id: 'sessions',
      status: 'ok',
      title: 'Sesiones al día',
      detail: `${input.activeSessions} sesión(es) activa(s), todas con uso reciente.`,
      action: { label: 'Ver sesiones', tab: 'sessions' },
    });
  }

  items.push({
    id: 'consents',
    status: input.consents > 0 ? 'info' : 'ok',
    title:
      input.consents > 0 ? `${input.consents} aplicación(es) con permiso` : 'Sin permisos dados',
    detail:
      input.consents > 0
        ? 'Revoca las que ya no uses.'
        : 'Ninguna aplicación tiene acceso a tu cuenta.',
    action: input.consents > 0 ? { label: 'Revisar permisos', tab: 'consents' } : undefined,
  });
  return items;
}

export function pendingCount(items: ReviewItem[]): number {
  return items.filter((i) => i.status === 'warn').length;
}

export function staleSessionCount(lastSeen: string[], now: number): number {
  const limit = now - STALE_SESSION_DAYS * 86_400_000;
  return lastSeen.filter((value) => {
    const t = Date.parse(value);
    return Number.isFinite(t) && t < limit;
  }).length;
}
