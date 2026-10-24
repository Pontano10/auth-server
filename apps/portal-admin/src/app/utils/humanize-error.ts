import { HttpErrorResponse } from '@angular/common/http';

export function humanizeError(error: unknown): string {
  if (!(error instanceof HttpErrorResponse)) return 'No se ha podido completar la operación.';
  if (error.status === 0) return 'No se puede conectar con el servidor. Comprueba tu conexión.';
  if (error.status === 401) return 'Tu sesión ha caducado. Vuelve a iniciar sesión.';
  if (
    error.status === 403 &&
    error.error &&
    typeof error.error === 'object' &&
    error.error.error === 'reauthentication_required'
  )
    return 'Vuelve a autenticarte para realizar esta operación de identidad.';
  if (error.status === 403) return 'No tienes permisos para realizar esta acción.';
  if (error.status === 429)
    return 'Demasiadas solicitudes. Espera unos instantes e inténtalo de nuevo.';
  if (error.status >= 500) return 'El servidor no ha podido completar la operación.';
  const body: unknown = error.error;
  if (body && typeof body === 'object') {
    const record = body as Record<string, unknown>;
    for (const key of ['detail', 'message', 'error_description']) {
      const value = record[key];
      if (typeof value === 'string' && value.trim()) return value.slice(0, 400);
    }
  }
  return 'No se ha podido completar la operación. Revisa los datos introducidos.';
}

/** A lost response does not establish that an identity change rolled back. Never replay it here. */
export function recoveryError(error: unknown): string {
  if (error instanceof HttpErrorResponse && (error.status === 0 || error.status >= 500))
    return 'No se pudo confirmar el resultado. Comprueba el estado antes de repetir la operación. No se reintentará automáticamente.';
  return humanizeError(error);
}
