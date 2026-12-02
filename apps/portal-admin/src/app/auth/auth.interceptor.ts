import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { catchError, tap, throwError, timeout } from 'rxjs';
import { AuthService } from './auth.service';
import { PORTAL_CONFIG } from './portal-config';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Calls to the BFF proxy carry only the session cookie; writes add the session's CSRF token
 * (ADR 0018). The browser never sees a bearer token.
 */
export const authInterceptor: HttpInterceptorFn = (request, next) => {
  const config = inject(PORTAL_CONFIG);
  const target = new URL(request.url, config.transportOrigin);
  const base = new URL(config.apiBase);
  if (
    target.origin !== base.origin ||
    !(target.pathname === base.pathname || target.pathname.startsWith(`${base.pathname}/`))
  ) {
    return next(request);
  }
  const auth = inject(AuthService);
  const csrf = auth.csrfToken();
  const revision = auth.revision();
  const outgoing = request.clone({
    withCredentials: true,
    setHeaders: !SAFE_METHODS.has(request.method) && csrf ? { 'X-CSRF-Token': csrf } : {},
  });
  return next(outgoing).pipe(
    timeout({ first: 15_000 }),
    // Every call through the BFF renews the server session's inactivity time.
    tap({ complete: () => auth.noteActivity() }),
    catchError((error: unknown) => {
      if (error instanceof HttpErrorResponse && error.status !== 0 && error.status !== 401)
        auth.noteActivity();
      if (
        error instanceof HttpErrorResponse &&
        error.status === 401 &&
        auth.revision() === revision
      )
        auth.invalidate();
      if (
        error instanceof HttpErrorResponse &&
        error.status === 403 &&
        (error.error as { error?: unknown } | null)?.error === 'reauthentication_required'
      )
        auth.reauthenticationRequired.set(true);
      return throwError(() => error);
    }),
  );
};
