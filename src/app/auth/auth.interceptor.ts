import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { catchError, from, switchMap, throwError, timeout } from 'rxjs';
import { AuthService } from './auth.service';
import { PORTAL_CONFIG } from './portal-config';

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
  return from(auth.getValidAccessToken()).pipe(
    switchMap((token) => {
      if (!token) {
        auth.invalidate();
        return throwError(() => new HttpErrorResponse({ status: 401 }));
      }
      const revision = auth.revision();
      return next(request.clone({ setHeaders: { Authorization: `Bearer ${token}` } })).pipe(
        timeout({ first: 15_000 }),
        catchError((error: unknown) => {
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
    }),
  );
};
