import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { AuthService } from './auth.service';

/** Without a session, go to the login and keep where the person was going (P2.27). */
export const authGuard: CanActivateFn = async (_route, state) => {
  const auth = inject(AuthService);
  const router = inject(Router);
  if (await auth.ensureSession()) return true;
  const next = state?.url;
  return next && next.startsWith('/app/')
    ? router.createUrlTree(['/login'], { queryParams: { next } })
    : router.parseUrl('/login');
};
