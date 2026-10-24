import { inject } from '@angular/core';
import { CanMatchFn, Router } from '@angular/router';
import { PermissionsService } from './permissions.service';

export const requireAdminOrSuperadmin: CanMatchFn = async () => {
  const perms = inject(PermissionsService);
  const router = inject(Router);
  await perms.ensureLoaded();
  if (perms.isSuperadmin() || perms.isAdmin()) return true;
  return router.parseUrl('/app/self');
};

export const requireSuperadmin: CanMatchFn = async () => {
  const perms = inject(PermissionsService);
  const router = inject(Router);
  await perms.ensureLoaded();
  if (perms.isSuperadmin()) return true;
  return router.parseUrl('/app/self');
};
