import { Route } from '@angular/router';
import { authGuard } from './auth/auth.guard';
import { requireAdminOrSuperadmin, requireSuperadmin } from './core/role-guards';

export const appRoutes: Route[] = [
  {
    path: '',
    pathMatch: 'full',
    redirectTo: 'login',
  },
  {
    path: 'login',
    loadComponent: () =>
      import('./pages/auth/login-page.component').then((m) => m.LoginPageComponent),
  },
  {
    path: 'auth/callback',
    loadComponent: () =>
      import('./pages/auth/auth-callback.component').then((m) => m.AuthCallbackComponent),
  },
  {
    path: 'app',
    canActivate: [authGuard],
    canMatch: [authGuard],
    loadComponent: () => import('./core/shell.component').then((m) => m.ShellComponent),
    children: [
      {
        path: '',
        pathMatch: 'full',
        loadComponent: () =>
          import('./pages/home/home-redirect.component').then((m) => m.HomeRedirectComponent),
      },
      {
        path: 'dashboard',
        pathMatch: 'full',
        redirectTo: 'apps',
      },
      {
        path: 'apps',
        canMatch: [requireAdminOrSuperadmin],
        loadComponent: () =>
          import('./pages/apps/apps-page.component').then((m) => m.AppsPageComponent),
      },
      {
        path: 'apps/:code',
        canMatch: [requireAdminOrSuperadmin],
        loadComponent: () =>
          import('./pages/apps/app-detail-page.component').then((m) => m.AppDetailPageComponent),
      },
      {
        path: 'security',
        canMatch: [requireSuperadmin],
        loadComponent: () =>
          import('./pages/security/global-security-page.component').then(
            (m) => m.GlobalSecurityPageComponent,
          ),
      },
      {
        path: 'clients',
        pathMatch: 'full',
        redirectTo: 'apps',
      },
      {
        path: 'roles',
        pathMatch: 'full',
        redirectTo: 'apps',
      },
      {
        path: 'users',
        canMatch: [requireSuperadmin],
        loadComponent: () =>
          import('./pages/users/users-page.component').then((m) => m.UsersPageComponent),
      },
      {
        path: 'self',
        loadComponent: () =>
          import('./pages/users/user-self-page.component').then((m) => m.UserSelfPageComponent),
      },
    ],
  },
  {
    path: '**',
    redirectTo: 'login',
  },
];
