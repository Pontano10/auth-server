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
        path: 'groups',
        canMatch: [requireAdminOrSuperadmin],
        loadComponent: () =>
          import('./pages/groups/groups-page.component').then((m) => m.GroupsPageComponent),
      },
      {
        path: 'groups/:id',
        canMatch: [requireAdminOrSuperadmin],
        loadComponent: () =>
          import('./pages/groups/groups-page.component').then((m) => m.GroupsPageComponent),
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
        path: 'configuration',
        canMatch: [requireSuperadmin],
        loadComponent: () =>
          import('./pages/configuration/configuration-page.component').then(
            (m) => m.ConfigurationPageComponent,
          ),
      },
      {
        path: 'identity-providers',
        canMatch: [requireSuperadmin],
        loadComponent: () =>
          import('./pages/security/identity-providers-page.component').then(
            (m) => m.IdentityProvidersPageComponent,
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
        path: 'overview',
        canMatch: [requireSuperadmin],
        loadComponent: () =>
          import('./pages/overview/overview-page.component').then((m) => m.OverviewPageComponent),
      },
      {
        path: 'access',
        canMatch: [requireSuperadmin],
        loadComponent: () =>
          import('./pages/access/access-page.component').then((m) => m.AccessPageComponent),
      },
      {
        path: 'audit',
        canMatch: [requireSuperadmin],
        loadComponent: () =>
          import('./pages/audit/audit-page.component').then((m) => m.AuditPageComponent),
      },
      {
        path: 'notifications',
        canMatch: [requireSuperadmin],
        loadComponent: () =>
          import('./pages/notifications/notifications-page.component').then(
            (m) => m.NotificationsPageComponent,
          ),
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
