import { TestBed } from '@angular/core/testing';
import { Route, Router, UrlSegment, UrlTree } from '@angular/router';
import { appRoutes } from '../app.routes';
import { requireSuperadmin } from './role-guards';
import { PermissionsService } from './permissions.service';

describe('Permisos de seguridad y auditoría', () => {
  it.each(['security', 'audit'])('protege /app/%s con requireSuperadmin', (path) => {
    const app = appRoutes.find((route) => route.path === 'app');
    const child = app?.children?.find((route) => route.path === path);
    expect(child?.canMatch).toContain(requireSuperadmin);
  });

  it('espera a cargar los permisos y solo admite a superadmins', async () => {
    const denied = {} as UrlTree;
    const permissions = {
      ensureLoaded: vi.fn(async () => undefined),
      isSuperadmin: vi.fn(() => false),
    };
    const router = { parseUrl: vi.fn(() => denied) };
    TestBed.configureTestingModule({
      providers: [
        { provide: PermissionsService, useValue: permissions },
        { provide: Router, useValue: router },
      ],
    });

    const result = await TestBed.runInInjectionContext(() =>
      requireSuperadmin(
        {} as Route,
        [] as UrlSegment[],
        {} as Parameters<typeof requireSuperadmin>[2],
      ),
    );

    expect(permissions.ensureLoaded).toHaveBeenCalledOnce();
    expect(result).toBe(denied);
  });

  it('permite la ruta al superadmin', async () => {
    TestBed.configureTestingModule({
      providers: [
        {
          provide: PermissionsService,
          useValue: { ensureLoaded: vi.fn(async () => undefined), isSuperadmin: () => true },
        },
        { provide: Router, useValue: { parseUrl: vi.fn() } },
      ],
    });

    const result = await TestBed.runInInjectionContext(() =>
      requireSuperadmin(
        {} as Route,
        [] as UrlSegment[],
        {} as Parameters<typeof requireSuperadmin>[2],
      ),
    );

    expect(result).toBe(true);
  });
});
