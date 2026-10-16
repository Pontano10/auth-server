import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { Subject } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import { AdminApiService, AdminMeResponse } from '../services/admin-api.service';
import { PermissionsService } from './permissions.service';

describe('Permisos coherentes con la sesión', () => {
  it('comparte la petición de permisos entre los guards concurrentes', async () => {
    const response = new Subject<AdminMeResponse>();
    const api = { me: vi.fn(() => response) };
    const auth = { isAuthenticated: signal(true), revision: signal(1) };
    TestBed.configureTestingModule({
      providers: [
        { provide: AuthService, useValue: auth },
        { provide: AdminApiService, useValue: api },
      ],
    });
    const permissions = TestBed.inject(PermissionsService);
    const first = permissions.ensureLoaded();
    const second = permissions.ensureLoaded();
    expect(api.me).toHaveBeenCalledOnce();
    response.next({ userId: 'fixture', authorities: ['ROLE_GLOBAL_superadmin'] });
    await Promise.all([first, second]);
    expect(permissions.isSuperadmin()).toBe(true);
  });
  it('no restaura permisos de una petición que termina después del logout', async () => {
    const response = new Subject<AdminMeResponse>();
    const auth = { isAuthenticated: signal(true), revision: signal(1) };
    TestBed.configureTestingModule({
      providers: [
        { provide: AuthService, useValue: auth },
        { provide: AdminApiService, useValue: { me: () => response } },
      ],
    });
    const permissions = TestBed.inject(PermissionsService);
    const loading = permissions.ensureLoaded();
    auth.isAuthenticated.set(false);
    auth.revision.set(2);
    await permissions.ensureLoaded();
    response.next({ userId: 'fixture', authorities: ['ROLE_GLOBAL_superadmin'] });
    await loading;
    expect(permissions.isSuperadmin()).toBe(false);
    expect(permissions.authorities()).toEqual([]);
  });
});
