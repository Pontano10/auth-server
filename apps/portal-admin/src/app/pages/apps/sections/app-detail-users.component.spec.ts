import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { PermissionsService } from '../../../core/permissions.service';
import { AdminApiService, UserSummaryResponse } from '../../../services/admin-api.service';
import { AppDetailUsersComponent } from './app-detail-users.component';

describe('Añadir un usuario existente a una aplicación', () => {
  const existing: UserSummaryResponse = {
    userId: 'u-1',
    username: 'ana',
    email: 'ana@example.test',
    enabled: true,
    roles: [],
  };
  const api = {
    listUsersPageByApp: vi.fn(),
    listRoles: vi.fn(),
    lookupAppUser: vi.fn(),
    setUserRoles: vi.fn(),
  };

  beforeEach(() => {
    vi.resetAllMocks();
    api.listUsersPageByApp.mockReturnValue(of({ items: [], total: 0, page: 0, size: 20 }));
    api.listRoles.mockReturnValue(of([{ id: 1, name: 'lector' }]));
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: AdminApiService, useValue: api },
        { provide: PermissionsService, useValue: { isSuperadmin: () => false } },
      ],
    });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });

  function setup() {
    const fixture = TestBed.createComponent(AppDetailUsersComponent);
    fixture.componentInstance.appCode = 'COMPRAS';
    fixture.componentInstance.ngOnChanges({
      appCode: {
        currentValue: 'COMPRAS',
        previousValue: '',
        firstChange: true,
        isFirstChange: () => true,
      },
    });
    fixture.detectChanges();
    return fixture;
  }

  it('busca por email exacto y la añade con los roles elegidos', () => {
    api.lookupAppUser.mockReturnValue(of(existing));
    api.setUserRoles.mockReturnValue(of({ appCode: 'COMPRAS', roles: ['lector'] }));
    const f = setup();
    const c = f.componentInstance;
    expect(f.nativeElement.textContent).toContain('Añadir usuario existente');
    c.existingIdentifier = '  ana@example.test ';
    c.lookupExisting();
    expect(api.lookupAppUser).toHaveBeenCalledWith('COMPRAS', 'ana@example.test');
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('ana@example.test');
    c.addExisting();
    expect(api.setUserRoles).not.toHaveBeenCalled();
    const check = { target: { checked: true } } as unknown as Event;
    c.toggleExistingRole('lector', check);
    c.toggleExistingRole('lector', check);
    expect(c.existingRoles).toEqual(['lector']);
    c.addExisting();
    expect(api.setUserRoles).toHaveBeenCalledWith('COMPRAS', 'u-1', { roles: ['lector'] });
    expect(c.existingUser()).toBeNull();
    expect(c.existingIdentifier).toBe('');
    expect(api.listUsersPageByApp).toHaveBeenCalledTimes(2);
  });

  it('avisa si ya pertenece, si no existe o si falla el servidor', () => {
    api.lookupAppUser.mockReturnValue(of({ ...existing, enabled: false, roles: ['lector'] }));
    const f = setup();
    const c = f.componentInstance;
    c.lookupExisting();
    expect(api.lookupAppUser).not.toHaveBeenCalled();
    c.existingIdentifier = 'ana';
    c.lookupExisting();
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('Ya está en la aplicación');
    expect(f.nativeElement.textContent).toContain('Bloqueado');
    c.toggleExistingRole('lector', { target: { checked: true } } as unknown as Event);
    c.toggleExistingRole('lector', { target: { checked: false } } as unknown as Event);
    expect(c.existingRoles).toEqual([]);

    api.lookupAppUser.mockReturnValue(throwError(() => ({ status: 404 })));
    c.lookupExisting();
    expect(c.errorExisting()).toContain('No hay ninguna cuenta');
    expect(c.existingUser()).toBeNull();

    api.lookupAppUser.mockReturnValue(throwError(() => ({ status: 403 })));
    c.lookupExisting();
    expect(c.errorExisting()).toBeTruthy();
    expect(c.errorExisting()).not.toContain('No hay ninguna cuenta');

    api.lookupAppUser.mockReturnValue(of(existing));
    api.setUserRoles.mockReturnValue(throwError(() => ({ status: 403 })));
    c.lookupExisting();
    c.toggleExistingRole('lector', { target: { checked: true } } as unknown as Event);
    c.addExisting();
    expect(c.errorExisting()).toBeTruthy();
    expect(c.busy()).toBe(false);
  });
});
