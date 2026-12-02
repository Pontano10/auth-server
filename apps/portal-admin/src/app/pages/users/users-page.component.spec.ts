import { PermissionsService } from '../../core/permissions.service';
import { AuthService } from '../../auth/auth.service';
import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter } from '@angular/router';
import { BehaviorSubject, of, Subject } from 'rxjs';
import { AdminApiService, AdminUserDetailsResponse } from '../../services/admin-api.service';
import { UsersPageComponent, toUserTab } from './users-page.component';

it('no restaura la ficha de una identidad después de cerrar su selección', () => {
  const detail = new Subject<AdminUserDetailsResponse>();
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      {
        provide: AuthService,
        useValue: { userId: () => 'actor', login: vi.fn(), sessionRevoked: vi.fn() },
      },
      {
        provide: AdminApiService,
        useValue: {
          listUsersPage: () => of({ items: [], total: 0, page: 0, size: 20 }),
          listApps: () => of([]),
          listRoles: () => of([]),
          pendingInvitations: () => of([]),
          getUserAdmin: () => detail,
          sessions: () => of([]),
        },
      },
    ],
  });
  TestBed.overrideComponent(UsersPageComponent, { set: { template: '', imports: [] } });
  const fixture = TestBed.createComponent(UsersPageComponent);
  const profile = {
    userId: 'first',
    username: 'Primero',
    email: '',
    enabled: true,
    requireMfa: false,
  };
  fixture.componentInstance.selected.set({ profile, rolesByApp: [], appStates: [] });
  fixture.componentInstance.selectUser({ ...profile, userId: 'second' });
  expect(fixture.componentInstance.selected()).toBeNull();
  fixture.componentInstance.clearSelection();
  detail.next({ profile, rolesByApp: [], appStates: [] });
  detail.complete();
  expect(fixture.componentInstance.selected()).toBeNull();
  fixture.destroy();
});

describe('Vista de usuarios', () => {
  const profile = {
    userId: 'u-1',
    username: 'ana',
    email: 'ana@example.test',
    enabled: true,
    requireMfa: true,
    mfaMethod: 'WEBAUTHN',
    emailVerified: true,
    emailVerifiedAt: '2026-10-20T10:00:00Z',
  };

  function create(queryParams: Record<string, string> = {}) {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: ActivatedRoute, useValue: routeWith(queryParams) },
        { provide: AuthService, useValue: { userId: () => 'actor', login: vi.fn() } },
        { provide: PermissionsService, useValue: { isSuperadmin: () => true } },
        {
          provide: AdminApiService,
          useValue: {
            listUsersPage: () => of({ items: [profile], total: 41, page: 1, size: 20 }),
            listApps: () => of([{ code: 'APP' }]),
            listRoles: () => of([]),
            pendingInvitations: () => of([]),
            coordinateCardStatus: () => of({ active: false }),
            getUserAdmin: () =>
              of({
                profile,
                rolesByApp: [{ appCode: 'APP', roles: ['admin'] }],
                appStates: [
                  {
                    appCode: 'APP',
                    pwdAttempts: 1,
                    mfaAttempts: 0,
                    lockPwdUntil: '2099-01-01T10:00:00Z',
                  },
                ],
              }),
          },
        },
      ],
    });
    const fixture = TestBed.createComponent(UsersPageComponent);
    fixture.detectChanges();
    return fixture;
  }

  function routeWith(params: Record<string, string>) {
    const map = convertToParamMap(params);
    return { queryParamMap: new BehaviorSubject(map), snapshot: { queryParamMap: map } };
  }

  it('lista los usuarios en una tabla con rango y estado', () => {
    const fixture = create();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelectorAll('table.users-table tbody tr')).toHaveLength(1);
    expect(el.textContent).toContain('Activo');
    expect(el.textContent).toContain('Passkey');
    expect(fixture.componentInstance.rangeText()).toBe('Mostrando 21–21 de 41');
    fixture.destroy();
  });

  it('abre la ficha con pestañas separadas y muestra solo la de la URL', () => {
    const fixture = create({ user: 'u-1', tab: 'roles' });
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelectorAll('nav.tabs button')).toHaveLength(5);
    expect(el.textContent).toContain('Roles por aplicación');
    expect(el.textContent).not.toContain('Bloqueado hasta');
    expect(el.querySelector('input[name=editUsername]')).toBeNull();
    fixture.destroy();
  });

  it('la pestaña de seguridad reúne contraseña, bloqueos y actividad', () => {
    const fixture = create({ user: 'u-1', tab: 'seguridad' });
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Bloqueado hasta');
    expect(el.textContent).toContain('Contraseña');
    expect(el.textContent).toContain('Actividad');
    fixture.destroy();
  });

  it('el alta describe el usuario de acceso y solo ofrece los campos admitidos', async () => {
    const fixture = create();
    fixture.componentInstance.startCreate();
    fixture.detectChanges();
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Nombre de usuario');
    expect(el.textContent).toContain('Para iniciar sesión');
    expect(el.querySelector('input[name=createUserId]')).toBeNull();
    expect(el.querySelector('select[name=createMfaMethod] option[value=WEBAUTHN]')).toBeNull();
    const input = el.querySelector<HTMLInputElement>('input[name=createUsername]')!;
    expect(input.maxLength).toBe(64);
    expect(input.pattern).toBe(fixture.componentInstance.usernamePattern);
    input.value = 'Nombre Apellidos';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    await fixture.whenStable();
    expect(el.querySelector<HTMLButtonElement>('button[type=submit]')!.disabled).toBe(true);
    fixture.destroy();
  });

  it('ayudas de presentación', () => {
    const c = create().componentInstance;
    expect(toUserTab('seguridad')).toBe('seguridad');
    expect(toUserTab('x')).toBe('perfil');
    expect(toUserTab(null)).toBe('perfil');
    expect(c.initials(' ana')).toBe('AN');
    expect(c.initials('')).toBe('?');
    expect(c.mfaLabel(null)).toBe('MFA');
    expect(c.mfaLabel('EMAIL_CODE')).toBe('Código por correo');
  });
});
