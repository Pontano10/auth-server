import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, Router, convertToParamMap, provideRouter } from '@angular/router';
import { signal } from '@angular/core';
import { of, throwError } from 'rxjs';
import { AuthService } from '../../auth/auth.service';
import { PermissionsService } from '../../core/permissions.service';
import { AdminApiService } from '../../services/admin-api.service';
import { UserSelfPageComponent } from './user-self-page.component';

function setup() {
  const status = {
    email: 'owner@example.test',
    verified: false,
    verifiedAt: null,
    emailVersion: 1,
    challengeId: null,
    expiresAt: null,
  };
  const api = {
    profile: vi.fn(() =>
      of({
        userId: 'owner',
        username: 'Owner',
        email: status.email,
        enabled: true,
        requireMfa: false,
      }),
    ),
    emailVerification: vi.fn(() => of(status)),
    rolesByUser: () => of([]),
    consents: () => of([]),
    requestEmailVerification: vi.fn(() =>
      of({ ...status, challengeId: 'challenge', expiresAt: '2030-01-01T00:10:00Z' }),
    ),
    confirmEmailVerification: vi.fn(() => of(undefined)),
    changeEmail: vi.fn(() => of({ currentSessionRevoked: true })),
  };
  const perms = { isAdmin: signal(false), isSuperadmin: signal(false) };
  const auth = {
    userId: () => 'owner',
    sessionRevoked: vi.fn(),
    login: vi.fn(),
    sessionExpiresAt: () => new Date('2026-01-01T10:00:00Z'),
    sessionLimits: () => ({
      idleSeconds: 900,
      idleSource: 'client_profile',
      absoluteSeconds: 28800,
      absoluteSource: 'environment',
      environmentIdleSeconds: 1800,
      environmentAbsoluteSeconds: 28800,
    }),
  };
  TestBed.configureTestingModule({
    providers: [
      { provide: AdminApiService, useValue: api },
      { provide: AuthService, useValue: auth },
      { provide: PermissionsService, useValue: perms },
      provideRouter([]),
    ],
  });
  TestBed.overrideComponent(UserSelfPageComponent, { set: { template: '', imports: [] } });
  const fixture = TestBed.createComponent(UserSelfPageComponent);
  return { fixture, component: fixture.componentInstance, api, auth, perms };
}
it('solicita un reto y confirma sin conservar el código después del intento', () => {
  const { fixture, component, api } = setup();
  component.requestVerification();
  component.verificationCode = '12345678';
  component.confirmVerification();
  expect(api.confirmEmailVerification).toHaveBeenCalledWith('owner', 'challenge', '12345678');
  expect(component.verificationCode).toBe('');
  expect(component.verification()?.challengeId).toBeNull();
  fixture.destroy();
});
it('mantiene el reto y limpia el código al rechazar una confirmación', () => {
  const { fixture, component, api } = setup();
  component.requestVerification();
  api.confirmEmailVerification.mockReturnValue(throwError(() => ({ status: 400 })));
  component.verificationCode = '12345678';
  component.confirmVerification();
  expect(component.verificationCode).toBe('');
  expect(component.verification()?.challengeId).toBe('challenge');
  expect(component.error()).toBeTruthy();
  fixture.destroy();
});
it('un código mal formado no envía confirmación', () => {
  const { fixture, component, api } = setup();
  component.requestVerification();
  component.verificationCode = '123';
  component.confirmVerification();
  expect(api.confirmEmailVerification).not.toHaveBeenCalled();
  fixture.destroy();
});
it('cambiar el correo cierra la sesión local y elimina el reto anterior', () => {
  const { fixture, component, api, auth } = setup();
  component.requestVerification();
  component.newEmail = ' new@example.test ';
  component.changeEmail();
  expect(api.changeEmail).toHaveBeenCalledWith('owner', 'new@example.test');
  expect(auth.sessionRevoked).toHaveBeenCalledOnce();
  expect(component.verification()).toBeNull();
  fixture.destroy();
});
it('un rechazo de autenticación reciente conserva el perfil y muestra el error', () => {
  const { fixture, component, api, auth } = setup();
  api.requestEmailVerification.mockReturnValue(throwError(() => ({ status: 403 })));
  component.requestVerification();
  expect(component.error()).toBeTruthy();
  expect(component.busy()).toBe(false);
  expect(auth.sessionRevoked).not.toHaveBeenCalled();
  fixture.destroy();
});

it('explica qué tiempos de sesión se aplican y de dónde sale cada uno', () => {
  const { fixture, component } = setup();
  expect(component.duration(900)).toBe('15 min');
  expect(component.duration(28800)).toBe('8 h');
  expect(component.duration(5400)).toBe('1 h 30 min');
  expect(component.limitSource('environment')).toContain('tope del servidor');
  expect(component.limitSource('client_profile')).toContain('perfil de sesión');
  fixture.destroy();
});

describe('Pestañas de Mi perfil', () => {
  it('abre el resumen por defecto y cada pestaña tiene su dirección', () => {
    const { fixture, component } = setup();
    const router = TestBed.inject(Router);
    const navigate = vi.spyOn(router, 'navigate').mockResolvedValue(true);
    expect(component.tab()).toBe('summary');
    component.selectTab('sessions');
    expect(navigate).toHaveBeenLastCalledWith(
      [],
      expect.objectContaining({ queryParams: { tab: 'sessions' } }),
    );
    component.selectTab('summary');
    expect(navigate).toHaveBeenLastCalledWith(
      [],
      expect.objectContaining({ queryParams: { tab: null } }),
    );
    expect(component.tabs.map((t) => t.id)).toEqual([
      'summary',
      'personal',
      'email',
      'security',
      'passkeys',
      'sessions',
      'consents',
      'privacy',
    ]);
    fixture.destroy();
  });
});
it('solo los administradores ven los datos técnicos del perfil', () => {
  const { fixture, component, perms } = setup();
  expect(component.isStaff()).toBe(false);
  perms.isAdmin.set(true);
  expect(component.isStaff()).toBe(true);
  perms.isAdmin.set(false);
  perms.isSuperadmin.set(true);
  expect(component.isStaff()).toBe(true);
  fixture.destroy();
});

describe('vuelta a la aplicación de origen (P2.27)', () => {
  function withQuery(query: Record<string, string>, target: unknown) {
    const api = {
      profile: () => of({ userId: 'owner', username: 'Owner', email: null, enabled: true }),
      emailVerification: () => of({ verified: false }),
      rolesByUser: () => of([]),
      consents: () => of([]),
      returnTarget: vi.fn(() => target),
    };
    const params = convertToParamMap(query);
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: AdminApiService, useValue: api },
        { provide: AuthService, useValue: { userId: () => 'owner' } },
        {
          provide: PermissionsService,
          useValue: { isAdmin: signal(false), isSuperadmin: signal(false) },
        },
        {
          provide: ActivatedRoute,
          useValue: { snapshot: { queryParamMap: params }, queryParamMap: of(params) },
        },
      ],
    });
    TestBed.overrideComponent(UserSelfPageComponent, { set: { template: '', imports: [] } });
    const fixture = TestBed.createComponent(UserSelfPageComponent);
    return { component: fixture.componentInstance, api };
  }

  it('ofrece volver solo cuando el servidor reconoce la dirección', () => {
    const { component, api } = withQuery(
      { tab: 'security', client_id: 'tienda-web', return_to: 'https://tienda.test/perfil' },
      of({
        url: 'https://tienda.test/perfil',
        clientId: 'tienda-web',
        branding: { title: 'Tienda' },
      }),
    );
    expect(api.returnTarget).toHaveBeenCalledWith(
      'owner',
      'tienda-web',
      'https://tienda.test/perfil',
    );
    expect(component.returnTarget()?.url).toBe('https://tienda.test/perfil');
    expect(component.returnName()).toBe('Tienda');
  });

  it('sin dirección válida no muestra el botón ni un error', () => {
    const { component } = withQuery(
      { client_id: 'tienda-web', return_to: 'https://evil.test/' },
      throwError(() => ({ status: 404 })),
    );
    expect(component.returnTarget()).toBeNull();
    expect(component.error()).toBeNull();
  });

  it('sin parámetros no pregunta al servidor', () => {
    const { api } = withQuery({}, of(null));
    expect(api.returnTarget).not.toHaveBeenCalled();
  });
});
