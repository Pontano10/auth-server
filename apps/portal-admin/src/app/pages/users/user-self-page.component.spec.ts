import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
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
  const auth = { userId: () => 'owner', sessionRevoked: vi.fn(), login: vi.fn() };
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
