import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService, IdentityProviderView } from '../../services/admin-api.service';
import { IdentityProvidersPageComponent } from './identity-providers-page.component';

describe('Proveedores de identidad', () => {
  const provider: IdentityProviderView = {
    slug: 'empresa',
    name: 'Empresa',
    issuer: 'https://idp.example.test',
    clientId: 'cliente',
    scopes: 'openid email',
    enabled: true,
    appCodes: ['SOPORTE', 'GESTION'],
    callbackUri: 'https://auth.example.test/auth-server/federation/callback',
    trustedEmail: true,
    trustedMfa: false,
    autoDomains: 'empresa.test',
    backchannelLogoutUri:
      'https://auth.example.test/auth-server/login/federated/empresa/backchannel-logout',
  };
  const api = {
    identityProviders: vi.fn(),
    saveIdentityProvider: vi.fn(),
    deleteIdentityProvider: vi.fn(),
  };

  beforeEach(() => {
    vi.resetAllMocks();
    api.identityProviders.mockReturnValue(of([provider]));
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  it('lista los proveedores y carga uno para editarlo sin mostrar su secreto', () => {
    const f = TestBed.createComponent(IdentityProvidersPageComponent);
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('empresa');
    f.componentInstance.edit(provider);
    f.detectChanges();
    expect(f.componentInstance.form.clientSecret).toBe('');
    expect(f.componentInstance.form.appCodes).toBe('SOPORTE, GESTION');
    expect(f.componentInstance.form.trustedEmail).toBe(true);
    expect(f.componentInstance.form.autoDomains).toBe('empresa.test');
    expect(f.nativeElement.textContent).toContain(provider.callbackUri);
    expect(f.nativeElement.textContent).toContain(provider.backchannelLogoutUri);
    expect(f.componentInstance.valid()).toBe(true);
  });

  it('exige el secreto solo al crear y envía las aplicaciones como lista', () => {
    api.saveIdentityProvider.mockReturnValue(of(provider));
    const f = TestBed.createComponent(IdentityProvidersPageComponent);
    f.detectChanges();
    const c = f.componentInstance;
    c.form = {
      slug: 'nuevo',
      name: 'Nuevo',
      issuer: 'https://x.example.test',
      clientId: 'id',
      clientSecret: '',
      scopes: 'openid',
      appCodes: ' A, ,B ',
      enabled: true,
      trustedEmail: true,
      trustedMfa: true,
      autoDomains: ' empresa.test ',
    };
    expect(c.valid()).toBe(false);
    c.form.clientSecret = 's3cret';
    expect(c.valid()).toBe(true);
    c.save();
    expect(api.saveIdentityProvider).toHaveBeenCalledWith('nuevo', {
      name: 'Nuevo',
      issuer: 'https://x.example.test',
      clientId: 'id',
      clientSecret: 's3cret',
      scopes: 'openid',
      enabled: true,
      trustedEmail: true,
      trustedMfa: false,
      autoDomains: 'empresa.test',
      appCodes: ['A', 'B'],
    });
    expect(c.callback()).toBe(provider.callbackUri);
  });

  it('al editar con el secreto vacío no lo envía', () => {
    api.saveIdentityProvider.mockReturnValue(of(provider));
    const f = TestBed.createComponent(IdentityProvidersPageComponent);
    f.detectChanges();
    f.componentInstance.edit(provider);
    f.componentInstance.save();
    expect(api.saveIdentityProvider.mock.calls[0][1].clientSecret).toBeUndefined();
  });

  it('elimina tras confirmar y muestra los errores', () => {
    api.deleteIdentityProvider.mockReturnValue(of(undefined));
    const f = TestBed.createComponent(IdentityProvidersPageComponent);
    f.detectChanges();
    const confirmSpy = vi.spyOn(window, 'confirm');
    confirmSpy.mockReturnValueOnce(false).mockReturnValueOnce(true);
    f.componentInstance.remove(provider);
    expect(api.deleteIdentityProvider).not.toHaveBeenCalled();
    f.componentInstance.remove(provider);
    expect(api.deleteIdentityProvider).toHaveBeenCalledWith('empresa');
    api.identityProviders.mockReturnValue(throwError(() => new Error('fallo')));
    f.componentInstance.reload();
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
    confirmSpy.mockRestore();
  });
});
