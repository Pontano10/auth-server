import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { AuthService } from '../../auth/auth.service';
import { PORTAL_CONFIG } from '../../auth/portal-config';
import { PasskeyManagementComponent } from './passkey-management.component';

describe('Gestión de passkeys en Mi perfil', () => {
  const origin = window.location.origin;
  let authServerBase = `${origin}/auth-server`;
  const auth = {
    login: vi.fn(),
    sessionRevoked: vi.fn(),
    passkeyManagementUrl: vi.fn(() => 'https://identity.example/auth-server/passkeys'),
  };
  let http: HttpTestingController;

  beforeEach(() => {
    vi.clearAllMocks();
    authServerBase = `${origin}/auth-server`;
    document.cookie = 'XSRF-TOKEN=csrf%2Ftoken; path=/';
    TestBed.configureTestingModule({
      imports: [PasskeyManagementComponent],
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: AuthService, useValue: auth },
        { provide: PORTAL_CONFIG, useFactory: () => ({ authServerBase }) },
      ],
    });
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    http.verify();
    document.cookie = 'XSRF-TOKEN=; Max-Age=0; path=/';
    TestBed.resetTestingModule();
  });

  it('lee las credenciales desde el servidor del mismo origen con cookies', async () => {
    const fixture = TestBed.createComponent(PasskeyManagementComponent);
    const request = http.expectOne(`${origin}/auth-server/passkeys/list`);
    expect(request.request.method).toBe('GET');
    expect(request.request.withCredentials).toBe(true);
    request.flush([{ id: 'credential-1', label: 'Portátil', backupEligible: true }]);
    await fixture.whenStable();
    expect(fixture.componentInstance.credentials()).toEqual([
      { id: 'credential-1', label: 'Portátil', backupEligible: true },
    ]);
    fixture.destroy();
  });

  it('no llama al servidor cruzado y ofrece la página alojada durante desarrollo local', () => {
    authServerBase = 'https://identity.example/auth-server';
    const fixture = TestBed.createComponent(PasskeyManagementComponent);
    fixture.detectChanges();
    expect(fixture.componentInstance.sameOrigin).toBe(false);
    expect(fixture.nativeElement.querySelector('a')?.getAttribute('href')).toBe(
      'https://identity.example/auth-server/passkeys',
    );
    http.expectNone(() => true);
    fixture.destroy();
  });

  it('retira la credencial de la lista si el servidor conserva la sesión', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const fixture = TestBed.createComponent(PasskeyManagementComponent);
    const list = http.expectOne(`${origin}/auth-server/passkeys/list`);
    list.flush([{ id: 'credential-1', label: 'Portátil', backupEligible: true }]);
    await fixture.whenStable();

    const removal = fixture.componentInstance.remove(fixture.componentInstance.credentials()[0]);
    const request = http.expectOne(`${origin}/auth-server/passkeys/credential-1/remove`);
    expect(request.request.method).toBe('POST');
    expect(request.request.headers.get('X-XSRF-TOKEN')).toBe('csrf/token');
    request.flush({ reauthenticationRequired: false });
    await removal;

    expect(fixture.componentInstance.credentials()).toEqual([]);
    expect(fixture.componentInstance.status()).toBe('Passkey retirada.');
    fixture.destroy();
  });
});
