import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService, UserLogin } from '../../services/admin-api.service';
import { LoginHistoryComponent } from './login-history.component';

describe('Historial de inicios de sesión', () => {
  const api = { userLogins: vi.fn() };
  const failed: UserLogin = {
    at: '2026-10-27T10:00:00Z',
    kind: 'PASSWORD',
    success: false,
    reason: 'BAD_PASSWORD',
    clientId: 'portal-admin',
    ipAddress: '203.0.113.7',
    browser: 'Chrome en Windows',
  };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup() {
    const fixture = TestBed.createComponent(LoginHistoryComponent);
    fixture.componentRef.setInput('userId', 'u-1');
    fixture.detectChanges();
    return fixture;
  }

  it('carga los intentos del usuario y los muestra', () => {
    api.userLogins.mockReturnValue(of([failed]));
    const f = setup();
    expect(api.userLogins).toHaveBeenCalledWith('u-1');
    expect(f.nativeElement.textContent).toContain('Contraseña incorrecta');
    expect(f.nativeElement.textContent).toContain('203.0.113.7');
    expect(f.nativeElement.textContent).toContain('Chrome en Windows');
    expect(f.componentInstance.kind(failed)).toBe('Contraseña');
    expect(f.componentInstance.reason({ ...failed, reason: 'OTHER' })).toBe('OTHER');
    expect(f.componentInstance.reason({ ...failed, reason: null })).toBe('Fallido');
  });

  it('avisa cuando no hay intentos y cuando falla la consulta', () => {
    api.userLogins.mockReturnValue(of([]));
    expect(setup().nativeElement.textContent).toContain('Sin intentos');
    api.userLogins.mockReturnValue(throwError(() => new Error('x')));
    expect(setup().nativeElement.textContent).toContain('No se pudo cargar');
  });
});
