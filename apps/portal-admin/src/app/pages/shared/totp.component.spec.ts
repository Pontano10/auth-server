import { TestBed } from '@angular/core/testing';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { TotpComponent, qrPath } from './totp.component';
import { AdminApiService } from '../../services/admin-api.service';
import { AuthService } from '../../auth/auth.service';

function setup() {
  const api = {
    totpStatus: vi.fn(() => of({ enabled: false, pending: false })),
    totpEnroll: vi.fn(() =>
      of({ secret: 'ABCDEFGHIJKLMNOP', uri: 'otpauth://totp/Auth:ana?secret=ABCDEFGHIJKLMNOP' }),
    ),
    totpConfirm: vi.fn(() => of({ enabled: true, pending: false })),
    totpDisable: vi.fn(() => of({ enabled: false, pending: false })),
  };
  TestBed.configureTestingModule({
    providers: [
      { provide: AdminApiService, useValue: api },
      { provide: AuthService, useValue: { login: vi.fn() } },
    ],
  });
  const fixture = TestBed.createComponent(TotpComponent);
  fixture.componentRef.setInput('userId', 'owner');
  fixture.detectChanges();
  return { fixture, c: fixture.componentInstance, api };
}

it('dibuja la URI como un único trazado SVG', () => {
  const { size, path } = qrPath('otpauth://totp/Auth:ana?secret=ABCDEFGHIJKLMNOP');
  expect(size).toBeGreaterThan(20);
  expect(path.startsWith('M')).toBe(true);
  expect(path).not.toContain('<');
});

it('inscribe, confirma con seis dígitos y limpia la clave', () => {
  const { fixture, c, api } = setup();
  expect(api.totpStatus).toHaveBeenCalledWith('owner');
  c.enroll();
  expect(c.enrollment()?.secret).toBe('ABCDEFGHIJKLMNOP');
  expect(c.qr()?.path).toBeTruthy();
  c.code = '12';
  c.confirm();
  expect(api.totpConfirm).not.toHaveBeenCalled();
  c.code = ' 123456 ';
  c.confirm();
  expect(api.totpConfirm).toHaveBeenCalledWith('owner', '123456');
  expect(c.status()?.enabled).toBe(true);
  expect(c.enrollment()).toBeNull();
  expect(c.code).toBe('');
  fixture.destroy();
});

it('cancelar descarta la clave y quitar la app refresca el estado', () => {
  const { fixture, c, api } = setup();
  c.enroll();
  c.cancel();
  expect(c.enrollment()).toBeNull();
  c.disable();
  expect(api.totpDisable).toHaveBeenCalledWith('owner');
  expect(c.status()?.enabled).toBe(false);
  fixture.destroy();
});

it('muestra el error del servidor y vuelve a permitir operar', () => {
  const { fixture, c, api } = setup();
  api.totpEnroll.mockReturnValue(
    throwError(() => new HttpErrorResponse({ status: 403, statusText: 'Forbidden' })),
  );
  c.enroll();
  expect(c.error()).toBeTruthy();
  expect(c.busy()).toBe(false);
  expect(c.enrollment()).toBeNull();
  fixture.destroy();
});
