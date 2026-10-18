import { HttpErrorResponse, HttpRequest } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { firstValueFrom, of, throwError } from 'rxjs';
import { authInterceptor } from './auth.interceptor';
import { AuthService } from './auth.service';
import { PORTAL_CONFIG } from './portal-config';

describe('Destinos de los tokens administrativos', () => {
  const auth = {
    getValidAccessToken: vi.fn(async () => 'fixture-access'),
    invalidate: vi.fn(),
    revision: signal(0),
    reauthenticationRequired: signal(false),
  };
  beforeEach(() => {
    vi.clearAllMocks();
    auth.revision.set(0);
    auth.reauthenticationRequired.set(false);
    TestBed.configureTestingModule({
      providers: [
        { provide: AuthService, useValue: auth },
        {
          provide: PORTAL_CONFIG,
          useValue: {
            apiBase: 'https://construk.es/auth-server/admin',
            transportOrigin: 'https://construk.es',
          },
        },
      ],
    });
  });
  for (const url of [
    'https://different.example/auth-server/admin/me',
    '//different.example/me',
    'https://construk.es/auth-server/admin-extra/me',
    'https://construk.es/public',
  ]) {
    it(`no adjunta credenciales a ${url}`, async () => {
      const next = vi.fn((request: HttpRequest<unknown>) => {
        expect(request.headers.has('Authorization')).toBe(false);
        return of();
      });
      await new Promise<void>((resolve) =>
        TestBed.runInInjectionContext(() =>
          authInterceptor(new HttpRequest('GET', url), next),
        ).subscribe({ complete: resolve }),
      );
      expect(auth.getValidAccessToken).not.toHaveBeenCalled();
    });
  }
  it('adjunta el bearer únicamente al destino administrativo autorizado', async () => {
    const next = vi.fn((request: HttpRequest<unknown>) => {
      expect(request.headers.get('Authorization')).toBe('Bearer fixture-access');
      return of();
    });
    await new Promise<void>((resolve) =>
      TestBed.runInInjectionContext(() =>
        authInterceptor(new HttpRequest('GET', 'https://construk.es/auth-server/admin/me'), next),
      ).subscribe({ complete: resolve }),
    );
    expect(next).toHaveBeenCalledOnce();
  });
  it('un 401 tardío de una sesión anterior no cierra la nueva sesión', async () => {
    const next = () => {
      auth.revision.set(1);
      return throwError(() => new HttpErrorResponse({ status: 401 }));
    };
    await expect(
      firstValueFrom(
        TestBed.runInInjectionContext(() =>
          authInterceptor(new HttpRequest('GET', 'https://construk.es/auth-server/admin/me'), next),
        ),
      ),
    ).rejects.toBeInstanceOf(HttpErrorResponse);
    expect(auth.invalidate).not.toHaveBeenCalled();
  });
  for (const [status, body, expected] of [
    [403, { error: 'reauthentication_required' }, true],
    [403, { error: 'forbidden' }, false],
    [401, { error: 'reauthentication_required' }, false],
  ] as const) {
    it(`marca reautenticación solo con 403 reauthentication_required (${status}, ${body.error})`, async () => {
      const next = () => throwError(() => new HttpErrorResponse({ status, error: body }));
      await expect(
        firstValueFrom(
          TestBed.runInInjectionContext(() =>
            authInterceptor(
              new HttpRequest('POST', 'https://construk.es/auth-server/admin/x', null),
              next,
            ),
          ),
        ),
      ).rejects.toBeInstanceOf(HttpErrorResponse);
      expect(auth.reauthenticationRequired()).toBe(expected);
    });
  }
});
