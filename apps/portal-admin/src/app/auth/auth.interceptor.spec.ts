import { HttpErrorResponse, HttpRequest } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { firstValueFrom, of, throwError } from 'rxjs';
import { authInterceptor } from './auth.interceptor';
import { AuthService } from './auth.service';
import { PORTAL_CONFIG } from './portal-config';

const API = 'https://construk.es/auth-server/bff/portal-admin/api';

describe('Llamadas al proxy del BFF', () => {
  const auth = {
    csrfToken: signal<string | null>('csrf-fixture'),
    invalidate: vi.fn(),
    noteActivity: vi.fn(),
    revision: signal(0),
    reauthenticationRequired: signal(false),
  };
  beforeEach(() => {
    vi.clearAllMocks();
    auth.csrfToken.set('csrf-fixture');
    auth.revision.set(0);
    auth.reauthenticationRequired.set(false);
    TestBed.configureTestingModule({
      providers: [
        { provide: AuthService, useValue: auth },
        {
          provide: PORTAL_CONFIG,
          useValue: { apiBase: API, transportOrigin: 'https://construk.es' },
        },
      ],
    });
  });

  const run = (
    request: HttpRequest<unknown>,
    next: (r: HttpRequest<unknown>) => ReturnType<typeof of>,
  ) =>
    new Promise<void>((resolve) =>
      TestBed.runInInjectionContext(() => authInterceptor(request, next)).subscribe({
        complete: resolve,
      }),
    );

  for (const url of [
    'https://different.example/auth-server/bff/portal-admin/api/me',
    '//different.example/me',
    'https://construk.es/auth-server/bff/portal-admin/api-extra/me',
    'https://construk.es/auth-server/admin/me',
  ]) {
    it(`no adjunta el token CSRF a ${url}`, async () => {
      const next = vi.fn((request: HttpRequest<unknown>) => {
        expect(request.headers.has('X-CSRF-Token')).toBe(false);
        expect(request.headers.has('Authorization')).toBe(false);
        return of();
      });
      await run(new HttpRequest('POST', url, null), next);
      expect(next).toHaveBeenCalledOnce();
    });
  }

  it('las lecturas viajan solo con la cookie, sin bearer ni token CSRF', async () => {
    const next = vi.fn((request: HttpRequest<unknown>) => {
      expect(request.withCredentials).toBe(true);
      expect(request.headers.has('X-CSRF-Token')).toBe(false);
      expect(request.headers.has('Authorization')).toBe(false);
      return of();
    });
    await run(new HttpRequest('GET', `${API}/me`), next);
    expect(next).toHaveBeenCalledOnce();
  });

  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'] as const) {
    it(`las escrituras ${method} añaden el token CSRF de la sesión`, async () => {
      const next = vi.fn((request: HttpRequest<unknown>) => {
        expect(request.headers.get('X-CSRF-Token')).toBe('csrf-fixture');
        return of();
      });
      await run(new HttpRequest(method, `${API}/apps`, null), next);
      expect(next).toHaveBeenCalledOnce();
    });
  }

  it('un 401 cierra la sesión del portal', async () => {
    await expect(
      firstValueFrom(
        TestBed.runInInjectionContext(() =>
          authInterceptor(new HttpRequest('GET', `${API}/me`), () =>
            throwError(() => new HttpErrorResponse({ status: 401 })),
          ),
        ),
      ),
    ).rejects.toBeInstanceOf(HttpErrorResponse);
    expect(auth.invalidate).toHaveBeenCalledOnce();
  });

  it('un 401 tardío de una sesión anterior no cierra la nueva sesión', async () => {
    const next = () => {
      auth.revision.set(1);
      return throwError(() => new HttpErrorResponse({ status: 401 }));
    };
    await expect(
      firstValueFrom(
        TestBed.runInInjectionContext(() =>
          authInterceptor(new HttpRequest('GET', `${API}/me`), next),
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
            authInterceptor(new HttpRequest('POST', `${API}/x`, null), next),
          ),
        ),
      ).rejects.toBeInstanceOf(HttpErrorResponse);
      expect(auth.reauthenticationRequired()).toBe(expected);
    });
  }
});
