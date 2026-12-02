import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { AuthService } from './auth.service';
import { PORTAL_CONFIG, createPortalConfig } from './portal-config';

const ORIGIN = 'https://identity.test';
const BFF = `${ORIGIN}/bff/portal-admin`;
const SESSION = {
  authenticated: true,
  sub: 'user-1',
  preferred_username: 'alice',
  name: 'Alice',
  amr: ['pwd'],
  authTime: 1,
  expiresAt: 2,
  csrfToken: 'csrf-1',
};

describe('Sesión del portal a través del BFF', () => {
  const navigate = vi.fn(async () => true);
  const assign = vi.fn();
  let fetchMock: ReturnType<typeof vi.fn>;
  const respond = (body: unknown, status = 200) =>
    ({ ok: status >= 200 && status < 300, status, json: async () => body }) as Response;

  beforeEach(() => {
    navigate.mockClear();
    assign.mockClear();
    fetchMock = vi.fn(async () => respond(SESSION));
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('location', {
      origin: ORIGIN,
      pathname: '/portal-admin/app/self',
      search: '',
      assign,
    });
    TestBed.configureTestingModule({
      providers: [
        { provide: Router, useValue: { navigateByUrl: navigate } },
        { provide: PORTAL_CONFIG, useValue: createPortalConfig(ORIGIN, `${ORIGIN}/portal-admin/`) },
      ],
    });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('lee la sesión del BFF una vez y expone identidad y token CSRF, nunca tokens', async () => {
    const auth = TestBed.inject(AuthService);
    await expect(auth.ensureSession()).resolves.toBe(true);
    await expect(auth.ensureSession()).resolves.toBe(true);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][0]).toBe(`${BFF}/session`);
    expect(auth.userId()).toBe('user-1');
    expect(auth.username()).toBe('alice');
    expect(auth.csrfToken()).toBe('csrf-1');
  });

  it('una sesión ausente, incompleta o un fallo de red dejan el portal sin sesión', async () => {
    for (const result of [
      [respond({ authenticated: false })],
      [respond({ authenticated: true, sub: 'user-1' })],
      [respond({}, 500), respond({}, 500), respond({}, 500)],
    ]) {
      for (const one of result) fetchMock.mockResolvedValueOnce(one);
      const auth = TestBed.inject(AuthService);
      await expect(auth.reload()).resolves.toBe(false);
      expect(auth.isAuthenticated()).toBe(false);
    }
    for (let i = 0; i < 3; i++) fetchMock.mockRejectedValueOnce(new TypeError('offline'));
    const auth = TestBed.inject(AuthService);
    await expect(auth.reload()).resolves.toBe(false);
    expect(auth.error()).toContain('comprobar la sesión');
  });

  it('un fallo pasajero al recargar (Ctrl+F5) se reintenta y no cierra la sesión', async () => {
    fetchMock.mockResolvedValueOnce(respond({}, 503));
    fetchMock.mockRejectedValueOnce(new TypeError('reset'));
    const auth = TestBed.inject(AuthService);
    await expect(auth.reload()).resolves.toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(auth.error()).toBeNull();
  });

  it('las cargas concurrentes comparten una sola petición', async () => {
    const auth = TestBed.inject(AuthService);
    await Promise.all([auth.reload(), auth.reload(), auth.ensureSession()]);
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('el login va al BFF con returnTo dentro del portal', () => {
    TestBed.inject(AuthService).login();
    const url = new URL(assign.mock.calls[0][0] as string);
    expect(url.origin + url.pathname).toBe(`${BFF}/login`);
    expect(url.searchParams.get('returnTo')).toBe('/portal-admin/app');
    expect(url.searchParams.has('prompt')).toBe(false);
  });

  it('la reautenticación pide prompt=login y max_age=0 y vuelve a la pantalla actual', () => {
    TestBed.inject(AuthService).login(true);
    const url = new URL(assign.mock.calls[0][0] as string);
    expect(url.searchParams.get('returnTo')).toBe('/portal-admin/app/self');
    expect(url.searchParams.get('prompt')).toBe('login');
    expect(url.searchParams.get('max_age')).toBe('0');
  });

  it('el logout envía el token CSRF y continúa al end-session del mismo origen', async () => {
    const auth = TestBed.inject(AuthService);
    await auth.ensureSession();
    fetchMock.mockResolvedValueOnce(respond({ logoutUrl: `${ORIGIN}/logout?x=1` }));
    await auth.logout();
    const [url, init] = fetchMock.mock.calls[1] as [string, RequestInit];
    expect(url).toBe(`${BFF}/logout`);
    expect(init.method).toBe('POST');
    expect(init.headers).toEqual({ 'X-CSRF-Token': 'csrf-1' });
    expect(auth.isAuthenticated()).toBe(false);
    expect(assign).toHaveBeenCalledWith(`${ORIGIN}/logout?x=1`);
  });

  it('el logout de desarrollo puede continuar al origen local del servidor de identidad', async () => {
    const devOrigin = 'http://localhost:4200';
    const logoutUrl = 'http://localhost:8080/auth-server/logout?client_id=portal-admin-bff';
    TestBed.resetTestingModule();
    vi.stubGlobal('location', {
      origin: devOrigin,
      pathname: '/auth-server/portal-admin/app',
      search: '',
      assign,
    });
    TestBed.configureTestingModule({
      providers: [
        { provide: Router, useValue: { navigateByUrl: navigate } },
        {
          provide: PORTAL_CONFIG,
          useValue: createPortalConfig(devOrigin, `${devOrigin}/auth-server/portal-admin/`),
        },
      ],
    });
    const auth = TestBed.inject(AuthService);
    await auth.ensureSession();
    fetchMock.mockResolvedValueOnce(respond({ logoutUrl }));

    await auth.logout();

    expect(assign).toHaveBeenCalledWith(logoutUrl);
    expect(auth.error()).toBeNull();
  });

  it('un logout sin respuesta válida cierra en local y avisa', async () => {
    const auth = TestBed.inject(AuthService);
    await auth.ensureSession();
    for (const result of [respond({}, 500), respond({ logoutUrl: 'https://evil.test/' })]) {
      fetchMock.mockResolvedValueOnce(result);
      await auth.logout();
    }
    expect(assign).not.toHaveBeenCalled();
    expect(navigate).toHaveBeenCalledWith('/login');
    expect(auth.error()).toContain('no se ha podido completar');
  });

  it('muestra el fallo de login que devuelve el BFF', () => {
    vi.stubGlobal('location', {
      origin: ORIGIN,
      pathname: '/portal-admin/login',
      search: '?error=login_failed',
      assign,
    });
    expect(TestBed.inject(AuthService).error()).toContain('No se ha podido validar');
  });

  it('arranca sin BroadcastChannel o si su constructor falla', () => {
    vi.stubGlobal('BroadcastChannel', undefined);
    expect(() => TestBed.inject(AuthService)).not.toThrow();
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [
        { provide: Router, useValue: { navigateByUrl: navigate } },
        { provide: PORTAL_CONFIG, useValue: createPortalConfig(ORIGIN, `${ORIGIN}/portal-admin/`) },
      ],
    });
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        constructor() {
          throw new DOMException('Storage key unavailable', 'SecurityError');
        }
      },
    );
    expect(() => TestBed.inject(AuthService)).not.toThrow();
  });

  it('el cierre en otra pestaña invalida esta sesión', async () => {
    let channel: { onmessage: ((event: MessageEvent<unknown>) => void) | null } | null = null;
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
        constructor() {
          // eslint-disable-next-line @typescript-eslint/no-this-alias
          channel = this;
        }
        close() {}
        postMessage() {
          throw new DOMException('Channel is closed', 'InvalidStateError');
        }
      },
    );
    const auth = TestBed.inject(AuthService);
    await auth.ensureSession();
    channel!.onmessage!({ data: 'logout' } as MessageEvent<unknown>);
    expect(auth.isAuthenticated()).toBe(false);
    expect(navigate).toHaveBeenCalledWith('/login');
    expect(() => auth.sessionRevoked()).not.toThrow();
  });

  it('comparte la actividad entre pestañas sin guardar nada en el navegador', () => {
    let channel: { onmessage: ((event: MessageEvent<unknown>) => void) | null } | null = null;
    const sent: unknown[] = [];
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        onmessage: ((event: MessageEvent<unknown>) => void) | null = null;
        constructor() {
          // eslint-disable-next-line @typescript-eslint/no-this-alias
          channel = this;
        }
        close() {}
        postMessage(data: unknown) {
          sent.push(data);
        }
      },
    );
    const auth = TestBed.inject(AuthService);
    const start = auth.sharedActivity();
    auth.noteActivity(start + 1000);
    auth.noteActivity(start + 500);
    expect(sent).toEqual([{ activity: start + 1000 }]);
    channel!.onmessage!({ data: { activity: start + 5000 } } as MessageEvent<unknown>);
    expect(auth.sharedActivity()).toBe(start + 5000);
    channel!.onmessage!({ data: { activity: start } } as MessageEvent<unknown>);
    channel!.onmessage!({ data: { activity: 'x' } } as MessageEvent<unknown>);
    channel!.onmessage!({ data: null } as MessageEvent<unknown>);
    expect(auth.sharedActivity()).toBe(start + 5000);
    expect(auth.isAuthenticated()).toBe(false);
    expect(localStorage.length + sessionStorage.length).toBe(0);
  });

  it('cuenta su propia actividad aunque el aviso a otras pestañas falle', () => {
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        onmessage = null;
        close() {}
        postMessage() {
          throw new DOMException('Channel is closed', 'InvalidStateError');
        }
      },
    );
    const auth = TestBed.inject(AuthService);
    const at = auth.sharedActivity() + 1000;
    expect(() => auth.noteActivity(at)).not.toThrow();
    expect(auth.sharedActivity()).toBe(at);
  });

  it('conserva en login el motivo de una revocación de sesión', () => {
    const auth = TestBed.inject(AuthService);
    auth.sessionRevoked('Passkey inscrita. Vuelve a autenticarte.');
    expect(auth.isAuthenticated()).toBe(false);
    expect(auth.error()).toBe('Passkey inscrita. Vuelve a autenticarte.');
    expect(navigate).toHaveBeenCalledWith('/login');
  });
});
