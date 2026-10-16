import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { AuthService } from './auth.service';
import { OidcSession, TRANSACTION_KEY } from './oidc-session';
import { PORTAL_CONFIG, createPortalConfig } from './portal-config';

describe('Notificación opcional de cierre entre pestañas', () => {
  const navigate = vi.fn(async () => true);
  beforeEach(() => {
    navigate.mockClear();
    TestBed.configureTestingModule({
      providers: [
        { provide: Router, useValue: { navigateByUrl: navigate } },
        {
          provide: PORTAL_CONFIG,
          useValue: createPortalConfig(
            'https://identity.test',
            'https://identity.test/portal-admin/',
            false,
          ),
        },
      ],
    });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    sessionStorage.removeItem(TRANSACTION_KEY);
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('arranca sin BroadcastChannel', () => {
    vi.stubGlobal('BroadcastChannel', undefined);
    expect(() => TestBed.inject(AuthService)).not.toThrow();
  });

  it('arranca aunque el constructor de BroadcastChannel falle', () => {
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

  it('limpia la transacción local antes de notificar aunque postMessage falle', async () => {
    sessionStorage.setItem(TRANSACTION_KEY, 'pending-login');
    const notified = vi.fn(() => {
      expect(sessionStorage.getItem(TRANSACTION_KEY)).toBeNull();
      throw new DOMException('Channel is closed', 'InvalidStateError');
    });
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        onmessage = null;
        close() {}
        postMessage = notified;
      },
    );
    const logout = vi.spyOn(OidcSession.prototype, 'logout').mockImplementation(async function (
      this: OidcSession,
    ) {
      this.clear();
    });
    const auth = TestBed.inject(AuthService);
    expect(() => auth.logout()).not.toThrow();
    await Promise.resolve();
    expect(logout).toHaveBeenCalledOnce();
    expect(notified).toHaveBeenCalledOnce();
    expect(auth.isAuthenticated()).toBe(false);
    expect(await auth.getValidAccessToken()).toBeNull();
  });

  it('un cierre confirmado por la API limpia y difunde sin volver a revocar', async () => {
    const notify = vi.fn();
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        onmessage = null;
        close() {}
        postMessage = notify;
      },
    );
    const logout = vi.spyOn(OidcSession.prototype, 'logout');
    const auth = TestBed.inject(AuthService);
    sessionStorage.setItem(TRANSACTION_KEY, 'pending-login');
    auth.sessionRevoked();
    await Promise.resolve();
    expect(sessionStorage.getItem(TRANSACTION_KEY)).toBeNull();
    expect(notify).toHaveBeenCalledWith('logout');
    expect(logout).not.toHaveBeenCalled();
    expect(navigate).toHaveBeenCalledWith('/login');
  });

  it('tolera errores al cerrar el canal durante la destrucción', () => {
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        onmessage = null;
        close() {
          throw new DOMException('Channel unavailable', 'InvalidStateError');
        }
      },
    );
    TestBed.inject(AuthService);
    expect(() => TestBed.resetTestingModule()).not.toThrow();
  });

  it('conserva el cierre local y muestra el fallo de salida remota', async () => {
    vi.stubGlobal('BroadcastChannel', undefined);
    sessionStorage.setItem(TRANSACTION_KEY, 'pending-login');
    vi.spyOn(OidcSession.prototype, 'logout').mockImplementation(async function (
      this: OidcSession,
    ) {
      this.clear();
      throw new Error('Remote navigation failed');
    });
    const auth = TestBed.inject(AuthService);
    auth.logout();
    await Promise.resolve();
    expect(sessionStorage.getItem(TRANSACTION_KEY)).toBeNull();
    expect(auth.isAuthenticated()).toBe(false);
    expect(auth.error()).toContain('sesión local se ha cerrado');
    expect(navigate).toHaveBeenCalledWith('/login');
  });

  it('un aviso recibido invalida la sesión sin provocar otra difusión', async () => {
    const notify = vi.fn();
    let incoming: ((event: MessageEvent<unknown>) => void) | null = null;
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        set onmessage(handler: (event: MessageEvent<unknown>) => void) {
          incoming = handler;
        }
        close() {}
        postMessage = notify;
      },
    );
    const auth = TestBed.inject(AuthService);
    sessionStorage.setItem(TRANSACTION_KEY, 'pending-login');
    expect(incoming).not.toBeNull();
    incoming!(new MessageEvent('message', { data: 'logout' }));
    await Promise.resolve();
    expect(sessionStorage.getItem(TRANSACTION_KEY)).toBeNull();
    expect(auth.isAuthenticated()).toBe(false);
    expect(navigate).toHaveBeenCalledWith('/login');
    expect(notify).not.toHaveBeenCalled();
  });
});
