import { OidcSession, LOGOUT_NOTICE_KEY, TRANSACTION_KEY } from './oidc-session';
import { createPortalConfig } from './portal-config';

const config = createPortalConfig(
  'https://identity.test',
  'https://identity.test/portal-admin/',
  false,
);

describe('Recuperación del cierre OIDC', () => {
  afterEach(() => {
    sessionStorage.removeItem(TRANSACTION_KEY);
    sessionStorage.removeItem(LOGOUT_NOTICE_KEY);
    vi.unstubAllGlobals();
  });

  it('una navegación fallida no bloquea los cierres siguientes y siempre limpia la transacción', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('Network unavailable');
      }),
    );
    const navigate = vi.fn(() => {
      throw new Error('Navigation unavailable');
    });
    const changed = vi.fn();
    const session = new OidcSession(config, changed, navigate, sessionStorage);
    for (let attempt = 0; attempt < 2; attempt++) {
      sessionStorage.setItem(TRANSACTION_KEY, 'pending-login');
      await expect(session.logout()).rejects.toThrow('Navigation unavailable');
      expect(sessionStorage.getItem(TRANSACTION_KEY)).toBeNull();
      expect(await session.getValidAccessToken()).toBeNull();
    }
    expect(navigate).toHaveBeenCalledTimes(2);
    expect(changed).toHaveBeenCalledTimes(2);
  });

  it('serializa un cierre en curso y admite otro después de terminar', async () => {
    let release!: () => void;
    const pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        await pending;
        throw new Error('Network unavailable');
      }),
    );
    const navigate = vi.fn();
    const changed = vi.fn();
    const session = new OidcSession(config, changed, navigate, sessionStorage);
    const first = session.logout();
    await session.logout();
    expect(changed).toHaveBeenCalledOnce();
    release();
    await first;
    sessionStorage.setItem(TRANSACTION_KEY, 'another-login');
    await session.logout();
    expect(sessionStorage.getItem(TRANSACTION_KEY)).toBeNull();
    expect(navigate).toHaveBeenCalledTimes(2);
    expect(changed).toHaveBeenCalledTimes(2);
  });
});

it('una reautenticación explícita solicita prompt=login y max_age=0 y conserva su intención', async () => {
  vi.stubGlobal(
    'fetch',
    vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            issuer: config.issuer,
            authorization_endpoint: config.issuer + '/authorize',
            token_endpoint: config.issuer + '/token',
            jwks_uri: config.issuer + '/jwks',
            userinfo_endpoint: config.issuer + '/userinfo',
            id_token_signing_alg_values_supported: ['RS256'],
            code_challenge_methods_supported: ['S256'],
          }),
          { headers: { 'content-type': 'application/json' } },
        ),
    ),
  );
  const digest = vi.spyOn(crypto.subtle, 'digest').mockResolvedValue(new ArrayBuffer(32));
  const navigate = vi.fn();
  const session = new OidcSession(config, vi.fn(), navigate, sessionStorage);
  try {
    await session.login(true);
    const url = new URL(navigate.mock.calls[0][0]);
    expect(url.searchParams.get('prompt')).toBe('login');
    expect(url.searchParams.get('max_age')).toBe('0');
    expect(JSON.parse(sessionStorage.getItem(TRANSACTION_KEY)!).fresh).toBe(true);
  } finally {
    digest.mockRestore();
    sessionStorage.removeItem(TRANSACTION_KEY);
    vi.unstubAllGlobals();
  }
});
