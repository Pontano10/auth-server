import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Router } from '@angular/router';
import { webcrypto } from 'node:crypto';
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from 'jose';
import { AuthService } from './auth.service';
import { AUTH_CONFIG } from './auth-config';

const keyResolver = vi.hoisted(() => ({ current: undefined as any }));
vi.mock('jose', async original => ({ ...await original<typeof import('jose')>(),
  createRemoteJWKSet: () => keyResolver.current,
}));

/** Diagnostic tests for an independent OP using real signed ID tokens; outside normal CI. */
describe('Independent OIDC refresh review', () => {
  let privateKey: CryptoKey;
  let auth: AuthService;
  let http: HttpTestingController;
  beforeAll(async () => {
    vi.stubGlobal('crypto', webcrypto);
    const pair = await generateKeyPair('RS256');
    privateKey = pair.privateKey;
    keyResolver.current = createLocalJWKSet({ keys: [{ ...await exportJWK(pair.publicKey), kid: 'review', alg: 'RS256', use: 'sig' }] });
  });
  afterAll(() => vi.unstubAllGlobals());
  function setup() {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting(),
      { provide: AUTH_CONFIG, useValue: { issuer: 'https://auth.test', clientId: 'portal',
        redirectUri: 'https://portal.test/callback', scope: 'openid', tokenStorage: 'session' } },
      { provide: Router, useValue: { navigateByUrl: vi.fn().mockResolvedValue(true) } },
    ] });
    auth = TestBed.inject(AuthService);
    http = TestBed.inject(HttpTestingController);
  }
  beforeEach(() => { sessionStorage.clear(); localStorage.clear(); setup(); });
  afterEach(() => { http.match('https://auth.test/userinfo').forEach(r => r.flush({ sub: 'user' }));
    http.verify(); sessionStorage.clear(); localStorage.clear(); });
  async function signed(access: string, nonce = 'login-nonce') {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(access)));
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ sub: 'user', nonce, at_hash: Buffer.from(digest.slice(0, 16)).toString('base64url') })
      .setIssuer('https://auth.test').setAudience('portal').setIssuedAt(now).setExpirationTime(now + 3600)
      .setProtectedHeader({ alg: 'RS256', typ: 'JWT', kid: 'review' }).sign(privateKey);
  }
  async function login() {
    sessionStorage.setItem('datisa_auth_state', 'state');
    sessionStorage.setItem('datisa_auth_pkce_verifier', 'verifier');
    sessionStorage.setItem('datisa_auth_nonce', 'login-nonce');
    const pending = auth.handleAuthCallback('https://portal.test/callback?code=code&state=state');
    http.expectOne('https://auth.test/token').flush({ access_token: 'old-bearer',
      id_token: await signed('old-bearer'), refresh_token: 'refresh', expires_in: 1 });
    await pending;
    TestBed.flushEffects();
    http.match('https://auth.test/userinfo').forEach(r => r.flush({ sub: 'user' }));
  }
  it('preserves the session after reloading following a refresh without a new ID token', async () => {
    await login();
    const refreshing = auth.getValidAccessToken();
    await Promise.resolve();
    http.expectOne('https://auth.test/token').flush({ access_token: 'new-bearer', refresh_token: 'new-refresh', expires_in: 900 });
    expect(await refreshing).toBe('new-bearer');
    TestBed.flushEffects();
    http.match('https://auth.test/userinfo').forEach(r => r.flush({ sub: 'user' }));
    TestBed.resetTestingModule();
    setup();
    expect(await auth.getValidAccessToken()).toBe('new-bearer');
    expect(auth.userId()).toBe('user');
  });
  it('rejects a refresh ID token whose nonce differs from the original authentication', async () => {
    await login();
    const refreshing = auth.getValidAccessToken();
    const rejection = expect(refreshing).rejects.toThrow();
    await Promise.resolve();
    http.expectOne('https://auth.test/token').flush({ access_token: 'new-bearer',
      id_token: await signed('new-bearer', 'different-nonce'), refresh_token: 'new-refresh', expires_in: 900 });
    await rejection;
  });
});
