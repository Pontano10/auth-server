import * as oauth from 'oauth4webapi';
import { PortalConfig } from './portal-config';
import { sessionStorageSafe } from './session-storage';

export interface SessionState {
  accessToken: string;
  refreshToken?: string;
  idToken: string;
  expiresAt: number;
  refreshAt: number;
  claims: oauth.IDToken;
  userInfo: oauth.UserInfoResponse;
}

interface Transaction {
  fresh?: boolean;
  verifier: string;
  state: string;
  nonce: string;
  createdAt: number;
  issuer: string;
  clientId: string;
  redirectUri: string;
}

export const TRANSACTION_KEY = 'construk.portal.oidc.transaction';
export const LOGOUT_NOTICE_KEY = 'construk.portal.logout.notice';
const SIGNING_ALGORITHMS = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512'];

/** Public SPA client: only a short-lived PKCE transaction is persisted, never tokens. */
export class OidcSession {
  private readonly client: oauth.Client;
  private readonly issuer: URL;
  private metadataPromise: Promise<oauth.AuthorizationServer> | null = null;
  private state: SessionState | null = null;
  private authenticationClaims: oauth.IDToken | null = null;
  private refreshInFlight: Promise<void> | null = null;
  private epoch = 0;
  private loggingOut = false;

  constructor(
    private readonly config: PortalConfig,
    private readonly changed: (state: SessionState | null) => void,
    private readonly navigate: (url: string) => void = (url) => window.location.assign(url),
    private readonly storage: Storage = sessionStorageSafe,
  ) {
    this.issuer = new URL(config.issuer);
    if (this.issuer.protocol !== 'https:' && !this.isLoopback(this.issuer)) {
      throw new Error('El servidor de autenticación requiere HTTPS.');
    }
    if (this.issuer.search || this.issuer.hash || this.issuer.username || this.issuer.password) {
      throw new Error('La configuración del emisor es inválida.');
    }
    this.client = { client_id: config.clientId, [oauth.clockTolerance]: 5 };
  }

  private isLoopback(url: URL): boolean {
    return url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  }

  private options() {
    return {
      [oauth.allowInsecureRequests]: this.isLoopback(this.issuer),
      [oauth.customFetch]: (url: string, init: RequestInit) => {
        const target = new URL(url);
        this.validateEndpoint(target);
        // Development uses a same-origin proxy; production has issuer and SPA on the same origin.
        const transport = new URL(this.config.transportOrigin);
        if (target.origin !== transport.origin) {
          if (!this.isLoopback(target) || !this.isLoopback(transport)) {
            throw new Error('El portal y su API deben compartir origen.');
          }
          target.host = transport.host;
        }
        return fetch(target, {
          ...init,
          signal: AbortSignal.timeout(10_000),
          credentials: 'omit',
          redirect: 'error',
          cache: 'no-store',
          referrerPolicy: 'no-referrer',
        });
      },
    };
  }

  private validateEndpoint(target: URL): void {
    const prefix = this.issuer.pathname.replace(/\/$/, '') + '/';
    if (
      target.origin !== this.issuer.origin ||
      !target.pathname.startsWith(prefix) ||
      target.username ||
      target.password ||
      target.hash
    ) {
      throw new Error('El servidor ha publicado un endpoint ajeno al emisor.');
    }
  }

  private metadata(): Promise<oauth.AuthorizationServer> {
    if (!this.metadataPromise) {
      this.metadataPromise = oauth
        .discoveryRequest(this.issuer, this.options())
        .then((response) => oauth.processDiscoveryResponse(this.issuer, response))
        .then((metadata) => {
          for (const key of [
            'authorization_endpoint',
            'token_endpoint',
            'jwks_uri',
            'userinfo_endpoint',
            'revocation_endpoint',
            'end_session_endpoint',
          ]) {
            const endpoint = metadata[key];
            const optional = key === 'revocation_endpoint' || key === 'end_session_endpoint';
            if (endpoint === undefined && optional) continue;
            if (typeof endpoint !== 'string') throw new Error('Metadata OIDC inválida.');
            this.validateEndpoint(new URL(endpoint));
          }
          const algorithms = metadata.id_token_signing_alg_values_supported?.filter((alg) =>
            SIGNING_ALGORITHMS.includes(alg),
          );
          if (!algorithms?.length || !metadata.code_challenge_methods_supported?.includes('S256')) {
            throw new Error('El emisor no publica los requisitos de seguridad del portal.');
          }
          return { ...metadata, id_token_signing_alg_values_supported: algorithms };
        })
        .catch((error: unknown) => {
          this.metadataPromise = null;
          throw error;
        });
    }
    return this.metadataPromise;
  }

  async login(fresh = false): Promise<void> {
    const metadata = await this.metadata();
    const verifier = oauth.generateRandomCodeVerifier();
    const transaction: Transaction = {
      verifier,
      fresh,
      state: oauth.generateRandomState(),
      nonce: oauth.generateRandomNonce(),
      createdAt: Date.now(),
      issuer: this.config.issuer,
      clientId: this.config.clientId,
      redirectUri: this.config.redirectUri,
    };
    this.storage.setItem(TRANSACTION_KEY, JSON.stringify(transaction));
    const url = new URL(metadata.authorization_endpoint!);
    const parameters = new URLSearchParams({
      client_id: this.config.clientId,
      response_type: 'code',
      redirect_uri: this.config.redirectUri,
      scope: this.config.scope,
      state: transaction.state,
      nonce: transaction.nonce,
      code_challenge: await oauth.calculatePKCECodeChallenge(verifier),
      code_challenge_method: 'S256',
    });
    if (fresh) {
      parameters.set('prompt', 'login');
      parameters.set('max_age', '0');
    }
    parameters.forEach((value, name) => url.searchParams.set(name, value));
    this.navigate(url.href);
  }

  async callback(url: string): Promise<void> {
    const callback = new URL(url);
    const expected = new URL(this.config.redirectUri);
    // Remove authorization credentials from history before any asynchronous work or rendering.
    window.history.replaceState(null, '', expected.pathname);
    const raw = this.storage.getItem(TRANSACTION_KEY);
    this.storage.removeItem(TRANSACTION_KEY);
    if (
      callback.origin !== expected.origin ||
      callback.pathname !== expected.pathname ||
      callback.hash ||
      !raw
    ) {
      throw new Error('No hay un inicio de sesión válido pendiente.');
    }
    const transaction: unknown = JSON.parse(raw);
    if (!this.validTransaction(transaction))
      throw new Error('El inicio de sesión ha caducado o es inválido.');
    const epoch = this.epoch;
    const metadata = await this.metadata();
    const parameters = oauth.validateAuthResponse(
      metadata,
      this.client,
      callback,
      transaction.state,
    );
    const response = await oauth.authorizationCodeGrantRequest(
      metadata,
      this.client,
      oauth.None(),
      parameters,
      this.config.redirectUri,
      transaction.verifier,
      this.options(),
    );
    const result = await oauth.processAuthorizationCodeResponse(metadata, this.client, response, {
      expectedNonce: transaction.nonce,
      requireIdToken: true,
      // Freshness is measured from the authorization request, allowing time spent on login/consent.
      maxAge: transaction.fresh
        ? Math.max(0, Math.floor((Date.now() - transaction.createdAt) / 1000))
        : undefined,
    });
    await oauth.validateApplicationLevelSignature(metadata, response, this.options());
    const claims = oauth.getValidatedIdTokenClaims(result)!;
    await this.validateAccessTokenHash(result, claims);
    const userResponse = await oauth.userInfoRequest(
      metadata,
      this.client,
      result.access_token,
      this.options(),
    );
    const userInfo = await oauth.processUserInfoResponse(
      metadata,
      this.client,
      claims.sub,
      userResponse,
    );
    if (epoch !== this.epoch) return;
    this.authenticationClaims = structuredClone(claims);
    this.accept(result, claims, userInfo);
  }

  private validTransaction(value: unknown): value is Transaction {
    if (!value || typeof value !== 'object') return false;
    const record = value as Partial<Transaction>;
    return (
      (record.fresh === undefined || typeof record.fresh === 'boolean') &&
      typeof record.verifier === 'string' &&
      /^[A-Za-z0-9._~-]{43,128}$/.test(record.verifier) &&
      typeof record.state === 'string' &&
      /^[A-Za-z0-9_-]{32,128}$/.test(record.state) &&
      typeof record.nonce === 'string' &&
      /^[A-Za-z0-9_-]{32,128}$/.test(record.nonce) &&
      typeof record.createdAt === 'number' &&
      record.createdAt <= Date.now() &&
      record.createdAt >= Date.now() - 10 * 60_000 &&
      record.issuer === this.config.issuer &&
      record.clientId === this.config.clientId &&
      record.redirectUri === this.config.redirectUri
    );
  }

  private async validateAccessTokenHash(
    result: oauth.TokenEndpointResponse,
    claims: oauth.IDToken,
  ): Promise<void> {
    if (claims.at_hash === undefined) return;
    const header: unknown = JSON.parse(
      atob(result.id_token!.split('.')[0].replace(/-/g, '+').replace(/_/g, '/')),
    );
    const alg = (header as { alg?: string }).alg;
    if (!alg || !SIGNING_ALGORITHMS.includes(alg)) throw new Error('Algoritmo de firma inválido.');
    const digest = new Uint8Array(
      await crypto.subtle.digest(
        `SHA-${alg.slice(2)}`,
        new TextEncoder().encode(result.access_token),
      ),
    );
    const hash = btoa(String.fromCharCode(...digest.slice(0, digest.length / 2)))
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');
    if (claims.at_hash !== hash)
      throw new Error('El access token no coincide con el ID token firmado.');
  }

  private accept(
    result: oauth.TokenEndpointResponse,
    claims: oauth.IDToken,
    userInfo: oauth.UserInfoResponse,
    idToken = result.id_token,
  ): void {
    const ttl = result.expires_in;
    if (!idToken || !Number.isFinite(ttl) || !ttl || ttl <= 0 || ttl > 86400) {
      throw new Error('Respuesta de tokens inválida.');
    }
    this.state = {
      accessToken: result.access_token,
      refreshToken: result.refresh_token,
      idToken,
      expiresAt: Date.now() + ttl * 1000,
      refreshAt: Date.now() + ttl * 1000 - Math.min(30_000, ttl * 100),
      claims,
      userInfo,
    };
    this.changed(this.state);
  }

  async getValidAccessToken(): Promise<string | null> {
    if (this.loggingOut || !this.state) return null;
    if (Date.now() < this.state.refreshAt) return this.state.accessToken;
    if (!this.state.refreshToken) {
      if (Date.now() >= this.state.expiresAt) {
        this.clear();
        return null;
      }
      return this.state.accessToken;
    }
    if (!this.refreshInFlight) {
      this.refreshInFlight = this.refresh().finally(() => {
        this.refreshInFlight = null;
      });
    }
    try {
      await this.refreshInFlight;
    } catch {
      return null;
    }
    return this.state?.accessToken ?? null;
  }

  private async refresh(): Promise<void> {
    const previous = this.state!;
    const original = this.authenticationClaims!;
    const epoch = this.epoch;
    try {
      const metadata = await this.metadata();
      const response = await oauth.refreshTokenGrantRequest(
        metadata,
        this.client,
        oauth.None(),
        previous.refreshToken!,
        this.options(),
      );
      const result = await oauth.processRefreshTokenResponse(metadata, this.client, response);
      if (!result.refresh_token || result.refresh_token === previous.refreshToken) {
        throw new Error('El servidor no ha rotado los tokens.');
      }
      let claims = previous.claims;
      if (result.id_token !== undefined) {
        await oauth.validateApplicationLevelSignature(metadata, response, this.options());
        claims = oauth.getValidatedIdTokenClaims(result)!;
        const audience = (value: string | string[]) => JSON.stringify([value].flat().sort());
        if (
          claims.iss !== original.iss ||
          claims.sub !== original.sub ||
          audience(claims.aud) !== audience(original.aud) ||
          (claims.nonce !== undefined && claims.nonce !== original.nonce) ||
          (claims.auth_time !== undefined && claims.auth_time !== original.auth_time) ||
          claims.iat < original.iat - 5 ||
          claims.iat > Date.now() / 1000 + 5
        ) {
          throw new Error('La renovación ha cambiado la autenticación original.');
        }
        await this.validateAccessTokenHash(result, claims);
      }
      // The previous ID token describes the authentication, not the new access token.
      if (epoch === this.epoch)
        this.accept(result, claims, previous.userInfo, result.id_token ?? previous.idToken);
    } catch (error) {
      // A lost response may have consumed the refresh token. Never retry it.
      if (epoch === this.epoch) this.clear();
      throw error;
    }
  }

  clear(): void {
    this.epoch++;
    this.state = null;
    this.authenticationClaims = null;
    this.storage.removeItem(TRANSACTION_KEY);
    this.changed(null);
  }

  async logout(): Promise<void> {
    if (this.loggingOut) return;
    this.loggingOut = true;
    try {
      const previous = this.state;
      this.clear();
      let metadata: oauth.AuthorizationServer | undefined;
      try {
        metadata = await this.metadata();
        if (previous && metadata.revocation_endpoint) {
          const token = previous.refreshToken ?? previous.accessToken;
          const response = await oauth.revocationRequest(
            metadata,
            this.client,
            oauth.None(),
            token,
            {
              ...this.options(),
              additionalParameters: {
                token_type_hint: previous.refreshToken ? 'refresh_token' : 'access_token',
              },
            },
          );
          await oauth.processRevocationResponse(response);
        }
      } catch {
        try {
          this.storage.setItem(
            LOGOUT_NOTICE_KEY,
            'No se ha podido confirmar la revocación de los tokens. Comprueba las sesiones activas al volver a entrar.',
          );
        } catch {
          /* Logout must still reach the server when storage is blocked. */
        }
      }
      if (!metadata?.end_session_endpoint) {
        this.navigate(this.config.postLogoutRedirectUri);
        return;
      }
      const endSession = new URL(metadata.end_session_endpoint);
      const parameters = new URLSearchParams({
        client_id: this.config.clientId,
        post_logout_redirect_uri: this.config.postLogoutRedirectUri,
        ...(previous ? { id_token_hint: previous.idToken } : {}),
      });
      parameters.forEach((value, name) => endSession.searchParams.set(name, value));
      this.navigate(endSession.href);
    } finally {
      this.loggingOut = false;
    }
  }
}
