import { DestroyRef, Injectable, computed, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { PORTAL_CONFIG } from './portal-config';

/** What `GET {bff}/session` reports; the tokens never leave the BFF (ADR 0018). */
export interface BffSessionState {
  sub: string;
  preferred_username?: string | null;
  name?: string | null;
  amr?: string[];
  authTime?: number | null;
  expiresAt: number;
  csrfToken: string;
  limits?: BffSessionLimits | null;
}

/**
 * Times this portal session runs under: the shorter of the portal client's session profile and
 * the environment cap, with where each one comes from.
 */
export interface BffSessionLimits {
  idleSeconds: number;
  idleSource: 'client_profile' | 'environment';
  absoluteSeconds: number;
  absoluteSource: 'client_profile' | 'environment';
  environmentIdleSeconds: number;
  environmentAbsoluteSeconds: number;
}

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly state = signal<BffSessionState | null>(null);
  private readonly router = inject(Router);
  private readonly config = inject(PORTAL_CONFIG);
  private loading: Promise<boolean> | null = null;
  private loaded = false;
  readonly revision = signal(0);
  private readonly channel = this.createChannel();
  readonly isAuthenticated = computed(() => this.state() !== null);
  readonly userId = computed(() => this.state()?.sub ?? null);
  readonly username = computed(() => {
    const state = this.state();
    const value = state?.preferred_username ?? state?.name;
    return typeof value === 'string' && value ? value : null;
  });
  readonly csrfToken = computed(() => this.state()?.csrfToken ?? null);
  readonly sessionLimits = computed(() => this.state()?.limits ?? null);
  readonly sessionExpiresAt = computed(() => {
    const at = this.state()?.expiresAt;
    return typeof at === 'number' ? new Date(at * 1000) : null;
  });
  /**
   * Last moment this portal talked to the BFF (any tab of this browser): each call renews the
   * session's inactivity time on the server, so the expiry warning counts from here.
   */
  readonly lastActivity = signal(Date.now());
  readonly error = signal<string | null>(null);
  readonly busy = signal(false);
  /** Set when the server asks for fresh authentication before a privileged operation. */
  readonly reauthenticationRequired = signal(false);

  constructor() {
    // The BFF sends a failed login back to /login?error=login_failed.
    if (new URLSearchParams(window.location.search).get('error') === 'login_failed')
      this.error.set(
        'No se ha podido validar el inicio de sesión. Vuelve a entrar desde el portal.',
      );
    if (this.channel)
      this.channel.onmessage = (event: MessageEvent<unknown>) => {
        const data = event.data;
        if (data === 'logout') this.invalidate();
        else if (isActivity(data) && data.activity > this.lastActivity())
          this.lastActivity.set(data.activity);
      };
    inject(DestroyRef).onDestroy(() => {
      try {
        this.channel?.close();
      } catch {
        /* Cross-tab notifications are optional. */
      }
    });
  }

  /** Loads the BFF session once; later calls reuse it until the session changes. */
  ensureSession(): Promise<boolean> {
    if (this.loaded) return Promise.resolve(this.isAuthenticated());
    return this.reload();
  }

  /**
   * Called after every answer from the BFF and told to the other tabs of this browser. Nothing
   * is written to browser storage: the portal keeps no state there (ADR 0018).
   */
  noteActivity(at = Date.now()): void {
    if (at <= this.lastActivity()) return;
    this.lastActivity.set(at);
    try {
      this.channel?.postMessage({ activity: at });
    } catch {
      /* Cross-tab notifications are optional: this tab still counts its own activity. */
    }
  }

  /** The latest activity of any open tab (other tabs also keep the server session alive). */
  sharedActivity(): number {
    return this.lastActivity();
  }

  /** Asks the BFF again who is signed in. */
  reload(): Promise<boolean> {
    if (this.loading) return this.loading;
    this.loading = this.fetchSession().finally(() => {
      this.loading = null;
    });
    return this.loading;
  }

  /**
   * Starts the login at the BFF, which runs Code+PKCE with the OP and comes back to `returnTo`.
   * `fresh` asks the OP for a new authentication (step-up). `next` is a portal route to open after
   * signing in (for example the profile section an application sent the person to).
   */
  login(fresh = false, next?: string): void {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set(null);
    const returnTo = fresh
      ? `${window.location.pathname}${window.location.search}`
      : next && next.startsWith('/app/') && !next.startsWith('/app//')
        ? `${this.config.portalPath}${next}`
        : `${this.config.portalPath}/app`;
    const url = new URL(`${this.config.bffBase}/login`);
    url.searchParams.set(
      'returnTo',
      returnTo.startsWith(`${this.config.portalPath}/`)
        ? returnTo
        : `${this.config.portalPath}/app`,
    );
    if (fresh) {
      url.searchParams.set('prompt', 'login');
      url.searchParams.set('max_age', '0');
    }
    window.location.assign(url.href);
  }

  linkedAccountsUrl(): string {
    return new URL('linked-accounts.html', `${this.config.authServerBase.replace(/\/+$/, '')}/`)
      .href;
  }

  passkeyManagementUrl(): string {
    return new URL('passkeys', `${this.config.authServerBase.replace(/\/+$/, '')}/`).href;
  }

  invalidate(): void {
    this.setState(null);
    void this.navigateToLogin();
  }

  sessionRevoked(message?: string): void {
    if (message) this.error.set(message);
    this.invalidate();
    try {
      this.channel?.postMessage('logout');
    } catch {
      /* The server and local session are already closed. */
    }
  }

  /** Ends the BFF session and continues to the OP end-session page it returns. */
  async logout(): Promise<void> {
    const csrf = this.csrfToken();
    this.setState(null);
    try {
      this.channel?.postMessage('logout');
    } catch {
      /* Local logout has already cleared the session. */
    }
    try {
      const response = await fetch(`${this.config.bffBase}/logout`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: csrf ? { 'X-CSRF-Token': csrf } : {},
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const { logoutUrl } = (await response.json()) as { logoutUrl?: unknown };
      if (typeof logoutUrl !== 'string') throw new Error('Unexpected logout URL');
      const target = new URL(logoutUrl);
      const authServerOrigin = new URL(this.config.authServerBase).origin;
      if (
        target.username ||
        target.password ||
        (target.origin !== window.location.origin && target.origin !== authServerOrigin)
      )
        throw new Error('Unexpected logout URL');
      window.location.assign(logoutUrl);
    } catch {
      this.error.set(
        'La sesión local se ha cerrado, pero no se ha podido completar la salida del servidor.',
      );
      await this.navigateToLogin();
    }
  }

  /**
   * A hard reload (Ctrl+F5) fires many requests at once; a brief network or server hiccup on this
   * one call must not look like a signed-out session, so it is retried twice before giving up.
   */
  private async askSession(): Promise<Response> {
    let last: unknown = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt > 0) await new Promise((resolve) => setTimeout(resolve, 400 * attempt));
      try {
        const response = await fetch(`${this.config.bffBase}/session`, {
          credentials: 'same-origin',
          cache: 'no-store',
          headers: { Accept: 'application/json' },
        });
        if (response.ok || (response.status < 500 && response.status !== 429)) return response;
        last = new Error(`HTTP ${response.status}`);
      } catch (error) {
        last = error;
      }
    }
    throw last;
  }

  private async fetchSession(): Promise<boolean> {
    try {
      const response = await this.askSession();
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const body = (await response.json()) as Partial<BffSessionState> & {
        authenticated?: boolean;
      };
      const valid =
        body.authenticated === true &&
        typeof body.sub === 'string' &&
        typeof body.csrfToken === 'string' &&
        typeof body.expiresAt === 'number';
      this.setState(valid ? (body as BffSessionState) : null);
      if (valid) this.noteActivity();
    } catch {
      this.setState(null);
      this.error.set('No se ha podido comprobar la sesión. Comprueba la conexión con el servidor.');
    }
    this.loaded = true;
    return this.isAuthenticated();
  }

  private setState(state: BffSessionState | null): void {
    if (this.state()?.sub === state?.sub && this.state()?.csrfToken === state?.csrfToken) return;
    this.state.set(state);
    this.revision.update((value) => value + 1);
  }

  private async navigateToLogin(): Promise<void> {
    try {
      await this.router.navigateByUrl('/login');
    } catch {
      this.error.set('La sesión se ha cerrado. Vuelve a abrir el portal para entrar.');
    }
  }

  private createChannel(): BroadcastChannel | null {
    try {
      return typeof BroadcastChannel === 'undefined'
        ? null
        : new BroadcastChannel('construk.portal.logout.portal-admin-bff');
    } catch {
      return null;
    }
  }
}

function isActivity(data: unknown): data is { activity: number } {
  return (
    typeof data === 'object' &&
    data !== null &&
    typeof (data as { activity?: unknown }).activity === 'number'
  );
}
