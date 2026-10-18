import { DestroyRef, Injectable, computed, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { OidcSession, SessionState, LOGOUT_NOTICE_KEY } from './oidc-session';
import { PORTAL_CONFIG } from './portal-config';
import { SessionStorageUnavailable, sessionStorageSafe } from './session-storage';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly state = signal<SessionState | null>(null);
  private readonly router = inject(Router);
  private readonly config = inject(PORTAL_CONFIG);
  readonly revision = signal(0);
  private readonly session = new OidcSession(this.config, (state) => {
    this.state.set(state);
    this.revision.update((value) => value + 1);
  });
  private readonly channel = this.createChannel();
  readonly isAuthenticated = computed(() => this.state() !== null);
  readonly userId = computed(() => this.state()?.claims.sub ?? null);
  readonly username = computed(() => {
    const info = this.state()?.userInfo;
    const value = info?.preferred_username ?? info?.name;
    return typeof value === 'string' ? value : null;
  });
  readonly error = signal<string | null>(null);
  readonly busy = signal(false);
  /** Set when the server asks for fresh authentication before a privileged operation. */
  readonly reauthenticationRequired = signal(false);

  constructor() {
    const notice = sessionStorageSafe.getItem(LOGOUT_NOTICE_KEY);
    sessionStorageSafe.removeItem(LOGOUT_NOTICE_KEY);
    if (notice) this.error.set(notice);
    if (this.channel)
      this.channel.onmessage = (event: MessageEvent<unknown>) => {
        if (event.data === 'logout') this.invalidate();
      };
    inject(DestroyRef).onDestroy(() => {
      try {
        this.channel?.close();
      } catch {
        /* Cross-tab notifications are optional. */
      }
    });
  }

  async login(fresh = false): Promise<void> {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set(null);
    try {
      await this.session.login(fresh);
    } catch (error) {
      this.error.set(
        error instanceof SessionStorageUnavailable
          ? 'El navegador bloquea el almacenamiento de sesión necesario para iniciar sesión. Habilítalo para este portal.'
          : 'No se ha podido iniciar sesión. Comprueba la conexión con el servidor de autenticación.',
      );
      this.busy.set(false);
    }
  }

  async handleAuthCallback(url: string): Promise<void> {
    try {
      await this.session.callback(url);
      if (!this.isAuthenticated()) throw new Error('Sesión cancelada.');
      await this.router.navigateByUrl('/app');
    } catch {
      this.session.clear();
      this.error.set(
        'No se ha podido validar el inicio de sesión. Vuelve a entrar desde el portal.',
      );
      await this.navigateToLogin();
    }
  }

  getValidAccessToken(): Promise<string | null> {
    return this.session.getValidAccessToken();
  }
  invalidate(): void {
    this.session.clear();
    void this.navigateToLogin();
  }
  sessionRevoked(): void {
    this.invalidate();
    try {
      this.channel?.postMessage('logout');
    } catch {
      /* The server and local session are already closed. */
    }
  }
  logout(): void {
    const logout = this.session.logout();
    try {
      this.channel?.postMessage('logout');
    } catch {
      /* Local logout has already cleared the session. */
    }
    void logout.catch(() => {
      this.error.set(
        'La sesión local se ha cerrado, pero no se ha podido completar la salida del servidor.',
      );
      void this.navigateToLogin();
    });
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
        : new BroadcastChannel(`construk.portal.logout.${this.config.clientId}`);
    } catch {
      return null;
    }
  }
}
