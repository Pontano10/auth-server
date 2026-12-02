import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { AuthService } from '../auth/auth.service';
import { formatInZone } from './app-date.pipe';
import { MeService } from './me.service';

/** How long before the end the warning appears (WCAG 2.2.1 asks for time to react). */
export const WARNING_MS = 2 * 60_000;
const TICK_MS = 15_000;

/**
 * Warns before the portal session ends. Inactivity can be extended with one click (any call to the
 * BFF renews it); the maximum duration cannot, so then it only says when the session ends and
 * offers to sign in again. When the time is up it checks with the server before closing.
 */
@Component({
  standalone: true,
  selector: 'app-session-timeout',
  template: `
    @if (warning(); as w) {
      <div
        class="timeout"
        role="alert"
        aria-labelledby="timeout-title"
        aria-describedby="timeout-text"
      >
        <p id="timeout-title" class="title">
          {{
            w.idle
              ? 'Tu sesión va a cerrarse por inactividad'
              : 'Tu sesión está a punto de terminar'
          }}
        </p>
        <p id="timeout-text">
          @if (w.idle) {
            Se cerrará a las {{ w.at }} si no haces nada. Pulsa «Seguir conectado» para continuar.
          } @else {
            Termina a las {{ w.at }} porque llega a su duración máxima. Guarda lo que estés haciendo
            y vuelve a entrar.
          }
        </p>
        <div class="actions">
          @if (w.idle) {
            <button type="button" class="btn primary sm" (click)="stay()" [disabled]="busy()">
              Seguir conectado
            </button>
          } @else {
            <button type="button" class="btn primary sm" (click)="auth.login()">
              Entrar de nuevo
            </button>
          }
          <button type="button" class="btn sm" (click)="dismissed.set(w.deadline)">Ocultar</button>
        </div>
      </div>
    }
  `,
  styles: [
    `
      .timeout {
        position: fixed;
        right: 16px;
        bottom: 16px;
        z-index: 60;
        width: min(420px, calc(100vw - 32px));
        box-sizing: border-box;
        padding: 14px 16px;
        border: 1px solid var(--border);
        border-left: 4px solid var(--warn, #b54708);
        border-radius: var(--radius);
        background: var(--surface);
        color: var(--text);
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.2);
      }
      p {
        margin: 0 0 8px;
      }
      .title {
        font-weight: 700;
      }
      .actions {
        display: flex;
        gap: 8px;
        flex-wrap: wrap;
      }
    `,
  ],
})
export class SessionTimeoutComponent {
  protected readonly auth = inject(AuthService);
  private readonly me = inject(MeService);
  private readonly now = signal(Date.now());
  private closing = false;
  readonly busy = signal(false);
  /** Deadline the person chose to hide; a new deadline shows the warning again. */
  readonly dismissed = signal<number | null>(null);

  /** When the session ends and why: inactivity (can be extended) or maximum duration. */
  readonly deadline = computed(() => {
    const limits = this.auth.sessionLimits();
    const absolute = this.auth.sessionExpiresAt()?.getTime() ?? null;
    this.now();
    const idle = limits ? this.auth.sharedActivity() + limits.idleSeconds * 1000 : null;
    if (idle === null && absolute === null) return null;
    if (absolute === null || (idle !== null && idle < absolute)) return { at: idle!, idle: true };
    return { at: absolute, idle: false };
  });

  readonly warning = computed(() => {
    const deadline = this.deadline();
    if (!deadline || !this.auth.isAuthenticated()) return null;
    const left = deadline.at - this.now();
    if (left > WARNING_MS || left <= 0 || this.dismissed() === deadline.at) return null;
    return {
      idle: deadline.idle,
      deadline: deadline.at,
      at: formatInZone(deadline.at, 'HH:mm', this.me.timeZone()),
    };
  });

  constructor() {
    const timer = setInterval(() => this.tick(), TICK_MS);
    inject(DestroyRef).onDestroy(() => clearInterval(timer));
  }

  tick(at = Date.now()): void {
    this.now.set(at);
    const deadline = this.deadline();
    if (!deadline || this.closing || !this.auth.isAuthenticated() || deadline.at > at) return;
    // Time is up here; another tab may have kept it alive, so the server decides.
    this.closing = true;
    void this.auth.reload().then((alive) => {
      this.closing = false;
      if (!alive)
        this.auth.sessionRevoked('Tu sesión ha caducado. Vuelve a entrar para continuar.');
    });
  }

  stay(): void {
    this.busy.set(true);
    void this.auth.reload().finally(() => {
      this.busy.set(false);
      this.now.set(Date.now());
    });
  }
}
