import { Component, inject } from '@angular/core';

import { AuthService } from '../../auth/auth.service';
import { PORTAL_CONFIG } from '../../auth/portal-config';

@Component({
  standalone: true,
  selector: 'app-login-page',
  imports: [],
  template: `
    <div class="page">
      <header class="hero">
        <p class="eyebrow">{{ config.brandName }}</p>
        <h1>Portal de administracion</h1>
        <p class="subtitle">Gestiona las aplicaciones, usuarios y permisos de tu organización.</p>
        @if (auth.error()) {
          <p role="alert">{{ auth.error() }}</p>
        }
        <button class="cta" type="button" (click)="login()" [disabled]="auth.busy()">
          {{ auth.busy() ? 'Conectando...' : 'Entrar con SSO' }}
        </button>
      </header>
      <section class="panel">
        <h2>Acceso seguro</h2>
        <p>
          Inicia sesión con tu cuenta de {{ config.brandName }}. Las opciones disponibles dependen
          de tus permisos.
        </p>
      </section>
    </div>
  `,
  styles: [
    `
      :host {
        display: block;
        height: 100%;
        overflow: auto;
        background:
          radial-gradient(circle at 20% 20%, var(--surface), var(--bg) 50%),
          radial-gradient(circle at 80% 0%, var(--surface), transparent 40%), var(--bg);
        color: var(--text);
        font-family: var(--sans);
      }
      .page {
        max-width: 960px;
        margin: 0 auto;
        padding: 96px 24px 64px;
      }
      .hero {
        margin-bottom: 48px;
      }
      .eyebrow {
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--accent);
        font-weight: 700;
        font-size: 0.85rem;
        margin-bottom: 12px;
      }
      h1 {
        font-size: clamp(2.4rem, 3vw, 3rem);
        margin: 0 0 12px 0;
      }
      .subtitle {
        color: var(--muted);
        max-width: 640px;
        margin: 0 0 20px 0;
        line-height: 1.6;
      }
      .cta {
        background: var(--accent);
        border: none;
        color: var(--accent-fg);
        padding: 14px 22px;
        border-radius: 999px;
        font-weight: 700;
        cursor: pointer;
        transition:
          transform 150ms ease,
          box-shadow 150ms ease;
        box-shadow: 0 10px 40px var(--accent);
      }
      .cta:hover:not(:disabled) {
        background: var(--accent-hover);
        color: var(--accent-fg);
        transform: translateY(-1px);
        box-shadow: 0 14px 48px var(--accent);
      }
      .panel {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 20px 24px;
      }
      h2 {
        margin: 0 0 12px 0;
        font-size: 1.1rem;
        color: var(--text);
      }
      ul {
        margin: 0;
        padding-left: 18px;
        color: var(--muted);
        line-height: 1.6;
      }
      code {
        background: var(--surface-2);
        padding: 2px 6px;
        border-radius: 6px;
        color: var(--accent);
      }
    `,
  ],
})
export class LoginPageComponent {
  readonly config = inject(PORTAL_CONFIG);
  readonly auth = inject(AuthService);
  /** Portal route to open after signing in, kept by the guard (P2.27). */
  private readonly next = LoginPageComponent.nextFrom(window.location.search);

  constructor() {
    // An application sent the person to their profile: go straight to the sign-in, unless the
    // previous attempt failed (then the page shows the error and waits for the button).
    if (this.next?.startsWith('/app/self') && !this.auth.error()) this.auth.login(false, this.next);
  }

  login(): void {
    void this.auth.login(false, this.next ?? undefined);
  }

  static nextFrom(search: string): string | null {
    const next = new URLSearchParams(search).get('next');
    return next && next.startsWith('/app/') && !next.startsWith('/app//') ? next : null;
  }
}
