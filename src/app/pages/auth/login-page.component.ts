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
          radial-gradient(circle at 20% 20%, #0b1f35, #030712 50%),
          radial-gradient(circle at 80% 0%, #113a5c, transparent 40%), #030712;
        color: #e6edf7;
        font-family:
          'Inter',
          'Segoe UI',
          system-ui,
          -apple-system,
          sans-serif;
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
        color: #7dc0ff;
        font-weight: 700;
        font-size: 0.85rem;
        margin-bottom: 12px;
      }
      h1 {
        font-size: clamp(2.4rem, 3vw, 3rem);
        margin: 0 0 12px 0;
      }
      .subtitle {
        color: #c0c7d4;
        max-width: 640px;
        margin: 0 0 20px 0;
        line-height: 1.6;
      }
      .cta {
        background: linear-gradient(90deg, #3fb4ff, #7b7bff);
        border: none;
        color: #0c111d;
        padding: 14px 22px;
        border-radius: 999px;
        font-weight: 700;
        cursor: pointer;
        transition:
          transform 150ms ease,
          box-shadow 150ms ease;
        box-shadow: 0 10px 40px rgba(63, 180, 255, 0.35);
      }
      .cta:hover {
        transform: translateY(-1px);
        box-shadow: 0 14px 48px rgba(63, 180, 255, 0.45);
      }
      .panel {
        background: rgba(255, 255, 255, 0.04);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 16px;
        padding: 20px 24px;
      }
      h2 {
        margin: 0 0 12px 0;
        font-size: 1.1rem;
        color: #e6edf7;
      }
      ul {
        margin: 0;
        padding-left: 18px;
        color: #c0c7d4;
        line-height: 1.6;
      }
      code {
        background: rgba(255, 255, 255, 0.06);
        padding: 2px 6px;
        border-radius: 6px;
        color: #90d0ff;
      }
    `,
  ],
})
export class LoginPageComponent {
  readonly config = inject(PORTAL_CONFIG);
  readonly auth = inject(AuthService);

  login(): void {
    void this.auth.login();
  }
}
