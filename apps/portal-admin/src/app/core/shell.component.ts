import { Component, computed, effect, inject, signal, untracked } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterModule } from '@angular/router';
import { filter, map } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import { PORTAL_CONFIG } from '../auth/portal-config';
import { breadcrumbsFor } from './breadcrumbs';
import { CommandPaletteComponent } from './command-palette.component';
import { PermissionsService } from './permissions.service';
import { ThemePickerComponent } from './theme-picker.component';
import { UserMenuComponent } from './user-menu.component';
import { ThemeService } from './theme.service';
import { SessionTimeoutComponent } from './session-timeout.component';

@Component({
  standalone: true,
  selector: 'app-shell',
  host: { '(document:keydown.escape)': 'closeMenu()' },
  imports: [
    RouterModule,
    CommandPaletteComponent,
    ThemePickerComponent,
    UserMenuComponent,
    SessionTimeoutComponent,
  ],
  template: `
    <div class="shell" [class.menu-open]="menuOpen()">
      <a class="skip" href="#contenido">Saltar al contenido</a>
      <header class="bar">
        <button
          class="menu-toggle"
          type="button"
          aria-controls="side-menu"
          [attr.aria-expanded]="menuOpen()"
          (click)="menuOpen.set(!menuOpen())"
        >
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16" /></svg>
          <span class="sr-only">{{ menuOpen() ? 'Cerrar menú' : 'Abrir menú' }}</span>
        </button>
        <a class="brand" routerLink="/app">
          <svg class="mark" viewBox="0 0 130 130" aria-hidden="true">
            <path
              d="M105 30A48 48 0 1 0 105 100"
              fill="none"
              stroke="#4fb08a"
              stroke-width="22"
              stroke-linecap="round"
            />
            <circle cx="72" cy="65" r="15" fill="#f0584c" />
          </svg>
          <span class="brand-text">
            <span class="eyebrow">{{ config.brandName }}</span>
            <strong>Portal Admin</strong>
          </span>
        </a>
        <app-command-palette class="search" />
        <div class="tools">
          <app-theme-picker />
          <app-user-menu />
        </div>
      </header>
      <aside id="side-menu" class="sidebar">
        <nav aria-label="Menú principal">
          @if (showUsers()) {
            <a routerLink="/app/overview" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M4 11l8-7l8 7M6 10v10h4v-6h4v6h4V10" /></svg
              >Panel</a
            >
          }
          @if (showApps()) {
            <p class="nav-section">Gestión</p>
            <a routerLink="/app/apps" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z" /></svg
              >Apps</a
            >
          }
          @if (showUsers()) {
            <a routerLink="/app/users" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path
                  d="M16 20v-1.5a3.5 3.5 0 0 0-3.5-3.5h-5A3.5 3.5 0 0 0 4 18.5V20M10 11a3.5 3.5 0 1 0 0-7a3.5 3.5 0 0 0 0 7M20 20v-1.5a3.5 3.5 0 0 0-2.5-3.35M15 4.2a3.5 3.5 0 0 1 0 6.6"
                /></svg
              >Usuarios</a
            >
          }
          @if (showApps()) {
            <a routerLink="/app/groups" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path
                  d="M12 12a3 3 0 1 0 0-6a3 3 0 0 0 0 6M5 9a2 2 0 1 0 0-4a2 2 0 0 0 0 4M19 9a2 2 0 1 0 0-4a2 2 0 0 0 0 4M7 19v-1a5 5 0 0 1 10 0v1M2 16v-1a3 3 0 0 1 3-3M22 16v-1a3 3 0 0 0-3-3"
                /></svg
              >Grupos</a
            >
          }
          @if (showSecurity()) {
            <p class="nav-section">Configuración</p>
            <a routerLink="/app/security" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M12 3l8 3v6c0 4.5-3.2 8-8 9c-4.8-1-8-4.5-8-9V6zM9 12l2 2l4-4" /></svg
              >Seguridad</a
            >
            <a routerLink="/app/configuration" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M12 3l9 5l-9 5l-9-5zM3 13l9 5l9-5M3 17.5l9 5l9-5" /></svg
              >Cómo se aplica</a
            >
            <a routerLink="/app/identity-providers" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M4 7h16v10H4zM8 21h8M12 17v4M8 11h8M8 14h5" /></svg
              >Proveedores</a
            >
          }
          @if (showUsers()) {
            <p class="nav-section">Actividad</p>
            <a routerLink="/app/access" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M15 7a4 4 0 1 1-3.9 5H8v3H5v3H2v-3l7.1-7.1A4 4 0 0 1 15 7M16 9h.01" /></svg
              >Accesos</a
            >
            <a routerLink="/app/audit" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M4 5v5h5M4.6 14a8 8 0 1 0 1.5-7.5L4 10M12 8v4l3 2" /></svg
              >Auditoría</a
            >
            <a routerLink="/app/notifications" routerLinkActive="active"
              ><svg viewBox="0 0 24 24" aria-hidden="true">
                <path d="M6 16V11a6 6 0 1 1 12 0v5l2 2H4zM10 20a2 2 0 0 0 4 0" /></svg
              >Notificaciones</a
            >
          }
        </nav>
      </aside>
      @if (menuOpen()) {
        <div class="scrim" aria-hidden="true" (click)="menuOpen.set(false)"></div>
      }
      <app-session-timeout />
      <main id="contenido" class="content" tabindex="-1">
        <nav class="crumbs" aria-label="Ruta de navegación">
          <ol>
            @for (crumb of crumbs(); track $index; let last = $last) {
              <li>
                @if (crumb.link && !last) {
                  <a [routerLink]="crumb.link" [queryParams]="crumb.query ?? {}">{{
                    crumb.label
                  }}</a>
                } @else {
                  <span aria-current="page">{{ crumb.label }}</span>
                }
              </li>
            }
          </ol>
        </nav>
        <router-outlet></router-outlet>
      </main>
    </div>
  `,
  styles: [
    `
      :host {
        display: block;
        height: 100%;
        overflow: hidden;
        background: var(--bg);
        color: var(--text);
        font-family: var(--sans);
      }
      .shell {
        /* Page colours for the panels that open from the dark bar. */
        --panel-text: var(--text);
        --panel-muted: var(--muted);
        --panel-border: var(--border);
        display: grid;
        grid-template-columns: 248px 1fr;
        grid-template-rows: auto 1fr;
        grid-template-areas:
          'bar bar'
          'side main';
        height: 100%;
        overflow: hidden;
        min-height: 0;
      }
      .skip {
        position: absolute;
        left: 8px;
        top: -48px;
        z-index: 60;
        padding: 8px 12px;
        border-radius: var(--radius-sm);
        background: var(--surface);
        color: var(--text);
      }
      .skip:focus {
        top: 8px;
      }
      /* The bar and the menu share the dark side colours; rebind the tokens they use. */
      .bar,
      .sidebar {
        --text: #e9eeea;
        --muted: #9aa8a0;
        --border: rgba(255, 255, 255, 0.14);
        --accent-on-side: var(--accent-side, var(--accent));
        background: var(--side);
        color: var(--text);
      }
      .bar {
        grid-area: bar;
        display: grid;
        grid-template-columns: auto minmax(0, 1fr) auto;
        align-items: center;
        gap: 16px;
        min-height: 60px;
        padding: 8px 16px 8px 20px;
        border-bottom: 1px solid var(--side-active);
        position: relative;
        z-index: 30;
      }
      .menu-toggle {
        display: none;
        place-items: center;
        width: 38px;
        height: 38px;
        border: 1px solid var(--border);
        border-radius: var(--radius-sm);
        background: transparent;
        color: var(--text);
        cursor: pointer;
      }
      .menu-toggle svg {
        width: 20px;
        height: 20px;
        fill: none;
        stroke: currentColor;
        stroke-width: 1.8;
        stroke-linecap: round;
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 10px;
        width: 212px;
        color: var(--text);
        text-decoration: none;
      }
      .brand:focus-visible,
      .menu-toggle:focus-visible {
        outline: 2px solid #ffffff;
        outline-offset: 2px;
      }
      .mark {
        flex-shrink: 0;
        width: 30px;
        height: 30px;
      }
      .brand-text {
        display: grid;
        line-height: 1.15;
      }
      .eyebrow {
        text-transform: uppercase;
        letter-spacing: 0.08em;
        font-size: 0.7rem;
        color: var(--muted);
      }
      /* Search sits right after the logo, as in the residence app. */
      .search {
        justify-self: start;
        width: min(460px, 100%);
      }
      .tools {
        display: flex;
        align-items: center;
        gap: 6px;
      }
      .sidebar {
        grid-area: side;
        box-sizing: border-box;
        --surface-2: var(--side-active);
        padding: 12px 12px 16px;
        display: flex;
        flex-direction: column;
        min-height: 0;
        overflow: hidden;
      }
      /* Compact rows so the whole menu fits without scrolling on a normal screen; when it
         does not, the bar is thin, in the sidebar's own colours, and takes no layout space. */
      aside nav {
        display: flex;
        flex-direction: column;
        gap: 2px;
        flex: 1 1 auto;
        min-height: 0;
        margin-right: -8px;
        padding-right: 8px;
        overflow-y: auto;
        scrollbar-width: thin;
        scrollbar-color: rgba(255, 255, 255, 0.22) transparent;
      }
      .nav-section {
        margin: 12px 12px 4px;
        font-size: 0.7rem;
        font-weight: 600;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--muted);
        opacity: 0.8;
      }
      aside nav a {
        display: flex;
        align-items: center;
        gap: 12px;
        color: var(--muted);
        text-decoration: none;
        padding: 7px 12px;
        border-radius: var(--radius);
        font-weight: 500;
        transition:
          background 120ms ease,
          color 120ms ease;
      }
      aside nav svg {
        flex-shrink: 0;
        width: 18px;
        height: 18px;
        fill: none;
        stroke: currentColor;
        stroke-width: 1.7;
        stroke-linecap: round;
        stroke-linejoin: round;
      }
      aside nav a:hover {
        background: rgba(255, 255, 255, 0.06);
        color: #ffffff;
      }
      aside nav a:focus-visible {
        outline: 2px solid #ffffff;
        outline-offset: -2px;
      }
      aside nav a.active {
        background: var(--surface-2);
        box-shadow: inset 3px 0 0 var(--accent-on-side);
        color: #ffffff;
      }
      .content {
        grid-area: main;
        box-sizing: border-box;
        padding: 16px 24px 24px;
        background: var(--bg);
        overflow: auto;
        min-height: 0;
      }
      .content:focus {
        outline: none;
      }
      /* Breadcrumbs just below the bar, above each page's own heading. */
      .crumbs {
        margin-bottom: 16px;
        font-size: 0.875rem;
        color: var(--muted);
      }
      .crumbs ol {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        margin: 0;
        padding: 0;
        list-style: none;
      }
      .crumbs li + li::before {
        content: '/' / '';
        margin-right: 6px;
        color: var(--border-strong);
      }
      .crumbs a {
        color: var(--accent);
        text-decoration: none;
      }
      .crumbs a:hover,
      .crumbs a:focus-visible {
        text-decoration: underline;
      }
      .crumbs [aria-current='page'] {
        color: var(--text);
        font-weight: 600;
      }
      .scrim {
        display: none;
      }
      @media (max-width: 900px) {
        .shell {
          grid-template-columns: 1fr;
          grid-template-areas:
            'bar'
            'main';
        }
        .bar {
          grid-template-columns: auto auto minmax(0, 1fr) auto;
          gap: 10px;
          padding: 8px 12px;
        }
        .menu-toggle {
          display: grid;
        }
        .brand {
          width: auto;
        }
        .brand-text {
          display: none;
        }
        .search {
          justify-self: stretch;
          width: auto;
        }
        /* The menu becomes a drawer over the page, opened from the bar's button. */
        .sidebar {
          position: fixed;
          top: 60px;
          bottom: 0;
          left: 0;
          z-index: 25;
          width: min(300px, 85vw);
          translate: -100% 0;
          visibility: hidden;
          box-shadow: var(--shadow-lg);
        }
        .menu-open .sidebar {
          translate: 0 0;
          visibility: visible;
        }
        .menu-open .scrim {
          display: block;
          position: fixed;
          inset: 60px 0 0;
          z-index: 20;
          background: rgba(10, 16, 24, 0.45);
        }
        .content {
          padding: 12px 16px 20px;
        }
      }
      @media (max-width: 900px) and (prefers-reduced-motion: no-preference) {
        .sidebar {
          transition:
            translate 160ms ease,
            visibility 160ms;
        }
      }
    `,
  ],
})
export class ShellComponent {
  readonly config = inject(PORTAL_CONFIG);
  readonly auth = inject(AuthService);
  private readonly perms = inject(PermissionsService);

  private readonly router = inject(Router);

  private readonly url = toSignal(
    this.router.events.pipe(
      filter((event): event is NavigationEnd => event instanceof NavigationEnd),
      map((event) => event.urlAfterRedirects),
    ),
    { initialValue: this.router.url },
  );
  readonly crumbs = computed(() => breadcrumbsFor(this.url()));
  /** Narrow screens: the menu is a drawer that the bar's button opens. */
  readonly menuOpen = signal(false);

  readonly showApps = computed(() => this.perms.isAdmin() || this.perms.isSuperadmin());
  readonly showUsers = computed(() => this.perms.isSuperadmin());
  readonly showSecurity = computed(() => this.perms.isSuperadmin());

  constructor() {
    // Applies the saved look before the picker is first opened.
    inject(ThemeService);
    // Going to another page closes the drawer of narrow screens.
    effect(() => {
      this.url();
      untracked(() => this.menuOpen.set(false));
    });
  }

  closeMenu(): void {
    this.menuOpen.set(false);
  }
}
