import { Component, computed, inject } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterModule } from '@angular/router';
import { filter, map } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import { PORTAL_CONFIG } from '../auth/portal-config';
import { breadcrumbsFor } from './breadcrumbs';
import { CommandPaletteComponent } from './command-palette.component';
import { PermissionsService } from './permissions.service';
import { ThemePickerComponent } from './theme-picker.component';
import { ThemeService } from './theme.service';

@Component({
  standalone: true,
  selector: 'app-shell',
  imports: [RouterModule, CommandPaletteComponent, ThemePickerComponent],
  template: `
    <div class="shell">
      <aside class="sidebar">
        <div class="brand">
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
          <div>
            <p class="eyebrow">{{ config.brandName }}</p>
            <strong>Portal Admin</strong>
          </div>
        </div>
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
          <p class="nav-section">Cuenta</p>
          <a routerLink="/app/self" routerLinkActive="active"
            ><svg viewBox="0 0 24 24" aria-hidden="true">
              <path
                d="M12 12a4 4 0 1 0 0-8a4 4 0 0 0 0 8M5 20v-1a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v1"
              /></svg
            >Mi perfil</a
          >
        </nav>
        <app-theme-picker />
        <div class="userbox">
          <span class="avatar" aria-hidden="true">{{ initial() }}</span>
          <p class="user-name" [title]="auth.userId() || ''">{{ auth.username() || 'Usuario' }}</p>
        </div>
        <button class="logout" type="button" (click)="logout()">Cerrar sesión</button>
      </aside>
      <main class="content">
        <div class="topbar">
          <nav class="crumbs" aria-label="Ruta de navegación">
            @for (crumb of crumbs(); track $index; let last = $last) {
              @if (crumb.link && !last) {
                <a [routerLink]="crumb.link" [queryParams]="crumb.query ?? {}">{{ crumb.label }}</a>
                <span class="sep" aria-hidden="true">/</span>
              } @else {
                <span aria-current="page">{{ crumb.label }}</span>
              }
            }
          </nav>
          <app-command-palette />
        </div>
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
        display: grid;
        grid-template-columns: 280px 1fr;
        height: 100%;
        overflow: hidden;
        min-height: 0;
      }
      .sidebar {
        box-sizing: border-box;
        background: var(--side);
        /* The sidebar stays dark in both themes; rebind the text tokens it uses. */
        --text: #e9eeea;
        --muted: #9aa8a0;
        --border: rgba(255, 255, 255, 0.1);
        --surface-2: var(--side-active);
        /* The accent as it reads on the dark sidebar: the dark-mode value of each theme. */
        --accent-on-side: var(--accent-side, var(--accent));
        color: var(--text);
        border-right: 1px solid var(--surface-2);
        padding: 20px 16px;
        display: flex;
        flex-direction: column;
        gap: 14px;
        position: sticky;
        top: 0;
        height: 100%;
        overflow: hidden;
        align-self: start;
        min-height: 0;
      }
      .brand {
        display: flex;
        align-items: center;
        gap: 12px;
      }
      .mark {
        flex-shrink: 0;
        width: 30px;
        height: 30px;
      }
      .eyebrow {
        margin: 0;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        font-size: 0.75rem;
        color: var(--muted);
      }
      /* Compact rows so the whole menu fits without scrolling on a normal screen; when it
         does not, the bar is thin, in the sidebar's own colours, and takes no layout space. */
      aside nav {
        display: flex;
        flex-direction: column;
        gap: 2px;
        flex: 1 1 auto;
        min-height: 0;
        margin-right: -12px;
        padding-right: 12px;
        overflow-y: auto;
        scrollbar-width: thin;
        scrollbar-color: rgba(255, 255, 255, 0.22) transparent;
      }
      aside nav::-webkit-scrollbar {
        width: 6px;
      }
      aside nav::-webkit-scrollbar-thumb {
        border: 0;
        border-radius: 999px;
        background: rgba(255, 255, 255, 0.22);
      }
      aside nav::-webkit-scrollbar-thumb:hover {
        background: rgba(255, 255, 255, 0.4);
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
      aside nav a.active {
        background: var(--surface-2);
        box-shadow: inset 3px 0 0 var(--accent-on-side);
        color: #ffffff;
      }
      .logout {
        margin-top: 0;
        border: 1px solid var(--border);
        background: transparent;
        color: var(--text);
        border-radius: var(--radius);
        padding: 10px 12px;
        cursor: pointer;
        transition:
          background 120ms ease,
          border-color 120ms ease;
      }
      .userbox {
        display: flex;
        align-items: center;
        gap: 10px;
        padding-top: 14px;
        border-top: 1px solid var(--border);
        min-width: 0;
      }
      .avatar {
        display: grid;
        flex-shrink: 0;
        place-items: center;
        width: 32px;
        height: 32px;
        border-radius: 50%;
        background: var(--accent-on-side);
        color: var(--side);
        font-weight: 700;
      }
      .user-name {
        margin: 0;
        font-weight: 700;
        color: var(--text);
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .user-sub {
        margin: 4px 0 0 0;
        font-size: 0.75rem;
        color: var(--muted);
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .logout:hover {
        background: var(--surface-2);
        border-color: var(--border);
      }
      .topbar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 16px;
        margin-bottom: 16px;
        min-height: 36px;
      }
      .topbar app-command-palette {
        width: 220px;
        flex: 0 0 auto;
      }
      .crumbs {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        font-size: 0.875rem;
        color: var(--muted);
        min-width: 0;
      }
      .crumbs a {
        color: var(--accent);
        text-decoration: none;
      }
      .crumbs a:hover {
        text-decoration: underline;
      }
      .crumbs .sep {
        color: var(--border-strong);
      }
      .crumbs [aria-current='page'] {
        color: var(--text);
        font-weight: 600;
      }
      .content {
        box-sizing: border-box;
        padding: 24px;
        background: var(--bg);
        overflow: auto;
        min-height: 0;
      }
      @media (max-width: 900px) {
        .shell {
          grid-template-columns: 1fr;
          grid-template-rows: auto 1fr;
        }
        .sidebar {
          display: grid;
          grid-template-columns: 1fr auto;
          align-items: center;
          justify-content: space-between;
          position: static;
          height: auto;
          overflow: visible;
        }
        aside nav {
          grid-column: 1 / -1;
          flex-direction: row;
          flex-wrap: wrap;
          flex: 1 1 auto;
          overflow: auto;
          min-height: 0;
          padding-right: 0;
        }
        .logout {
          grid-column: 2;
          grid-row: 1;
          margin: 0;
        }
        .userbox {
          display: none;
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
  readonly initial = computed(() => (this.auth.username() || '?').charAt(0).toUpperCase());

  readonly showApps = computed(() => this.perms.isAdmin() || this.perms.isSuperadmin());
  readonly showUsers = computed(() => this.perms.isSuperadmin());
  readonly showSecurity = computed(() => this.perms.isSuperadmin());

  constructor() {
    // Applies the saved look even where the picker itself is hidden (narrow screens).
    inject(ThemeService);
  }

  logout(): void {
    void this.auth.logout();
  }
}
