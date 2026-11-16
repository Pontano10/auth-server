import { Component, computed, inject } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterModule } from '@angular/router';
import { filter, map } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import { PORTAL_CONFIG } from '../auth/portal-config';
import { breadcrumbsFor } from './breadcrumbs';
import { CommandPaletteComponent } from './command-palette.component';
import { PermissionsService } from './permissions.service';

@Component({
  standalone: true,
  selector: 'app-shell',
  imports: [RouterModule, CommandPaletteComponent],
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
        <nav>
          @if (showUsers()) {
            <a routerLink="/app/overview" routerLinkActive="active">Panel</a>
          }
          @if (showApps()) {
            <a routerLink="/app/apps" routerLinkActive="active">Apps</a>
          }
          @if (showUsers()) {
            <a routerLink="/app/users" routerLinkActive="active">Usuarios</a>
          }
          @if (showApps()) {
            <a routerLink="/app/groups" routerLinkActive="active">Grupos</a>
          }
          @if (showUsers()) {
            <a routerLink="/app/access" routerLinkActive="active">Accesos</a>
            <a routerLink="/app/audit" routerLinkActive="active">Auditoría</a>
            <a routerLink="/app/notifications" routerLinkActive="active">Notificaciones</a>
          }
          @if (showSecurity()) {
            <a routerLink="/app/security" routerLinkActive="active">Seguridad</a>
            <a routerLink="/app/identity-providers" routerLinkActive="active">Proveedores</a>
          }
          <a routerLink="/app/self" routerLinkActive="active">Mi perfil</a>
        </nav>
        <div class="userbox">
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
        color: var(--text);
        border-right: 1px solid var(--surface-2);
        padding: 24px;
        display: flex;
        flex-direction: column;
        gap: 16px;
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
      aside nav {
        display: flex;
        flex-direction: column;
        gap: 10px;
        flex: 1 1 auto;
        min-height: 0;
        overflow-y: auto;
        padding-right: 4px;
      }
      aside nav a {
        color: var(--text);
        text-decoration: none;
        padding: 10px 12px;
        border-radius: var(--radius);
        transition:
          background 120ms ease,
          color 120ms ease;
      }
      aside nav a.active {
        box-shadow: inset 2px 0 0 var(--accent);
      }
      aside nav a.active,
      aside nav a:hover {
        background: var(--surface-2);
        color: #ffffff;
      }
      .logout {
        margin-top: 12px;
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
        padding-top: 10px;
        border-top: 1px solid var(--border);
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

  readonly showApps = computed(() => this.perms.isAdmin() || this.perms.isSuperadmin());
  readonly showUsers = computed(() => this.perms.isSuperadmin());
  readonly showSecurity = computed(() => this.perms.isSuperadmin());

  logout(): void {
    void this.auth.logout();
  }
}
