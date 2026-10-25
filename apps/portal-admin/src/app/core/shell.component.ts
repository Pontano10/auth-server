import { Component, computed, inject } from '@angular/core';
import { RouterModule } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import { PORTAL_CONFIG } from '../auth/portal-config';
import { PermissionsService } from './permissions.service';

@Component({
  standalone: true,
  selector: 'app-shell',
  imports: [RouterModule],
  template: `
    <div class="shell">
      <aside class="sidebar">
        <div class="brand">
          <span class="dot"></span>
          <div>
            <p class="eyebrow">{{ config.brandName }}</p>
            <strong>Portal Admin</strong>
          </div>
        </div>
        <nav>
          @if (showApps()) {
            <a routerLink="/app/apps" routerLinkActive="active">Apps</a>
          }
          @if (showUsers()) {
            <a routerLink="/app/users" routerLinkActive="active">Usuarios</a>
          }
          @if (showSecurity()) {
            <a routerLink="/app/security" routerLinkActive="active">Seguridad</a>
          }
          <a routerLink="/app/self" routerLinkActive="active">Mi perfil</a>
        </nav>
        <div class="userbox">
          <p class="user-name">{{ auth.username() || 'Usuario' }}</p>
          @if (auth.userId()) {
            <p class="user-sub">{{ auth.userId() }}</p>
          }
        </div>
        <button class="logout" type="button" (click)="logout()">Cerrar sesion</button>
      </aside>
      <main class="content">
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
        --text: #e4e9ef;
        --muted: #9aa6b3;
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
      .dot {
        width: 10px;
        height: 10px;
        border-radius: 2px;
        background: var(--accent);
      }
      .eyebrow {
        margin: 0;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        font-size: 0.75rem;
        color: var(--muted);
      }
      nav {
        display: flex;
        flex-direction: column;
        gap: 10px;
        flex: 1 1 auto;
        min-height: 0;
        overflow-y: auto;
        padding-right: 4px;
      }
      nav a {
        color: var(--text);
        text-decoration: none;
        padding: 10px 12px;
        border-radius: var(--radius);
        transition:
          background 120ms ease,
          color 120ms ease;
      }
      nav a.active {
        box-shadow: inset 2px 0 0 var(--accent);
      }
      nav a.active,
      nav a:hover {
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
        nav {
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

  readonly showApps = computed(() => this.perms.isAdmin() || this.perms.isSuperadmin());
  readonly showUsers = computed(() => this.perms.isSuperadmin());
  readonly showSecurity = computed(() => this.perms.isSuperadmin());

  logout(): void {
    void this.auth.logout();
  }
}
