import { Component, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import { MeService } from './me.service';

/**
 * Name of the person at the top right with a small panel: their profile and signing out. Two
 * actions reached with Tab, so it is a disclosure (button + panel), not an arrow-key menu.
 */
@Component({
  standalone: true,
  selector: 'app-user-menu',
  imports: [RouterLink],
  host: {
    '(document:click)': 'outside($event)',
    '(document:keydown.escape)': 'closeAndFocus()',
    '(focusout)': 'focusLeft($event)',
  },
  template: `
    <button
      #trigger
      type="button"
      class="trigger"
      aria-controls="user-menu-panel"
      [attr.aria-expanded]="open()"
      [attr.aria-label]="'Cuenta de ' + name()"
      (click)="open.set(!open())"
    >
      <span class="avatar" aria-hidden="true">
        @if (me.photo(); as src) {
          <img [src]="src" alt="" />
        } @else {
          {{ me.initials() }}
        }
      </span>
      <span class="name">{{ name() }}</span>
      <svg class="chevron" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6l6-6" /></svg>
    </button>
    @if (open()) {
      <div id="user-menu-panel" class="panel">
        <div class="who">
          <span class="avatar big" aria-hidden="true">
            @if (me.photo(); as src) {
              <img [src]="src" alt="" />
            } @else {
              {{ me.initials() }}
            }
          </span>
          <div class="who-text">
            <strong>{{ name() }}</strong>
            @if (auth.userId(); as id) {
              <span class="muted mono" [title]="id">{{ id }}</span>
            }
          </div>
        </div>
        <a class="item" routerLink="/app/self" (click)="open.set(false)">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 12a4 4 0 1 0 0-8a4 4 0 0 0 0 8M5 20v-1a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v1" />
          </svg>
          Mi perfil
        </a>
        <a
          class="item"
          routerLink="/app/self"
          [queryParams]="{ tab: 'sessions' }"
          (click)="open.set(false)"
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M4 5h16v11H4zM8 20h8M12 16v4" />
          </svg>
          Mis sesiones
        </a>
        <hr />
        <button class="item" type="button" (click)="logout()">
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l5-5l-5-5M15 12H3" />
          </svg>
          Cerrar sesión
        </button>
      </div>
    }
  `,
  styles: [
    `
      :host {
        position: relative;
        display: block;
      }
      .trigger {
        display: flex;
        align-items: center;
        gap: 8px;
        max-width: 240px;
        padding: 4px 8px 4px 4px;
        border: 1px solid transparent;
        border-radius: 999px;
        background: transparent;
        color: var(--text);
        font: inherit;
        cursor: pointer;
      }
      .trigger:hover,
      .trigger[aria-expanded='true'] {
        background: rgba(255, 255, 255, 0.08);
        border-color: var(--border);
      }
      .trigger:focus-visible {
        outline: 2px solid #ffffff;
        outline-offset: 2px;
      }
      .avatar {
        display: grid;
        flex: none;
        place-items: center;
        width: 30px;
        height: 30px;
        border-radius: 50%;
        background: var(--accent-on-side, var(--accent));
        color: var(--side, #fff);
        font-size: 0.8rem;
        font-weight: 700;
        overflow: hidden;
      }
      .avatar img {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }
      .avatar.big {
        width: 40px;
        height: 40px;
        font-size: 1.1rem;
      }
      .name {
        min-width: 0;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
        font-weight: 600;
      }
      .chevron {
        flex: none;
        width: 16px;
        height: 16px;
        fill: none;
        stroke: currentColor;
        stroke-width: 2;
        stroke-linecap: round;
        stroke-linejoin: round;
        opacity: 0.8;
      }
      /* The panel uses the page colours, not the dark bar's. */
      .panel {
        --text: var(--panel-text);
        --muted: var(--panel-muted);
        --border: var(--panel-border);
        position: absolute;
        top: calc(100% + 8px);
        right: 0;
        z-index: 40;
        width: min(300px, calc(100vw - 32px));
        padding: 8px;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        background: var(--surface);
        color: var(--text);
        box-shadow: var(--shadow-lg);
      }
      .who {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 8px 8px 12px;
      }
      .who-text {
        display: grid;
        min-width: 0;
        gap: 2px;
      }
      .who-text strong,
      .who-text span {
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .who-text span {
        font-size: 0.75rem;
      }
      .item {
        display: flex;
        width: 100%;
        align-items: center;
        gap: 10px;
        padding: 9px 10px;
        border: 0;
        border-radius: var(--radius-sm);
        background: transparent;
        color: var(--text);
        font: inherit;
        text-align: left;
        text-decoration: none;
        cursor: pointer;
      }
      .item:hover {
        background: var(--surface-2);
      }
      .item:focus-visible {
        outline: 2px solid var(--accent);
        outline-offset: -2px;
      }
      .item svg {
        width: 18px;
        height: 18px;
        fill: none;
        stroke: currentColor;
        stroke-width: 1.7;
        stroke-linecap: round;
        stroke-linejoin: round;
      }
      hr {
        margin: 6px 0;
        border: 0;
        border-top: 1px solid var(--border);
      }
      @media (max-width: 640px) {
        .name,
        .chevron {
          display: none;
        }
        .trigger {
          padding: 2px;
        }
      }
    `,
  ],
})
export class UserMenuComponent {
  protected readonly auth = inject(AuthService);
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly trigger = viewChild<ElementRef<HTMLButtonElement>>('trigger');
  readonly open = signal(false);
  protected readonly me = inject(MeService);
  readonly name = computed(() => this.me.displayName());

  constructor() {
    this.me.load();
  }

  outside(event: Event): void {
    if (this.open() && !this.host.nativeElement.contains(event.target as Node))
      this.open.set(false);
  }

  /** Escape closes the panel and gives focus back to the button that opened it. */
  closeAndFocus(): void {
    if (!this.open()) return;
    this.open.set(false);
    this.trigger()?.nativeElement.focus();
  }

  /** Tabbing out of the panel closes it, so nothing stays open behind the focus. */
  focusLeft(event: FocusEvent): void {
    const next = event.relatedTarget as Node | null;
    if (next && !this.host.nativeElement.contains(next)) this.open.set(false);
  }

  logout(): void {
    this.open.set(false);
    void this.auth.logout();
  }
}
