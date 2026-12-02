import {
  Component,
  DestroyRef,
  ElementRef,
  HostListener,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Router } from '@angular/router';
import { Subject, debounceTime, of, switchMap, catchError } from 'rxjs';
import {
  AdminApiService,
  AppResponse,
  GroupSummary,
  UserProfileResponse,
} from '../services/admin-api.service';
import { PermissionsService } from './permissions.service';

export interface PaletteItem {
  kind: 'Página' | 'Aplicación' | 'Grupo' | 'Usuario';
  label: string;
  detail?: string;
  link: string;
  query?: Record<string, string>;
}

/** Ctrl+K / Cmd+K quick jump to any page, application, group or user the admin can reach. */
@Component({
  standalone: true,
  selector: 'app-command-palette',
  template: `
    <button class="trigger" type="button" (click)="show()" aria-keyshortcuts="Control+K Meta+K">
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <path d="M11 18a7 7 0 1 0 0-14a7 7 0 0 0 0 14M20 20l-4-4" />
      </svg>
      <span class="trigger-text">Buscar aplicación, grupo, usuario o página…</span>
      <kbd aria-hidden="true">Ctrl K</kbd>
    </button>
    @if (open()) {
      <button
        class="backdrop"
        type="button"
        tabindex="-1"
        aria-label="Cerrar"
        (click)="close()"
      ></button>
      <div class="palette" role="dialog" aria-modal="true" aria-label="Búsqueda rápida">
        <input
          #search
          class="input"
          type="search"
          placeholder="Buscar aplicación, grupo, usuario o página"
          aria-label="Buscar aplicación, grupo, usuario o página"
          role="combobox"
          aria-expanded="true"
          aria-controls="palette-results"
          [attr.aria-activedescendant]="results().length ? 'palette-item-' + active() : null"
          [value]="query()"
          (input)="onInput($any($event.target).value)"
          (keydown)="onKey($event)"
        />
        <ul id="palette-results" role="listbox">
          @for (item of results(); track item.kind + item.link + item.label; let i = $index) {
            <li
              role="option"
              [id]="'palette-item-' + i"
              [attr.aria-selected]="i === active()"
              [class.active]="i === active()"
              (mousemove)="active.set(i)"
              tabindex="-1"
              (click)="go(item)"
              (keydown.enter)="go(item)"
            >
              <span class="kind">{{ item.kind }}</span>
              <span class="label">{{ item.label }}</span>
              @if (item.detail) {
                <span class="detail">{{ item.detail }}</span>
              }
            </li>
          } @empty {
            <li class="empty">Sin resultados</li>
          }
        </ul>
      </div>
    }
  `,
  styles: [
    `
      :host {
        display: block;
        min-width: 0;
      }
      .trigger {
        display: flex;
        width: 100%;
        min-height: 40px;
        align-items: center;
        gap: 10px;
        padding: 6px 12px;
        border: 1px solid var(--border);
        border-radius: 999px;
        background: rgba(255, 255, 255, 0.06);
        color: var(--muted);
        cursor: pointer;
        font: inherit;
      }
      .trigger:hover {
        color: var(--text);
        background: rgba(255, 255, 255, 0.1);
      }
      .trigger:focus-visible {
        outline: 2px solid #ffffff;
        outline-offset: 2px;
      }
      .trigger svg {
        flex: none;
        width: 18px;
        height: 18px;
        fill: none;
        stroke: currentColor;
        stroke-width: 1.8;
        stroke-linecap: round;
      }
      .trigger-text {
        flex: 1;
        min-width: 0;
        overflow: hidden;
        text-align: left;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      @media (max-width: 640px) {
        .trigger kbd {
          display: none;
        }
      }
      kbd {
        font-family: var(--mono);
        font-size: 0.7rem;
        border: 1px solid var(--border);
        border-radius: 3px;
        padding: 1px 4px;
      }
      .backdrop {
        position: fixed;
        inset: 0;
        background: rgba(10, 16, 24, 0.45);
        border: 0;
        padding: 0;
        z-index: 50;
      }
      .palette {
        /* Page colours, also when opened from the dark bar. */
        --text: var(--panel-text);
        --muted: var(--panel-muted);
        --border: var(--panel-border);
        position: fixed;
        top: 12vh;
        left: 50%;
        transform: translateX(-50%);
        width: min(560px, calc(100vw - 32px));
        background: var(--surface);
        color: var(--text);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        box-shadow: 0 16px 40px rgba(0, 0, 0, 0.25);
        z-index: 51;
        padding: 12px;
      }
      .palette .input {
        width: 100%;
        box-sizing: border-box;
      }
      ul {
        list-style: none;
        margin: 8px 0 0;
        padding: 0;
        max-height: 50vh;
        overflow-y: auto;
      }
      li {
        display: grid;
        grid-template-columns: 90px 1fr auto;
        gap: 8px;
        align-items: baseline;
        padding: 8px 10px;
        border-radius: var(--radius);
        cursor: pointer;
      }
      li.active {
        background: var(--surface-2);
        box-shadow: inset 2px 0 0 var(--accent);
      }
      li.empty {
        display: block;
        color: var(--muted);
        cursor: default;
      }
      .kind {
        font-size: 0.72rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--muted);
      }
      .detail {
        font-size: 0.8rem;
        color: var(--muted);
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
    `,
  ],
})
export class CommandPaletteComponent {
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);
  private readonly router = inject(Router);
  private readonly destroyRef = inject(DestroyRef);
  private readonly searchInput = viewChild<ElementRef<HTMLInputElement>>('search');
  private readonly userQueries = new Subject<string>();
  private appsLoaded = false;

  readonly open = signal(false);
  readonly query = signal('');
  readonly active = signal(0);
  readonly apps = signal<AppResponse[]>([]);
  readonly groups = signal<GroupSummary[]>([]);
  readonly users = signal<UserProfileResponse[]>([]);

  readonly pages = computed<PaletteItem[]>(() => {
    const admin = this.perms.isAdmin() || this.perms.isSuperadmin();
    const superadmin = this.perms.isSuperadmin();
    return [
      ...(admin ? [{ kind: 'Página' as const, label: 'Aplicaciones', link: '/app/apps' }] : []),
      ...(admin ? [{ kind: 'Página' as const, label: 'Grupos', link: '/app/groups' }] : []),
      ...(superadmin
        ? [
            { kind: 'Página' as const, label: 'Panel', link: '/app/overview' },
            { kind: 'Página' as const, label: 'Usuarios', link: '/app/users' },
            { kind: 'Página' as const, label: 'Accesos y bloqueos', link: '/app/access' },
            { kind: 'Página' as const, label: 'Auditoría', link: '/app/audit' },
            { kind: 'Página' as const, label: 'Notificaciones', link: '/app/notifications' },
            { kind: 'Página' as const, label: 'Seguridad global', link: '/app/security' },
          ]
        : []),
      { kind: 'Página' as const, label: 'Mi perfil', link: '/app/self' },
    ];
  });

  readonly results = computed<PaletteItem[]>(() => {
    const q = this.query().trim().toLowerCase();
    const matches = (...values: (string | null | undefined)[]) =>
      !q || values.some((v) => v?.toLowerCase().includes(q));
    const apps = this.apps()
      .filter((a) => matches(a.code, a.name))
      .map((a) => ({
        kind: 'Aplicación' as const,
        label: a.name,
        detail: a.code,
        link: `/app/apps/${a.code}`,
      }));
    const groups = this.groups()
      .filter((g) => matches(g.slug, g.name))
      .map((g) => ({
        kind: 'Grupo' as const,
        label: g.name,
        detail: g.slug,
        link: `/app/groups/${g.id}`,
      }));
    const users = this.users().map((u) => ({
      kind: 'Usuario' as const,
      label: u.username,
      detail: u.email || u.userId,
      link: '/app/users',
      query: { user: u.userId },
    }));
    return [...this.pages().filter((p) => matches(p.label)), ...apps, ...groups, ...users].slice(
      0,
      30,
    );
  });

  constructor() {
    this.userQueries
      .pipe(
        debounceTime(200),
        switchMap((q) =>
          q.length >= 2 && this.perms.isSuperadmin()
            ? this.api.listUsersPage(q, 0, 8).pipe(catchError(() => of({ items: [] })))
            : of({ items: [] as UserProfileResponse[] }),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe((res) => this.users.set(res.items));
  }

  @HostListener('document:keydown', ['$event'])
  onGlobalKey(event: KeyboardEvent): void {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (this.open()) this.close();
      else this.show();
    }
  }

  show(): void {
    this.open.set(true);
    this.query.set('');
    this.users.set([]);
    this.active.set(0);
    if (!this.appsLoaded && (this.perms.isAdmin() || this.perms.isSuperadmin())) {
      this.appsLoaded = true;
      this.api
        .listApps()
        .pipe(takeUntilDestroyed(this.destroyRef))
        .subscribe({ next: (apps) => this.apps.set(apps), error: () => (this.appsLoaded = false) });
      this.api
        .groups()
        .pipe(takeUntilDestroyed(this.destroyRef))
        .subscribe({ next: (groups) => this.groups.set(groups), error: () => this.groups.set([]) });
    }
    setTimeout(() => this.searchInput()?.nativeElement.focus());
  }

  close(): void {
    this.open.set(false);
  }

  onInput(value: string): void {
    this.query.set(value);
    this.active.set(0);
    this.userQueries.next(value.trim());
  }

  onKey(event: KeyboardEvent): void {
    const count = this.results().length;
    if (event.key === 'Escape') {
      event.preventDefault();
      this.close();
    } else if (event.key === 'ArrowDown' && count) {
      event.preventDefault();
      this.active.update((i) => (i + 1) % count);
    } else if (event.key === 'ArrowUp' && count) {
      event.preventDefault();
      this.active.update((i) => (i - 1 + count) % count);
    } else if (event.key === 'Enter') {
      const item = this.results()[this.active()];
      if (item) {
        event.preventDefault();
        this.go(item);
      }
    }
  }

  go(item: PaletteItem): void {
    this.close();
    void this.router.navigate([item.link], { queryParams: item.query ?? {} });
  }
}
