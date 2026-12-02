import { DecimalPipe } from '@angular/common';
import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { map } from 'rxjs';
import {
  ActivityRange,
  AdminApiService,
  FailedAttemptsResponse,
  LocksResponse,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { AppDatePipe } from '../../core/app-date.pipe';

export type AccessTab = 'bloqueos' | 'intentos';

export const REASON_LABELS: Record<string, string> = {
  BAD_PASSWORD: 'Contraseña incorrecta',
  LOCKED: 'Cuenta bloqueada',
  MFA_CODE_MISMATCH: 'Código MFA incorrecto',
  EXPIRED_PWD: 'Contraseña caducada',
  UNKNOWN: 'Sin motivo registrado',
};

export function reasonLabel(reason: string | null): string {
  return (reason && REASON_LABELS[reason]) || reason || REASON_LABELS['UNKNOWN'];
}

export function toAccessTab(value: string | null): AccessTab {
  return value === 'intentos' ? 'intentos' : 'bloqueos';
}

const PAGE_SIZE = 25;

@Component({
  standalone: true,
  selector: 'app-access-page',
  imports: [AppDatePipe, DecimalPipe, RouterLink],
  template: `
    <section class="page">
      <header class="page-head">
        <p class="eyebrow">Seguridad</p>
        <h1>Accesos y bloqueos</h1>
        <p>
          Quién está bloqueado ahora y qué intentos de entrada han fallado, para localizar abusos y
          desbloquear cuentas legítimas.
        </p>
      </header>

      <nav class="tabs" aria-label="Secciones de accesos">
        <button
          type="button"
          class="tab"
          [class.active]="tab() === 'bloqueos'"
          [attr.aria-current]="tab() === 'bloqueos' ? 'page' : null"
          (click)="selectTab('bloqueos')"
        >
          Bloqueos
          @if (locks(); as l) {
            <span class="badge" [class.warn]="count(l) > 0">{{ count(l) }}</span>
          }
        </button>
        <button
          type="button"
          class="tab"
          [class.active]="tab() === 'intentos'"
          [attr.aria-current]="tab() === 'intentos' ? 'page' : null"
          (click)="selectTab('intentos')"
        >
          Intentos fallidos
        </button>
      </nav>

      @if (error()) {
        <p class="alert" role="alert">{{ error() }}</p>
      }

      @if (tab() === 'bloqueos') {
        @if (locks(); as l) {
          <div class="card-surface panel">
            <div class="row-space">
              <h2>Cuentas bloqueadas</h2>
              <button
                class="btn secondary sm"
                type="button"
                (click)="loadLocks()"
                [disabled]="busy()"
              >
                Actualizar
              </button>
            </div>
            <p class="muted">
              Bloqueadas por un administrador: no pueden iniciar sesión hasta que se desbloqueen.
            </p>
            <div class="table-scroll">
              <table class="data-table">
                <thead>
                  <tr>
                    <th scope="col">Usuario</th>
                    <th scope="col">Correo</th>
                    <th scope="col"><span class="sr-only">Acciones</span></th>
                  </tr>
                </thead>
                <tbody>
                  @for (u of l.blockedUsers; track u.userId) {
                    <tr>
                      <td>
                        <a
                          class="entity strong"
                          [routerLink]="['/app/users']"
                          [queryParams]="{ user: u.userId }"
                          [title]="u.userId"
                          >{{ u.username }}</a
                        >
                      </td>
                      <td>{{ u.email || '—' }}</td>
                      <td class="end">
                        <button
                          class="btn secondary sm"
                          type="button"
                          (click)="unblock(u.userId)"
                          [disabled]="busy()"
                        >
                          Desbloquear
                        </button>
                      </td>
                    </tr>
                  } @empty {
                    <tr>
                      <td colspan="3" class="muted">
                        Ninguna cuenta bloqueada por un administrador.
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          </div>

          <div class="card-surface panel">
            <h2>Bloqueos temporales por aplicación</h2>
            <p class="muted">
              Se aplican solos tras demasiados intentos fallidos y caducan a la hora indicada.
            </p>
            <div class="table-scroll">
              <table class="data-table">
                <thead>
                  <tr>
                    <th scope="col">Usuario</th>
                    <th scope="col">Aplicación</th>
                    <th scope="col">Motivo</th>
                    <th scope="col">Intentos</th>
                    <th scope="col">Hasta</th>
                    <th scope="col"><span class="sr-only">Acciones</span></th>
                  </tr>
                </thead>
                <tbody>
                  @for (k of l.appLocks; track k.userId + k.appCode + k.kind) {
                    <tr>
                      <td>
                        <a
                          class="entity strong"
                          [routerLink]="['/app/users']"
                          [queryParams]="{ user: k.userId }"
                          [title]="k.userId"
                          >{{ k.username || k.userId }}</a
                        >
                      </td>
                      <td>
                        <a class="entity mono" [routerLink]="['/app/apps', k.appCode]">{{
                          k.appCode
                        }}</a>
                      </td>
                      <td>
                        <span class="badge danger">{{
                          k.kind === 'PASSWORD' ? 'Contraseña' : 'MFA'
                        }}</span>
                      </td>
                      <td>{{ k.attempts }}</td>
                      <td class="nowrap">{{ k.until | appDate: 'dd/MM/yyyy HH:mm' }}</td>
                      <td class="end">
                        <button
                          class="btn secondary sm"
                          type="button"
                          (click)="clear(k.userId)"
                          [disabled]="busy()"
                        >
                          Levantar bloqueos
                        </button>
                      </td>
                    </tr>
                  } @empty {
                    <tr>
                      <td colspan="6" class="muted">Ningún bloqueo temporal en vigor.</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          </div>
        } @else if (!error()) {
          <p class="muted" aria-busy="true">Cargando bloqueos…</p>
        }
      } @else {
        <div class="range" role="group" aria-label="Periodo">
          @for (r of ranges; track r) {
            <button
              type="button"
              class="chip"
              [class.on]="range() === r"
              [attr.aria-pressed]="range() === r"
              (click)="selectRange(r)"
            >
              {{ r === '24h' ? '24 horas' : r === '7d' ? '7 días' : '30 días' }}
            </button>
          }
        </div>
        @if (failed(); as f) {
          <div class="stat-grid">
            <div class="stat">
              <p class="label">Intentos fallidos</p>
              <p class="value">{{ f.total | number }}</p>
            </div>
            @for (r of f.byReason; track r.reason) {
              <div class="stat">
                <p class="label">{{ reasonLabel(r.reason) }}</p>
                <p class="value">{{ r.count | number }}</p>
              </div>
            }
          </div>
          <div class="card-surface panel">
            <div class="table-scroll">
              <table class="data-table">
                <thead>
                  <tr>
                    <th scope="col">Cuándo</th>
                    <th scope="col">Usuario</th>
                    <th scope="col">Cliente</th>
                    <th scope="col">Paso</th>
                    <th scope="col">Motivo</th>
                  </tr>
                </thead>
                <tbody>
                  @for (e of f.items; track $index) {
                    <tr>
                      <td class="nowrap">{{ e.at | appDate: 'dd/MM/yyyy HH:mm:ss' }}</td>
                      <td>
                        @if (e.userId) {
                          <a
                            class="entity strong"
                            [routerLink]="['/app/users']"
                            [queryParams]="{ user: e.userId }"
                            [title]="e.userId"
                            >{{ e.username || e.userId }}</a
                          >
                        } @else {
                          <span class="muted">Usuario desconocido</span>
                        }
                      </td>
                      <td class="mono">{{ e.clientId || '—' }}</td>
                      <td>{{ e.kind === 'PASSWORD' ? 'Contraseña' : 'MFA' }}</td>
                      <td>
                        <span class="badge warn">{{ reasonLabel(e.reason) }}</span>
                      </td>
                    </tr>
                  } @empty {
                    <tr>
                      <td colspan="5" class="muted">Sin intentos fallidos en este periodo.</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
            <nav class="pager" aria-label="Páginas de intentos">
              <button
                class="btn secondary sm"
                type="button"
                (click)="goPage(-1)"
                [disabled]="busy() || f.page === 0"
              >
                Anterior
              </button>
              <span class="muted">Página {{ f.page + 1 }} · {{ f.total | number }} intentos</span>
              <button
                class="btn secondary sm"
                type="button"
                (click)="goPage(1)"
                [disabled]="busy() || (f.page + 1) * f.size >= f.total"
              >
                Siguiente
              </button>
            </nav>
          </div>
        } @else if (!error()) {
          <p class="muted" aria-busy="true">Cargando intentos…</p>
        }
      }
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
      }
      h2 {
        margin: 0 0 6px;
        font-size: 1.05rem;
      }
      .panel {
        padding: 18px;
        margin-bottom: 16px;
      }
      .row-space {
        display: flex;
        justify-content: space-between;
        align-items: baseline;
      }
      .tabs {
        display: flex;
        gap: 4px;
        border-bottom: 1px solid var(--border);
        margin-bottom: 16px;
      }
      .tab {
        background: none;
        border: 0;
        border-bottom: 3px solid transparent;
        padding: 10px 16px;
        color: var(--muted);
        cursor: pointer;
        font: inherit;
      }
      .tab:hover {
        color: var(--text);
        background: none;
      }
      .tab.active {
        color: var(--accent);
        border-bottom-color: var(--accent);
        font-weight: 600;
      }
      .badge {
        margin-left: 6px;
      }
      .alert {
        padding: 8px 12px;
        border-radius: var(--radius);
        background: var(--danger-soft);
        color: var(--danger);
      }
      .range {
        display: flex;
        gap: 8px;
        margin-bottom: 14px;
      }
      .chip {
        border: 1px solid var(--border);
        background: var(--surface);
        color: inherit;
        border-radius: 999px;
        padding: 4px 14px;
        cursor: pointer;
      }
      .chip.on {
        background: var(--accent);
        color: var(--accent-fg);
        border-color: var(--accent);
      }
      .stat-grid {
        margin-bottom: 16px;
      }
      .strong {
        font-weight: 600;
      }
      .nowrap {
        white-space: nowrap;
      }
      .end {
        text-align: right;
      }
      .pager {
        display: flex;
        align-items: center;
        gap: 12px;
        margin-top: 12px;
      }
      .sr-only {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip: rect(0 0 0 0);
      }
    `,
  ],
})
export class AccessPageComponent {
  private readonly api = inject(AdminApiService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  private readonly destroyRef = inject(DestroyRef);

  readonly ranges: ActivityRange[] = ['24h', '7d', '30d'];
  readonly range = signal<ActivityRange>('24h');
  readonly page = signal(0);
  readonly locks = signal<LocksResponse | null>(null);
  readonly failed = signal<FailedAttemptsResponse | null>(null);
  readonly error = signal<string | null>(null);
  readonly busy = signal(false);
  readonly reasonLabel = reasonLabel;
  readonly tab = toSignal(
    this.route.queryParamMap.pipe(map((params) => toAccessTab(params.get('tab')))),
    { initialValue: 'bloqueos' as AccessTab },
  );
  readonly count = (l: LocksResponse): number => l.blockedUsers.length + l.appLocks.length;
  readonly hasData = computed(() => this.locks() !== null || this.failed() !== null);

  constructor() {
    this.loadLocks();
    this.loadFailed();
  }

  selectTab(tab: AccessTab): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { tab: tab === 'bloqueos' ? null : tab },
      queryParamsHandling: 'merge',
    });
  }

  selectRange(range: ActivityRange): void {
    if (range === this.range()) return;
    this.range.set(range);
    this.page.set(0);
    this.loadFailed();
  }

  goPage(delta: number): void {
    this.page.update((p) => Math.max(0, p + delta));
    this.loadFailed();
  }

  loadLocks(): void {
    this.busy.set(true);
    this.api
      .locks()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (l) => {
          this.locks.set(l);
          this.busy.set(false);
        },
        error: (err) => this.fail(err),
      });
  }

  loadFailed(): void {
    this.busy.set(true);
    this.api
      .failedLogins(this.range(), this.page(), PAGE_SIZE)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (f) => {
          this.failed.set(f);
          this.busy.set(false);
        },
        error: (err) => this.fail(err),
      });
  }

  unblock(userId: string): void {
    if (this.busy() || !confirm('¿Desbloquear esta cuenta?')) return;
    this.act(this.api.unblockUserGlobal(userId));
  }

  clear(userId: string): void {
    if (
      this.busy() ||
      !confirm('¿Levantar los bloqueos temporales de este usuario en todas las aplicaciones?')
    )
      return;
    this.act(this.api.clearLocks(userId));
  }

  private act(request: ReturnType<AdminApiService['clearLocks']>): void {
    this.busy.set(true);
    this.error.set(null);
    request.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: () => this.loadLocks(),
      error: (err) => this.fail(err),
    });
  }

  private fail(err: unknown): void {
    this.error.set(humanizeError(err));
    this.busy.set(false);
  }
}
