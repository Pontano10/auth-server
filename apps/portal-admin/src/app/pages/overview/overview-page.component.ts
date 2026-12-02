import { DecimalPipe } from '@angular/common';
import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import {
  ActivityAttention,
  ActivityRange,
  ActivityResponse,
  ActivityTotals,
  AdminApiService,
  AuditEntry,
} from '../../services/admin-api.service';
import { actionLabel, auditTargetLink } from '../audit/audit-target';
import { UserRefComponent } from '../shared/user-ref.component';
import { AppDatePipe } from '../../core/app-date.pipe';

export const ATTENTION_TEXT: Record<ActivityAttention['code'], string> = {
  OUTBOX_DEAD: 'eventos de la cola sin entregar (agotaron los reintentos)',
  ACCOUNTS_LOCKED: 'cuentas bloqueadas ahora mismo por intentos fallidos',
  KEYS_RETIRABLE: 'claves de firma antiguas que ya se pueden retirar',
};

export const RANGE_LABEL: Record<ActivityRange, string> = {
  '24h': 'últimas 24 horas',
  '7d': 'últimos 7 días',
  '30d': 'últimos 30 días',
};

interface Kpi {
  label: string;
  value: number;
  previous: number | null;
  /** True when a rise is bad news (failures, lockouts, reuse). */
  badWhenUp: boolean;
}

@Component({
  standalone: true,
  selector: 'app-overview-page',
  imports: [AppDatePipe, DecimalPipe, RouterLink, UserRefComponent],
  template: `
    <section class="page">
      <header class="page-head">
        <p class="eyebrow">Panel</p>
        <h1>Actividad del sistema</h1>
        <p>Datos reales del servidor: {{ rangeLabel() }} frente al periodo anterior.</p>
      </header>

      <div class="range" role="group" aria-label="Periodo">
        @for (r of ranges; track r) {
          <button
            type="button"
            class="chip"
            [class.on]="range() === r"
            [attr.aria-pressed]="range() === r"
            (click)="select(r)"
          >
            {{ r === '24h' ? '24 horas' : r === '7d' ? '7 días' : '30 días' }}
          </button>
        }
      </div>

      @if (error()) {
        <p class="muted" role="alert">
          No se pudo leer la actividad (solo la ve un superadministrador).
        </p>
      }

      @if (data(); as d) {
        @if (d.attention.length) {
          <div class="card-surface attention" aria-label="Requiere atención">
            <h3>Requiere atención</h3>
            <ul>
              @for (a of d.attention; track a.code) {
                <li>
                  <span
                    class="badge"
                    [class.danger]="a.severity === 'danger'"
                    [class.warn]="a.severity !== 'danger'"
                    >{{ a.count | number }}</span
                  >
                  <a class="entity" [routerLink]="a.link">{{ attentionText(a.code) }}</a>
                </li>
              }
            </ul>
          </div>
        }

        <div class="stat-grid">
          @for (k of kpis(); track k.label) {
            <div class="stat">
              <p class="label">{{ k.label }}</p>
              <p class="value">{{ k.value | number }}</p>
              @if (delta(k); as t) {
                <p class="delta" [class.bad]="t.bad" [class.good]="t.good">{{ t.text }}</p>
              }
            </div>
          }
        </div>

        <div class="card-surface">
          <h3>Inicios de sesión {{ d.bucket === 'hour' ? 'por hora' : 'por día' }}</h3>
          <svg
            class="bars"
            [attr.viewBox]="'0 0 ' + d.series.length * 12 + ' 80'"
            preserveAspectRatio="none"
            role="img"
            [attr.aria-label]="summary()"
          >
            @for (b of d.series; track b.start; let i = $index) {
              <rect
                class="ok"
                [attr.x]="i * 12 + 2"
                [attr.y]="80 - (b.loginsOk / maxBucket()) * 76"
                width="8"
                [attr.height]="(b.loginsOk / maxBucket()) * 76"
              >
                <title>
                  {{ b.start | appDate: 'dd/MM HH:mm' }}: {{ b.loginsOk }} correctos,
                  {{ b.failures }} fallidos
                </title>
              </rect>
              @if (b.failures > 0) {
                <rect
                  class="fail"
                  [attr.x]="i * 12 + 2"
                  [attr.y]="80 - (b.failures / maxBucket()) * 76"
                  width="8"
                  [attr.height]="(b.failures / maxBucket()) * 76"
                />
              }
            }
          </svg>
          <p class="muted axis">
            <span>{{ d.from | appDate: 'dd/MM HH:mm' }}</span><span>{{
              d.to | appDate: 'dd/MM HH:mm'
            }}</span>
          </p>
          <p class="muted legend">
            <span class="dot ok"></span> correctos <span class="dot fail"></span> fallidos ·
            {{ summary() }}
          </p>
        </div>
      } @else if (!error()) {
        <p class="muted" aria-busy="true">Cargando actividad…</p>
      }

      <div class="card-surface">
        <div class="row-space">
          <h3>Últimos cambios</h3>
          <a class="entity" routerLink="/app/audit">Ver toda la auditoría</a>
        </div>
        @if (auditError()) {
          <p class="muted">No se pudo leer la auditoría.</p>
        }
        <table class="data-table">
          <tbody>
            @for (e of recent(); track e.id) {
              <tr>
                <td class="nowrap">{{ e.createdAt | appDate: 'dd/MM HH:mm' }}</td>
                <td><app-user-ref [id]="e.actor" fallback="Sistema" /></td>
                <td>{{ label(e.action) }}</td>
                <td>
                  @if (target(e); as t) {
                    <a class="entity" [routerLink]="t.link" [queryParams]="t.query ?? {}">
                      @if (e.targetType === 'USER') {
                        <app-user-ref [id]="e.targetId" />
                      } @else {
                        {{ e.targetId || e.targetType }}
                      }
                    </a>
                  } @else {
                    <span class="muted">{{ e.targetId || '—' }}</span>
                  }
                </td>
              </tr>
            } @empty {
              <tr>
                <td class="muted">Sin cambios en las últimas 24 horas.</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
      }
      h3 {
        margin: 0 0 12px;
        display: flex;
        gap: 8px;
        align-items: center;
      }
      .bars {
        width: 100%;
        height: 120px;
        display: block;
      }
      .bars rect.ok {
        fill: var(--accent);
      }
      .bars rect.fail {
        fill: var(--danger);
      }
      .range {
        display: flex;
        gap: 8px;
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
        color: #fff;
        border-color: var(--accent);
      }
      .attention ul {
        list-style: none;
        margin: 0;
        padding: 0;
        display: grid;
        gap: 8px;
      }
      .delta {
        margin: 2px 0 0;
        font-size: 0.75rem;
        color: var(--muted);
      }
      .delta.bad {
        color: var(--danger);
      }
      .delta.good {
        color: var(--ok);
      }
      .legend {
        font-size: 0.75rem;
      }
      .dot {
        display: inline-block;
        width: 8px;
        height: 8px;
        border-radius: 50%;
        margin: 0 4px 0 8px;
      }
      .dot.ok {
        background: var(--accent);
      }
      .dot.fail {
        background: var(--danger);
      }
      .axis {
        display: flex;
        justify-content: space-between;
        font-size: 0.75rem;
        margin-top: 4px;
      }
      .row-space {
        display: flex;
        justify-content: space-between;
        align-items: baseline;
      }
      .nowrap {
        white-space: nowrap;
      }
    `,
  ],
})
export class OverviewPageComponent {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);
  readonly ranges: ActivityRange[] = ['24h', '7d', '30d'];
  readonly range = signal<ActivityRange>('24h');
  readonly data = signal<ActivityResponse | null>(null);
  readonly error = signal(false);
  readonly rangeLabel = computed(() => RANGE_LABEL[this.range()]);
  readonly maxBucket = computed(() =>
    Math.max(1, ...(this.data()?.series ?? []).map((b) => Math.max(b.loginsOk, b.failures))),
  );
  readonly kpis = computed<Kpi[]>(() => {
    const d = this.data();
    if (!d) return [];
    const c: ActivityTotals = d.current;
    const p: ActivityTotals = d.previous;
    return [
      {
        label: 'Inicios de sesión correctos',
        value: c.loginsOk,
        previous: p.loginsOk,
        badWhenUp: false,
      },
      {
        label: 'Usuarios activos',
        value: c.activeUsers,
        previous: p.activeUsers,
        badWhenUp: false,
      },
      { label: 'Sesiones abiertas ahora', value: d.openSessions, previous: null, badWhenUp: false },
      {
        label: 'Contraseñas erróneas',
        value: c.passwordFailures,
        previous: p.passwordFailures,
        badWhenUp: true,
      },
      {
        label: 'Códigos MFA erróneos',
        value: c.mfaFailures,
        previous: p.mfaFailures,
        badWhenUp: true,
      },
      { label: 'Bloqueos de cuenta', value: c.lockouts, previous: p.lockouts, badWhenUp: true },
      {
        label: 'Tokens emitidos',
        value: c.tokensIssued,
        previous: p.tokensIssued,
        badWhenUp: false,
      },
      {
        label: 'Reutilización de refresh',
        value: c.refreshReuse,
        previous: p.refreshReuse,
        badWhenUp: true,
      },
    ];
  });
  /** Text alternative for the chart. */
  readonly summary = computed(() => {
    const d = this.data();
    if (!d) return '';
    const fails = d.series.reduce((a, b) => a + b.failures, 0);
    return `${d.current.loginsOk} inicios correctos y ${fails} fallidos en ${d.series.length} ${
      d.bucket === 'hour' ? 'horas' : 'días'
    }`;
  });
  readonly recent = signal<AuditEntry[]>([]);
  readonly auditError = signal(false);
  readonly label = actionLabel;
  readonly target = auditTargetLink;
  readonly attentionText = (code: ActivityAttention['code']): string => ATTENTION_TEXT[code];

  constructor() {
    this.load();
    const to = new Date();
    const from = new Date(to.getTime() - 24 * 3600 * 1000);
    this.api
      .audit(from.toISOString(), to.toISOString(), 8)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) => this.recent.set(rows),
        error: () => this.auditError.set(true),
      });
  }

  select(r: ActivityRange): void {
    if (r === this.range()) return;
    this.range.set(r);
    this.load();
  }

  delta(k: Kpi): { text: string; bad: boolean; good: boolean } | null {
    if (k.previous === null) return null;
    const diff = k.value - k.previous;
    if (diff === 0) return { text: 'Igual que el periodo anterior', bad: false, good: false };
    const up = diff > 0;
    return {
      text: `${up ? '+' : '−'}${Math.abs(diff)} frente al periodo anterior (${k.previous})`,
      bad: k.badWhenUp && up,
      good: k.badWhenUp && !up,
    };
  }

  private load(): void {
    this.error.set(false);
    this.data.set(null);
    this.api
      .activity(this.range())
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (d) => this.data.set(d),
        error: () => this.error.set(true),
      });
  }
}
