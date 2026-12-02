import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { Subscription } from 'rxjs';
import { AdminApiService, AuditEntry } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import {
  actionLabel,
  auditCategory,
  auditDetail,
  auditHasObject,
  auditTargetLink,
} from './audit-target';
import { MultiOption, MultiSelectComponent } from '../shared/multi-select.component';
import { UserNamesService } from '../../services/user-names.service';
import { UserRefComponent } from '../shared/user-ref.component';
import { AppDatePipe } from '../../core/app-date.pipe';

export type RangeMode = 'relative' | 'absolute';
export type RangeUnit = 'minutes' | 'hours' | 'days' | 'weeks';
const UNIT_MS: Record<RangeUnit, number> = {
  minutes: 60_000,
  hours: 3_600_000,
  days: 86_400_000,
  weeks: 604_800_000,
};

/** Resolves the chosen range to ISO instants, or an error message in Spanish. */
export function resolveRange(
  mode: RangeMode,
  amount: number,
  unit: RangeUnit,
  fromLocal: string,
  toLocal: string,
  now: Date = new Date(),
): { from: string; to: string } | { error: string } {
  if (mode === 'relative') {
    if (!Number.isFinite(amount) || amount < 1) return { error: 'Indica una cantidad de 1 o más.' };
    return {
      from: new Date(now.getTime() - Math.floor(amount) * UNIT_MS[unit]).toISOString(),
      to: now.toISOString(),
    };
  }
  const from = new Date(fromLocal);
  const to = new Date(toLocal);
  if (!fromLocal || !toLocal || isNaN(from.getTime()) || isNaN(to.getTime()))
    return { error: 'Indica la fecha y hora de inicio y de fin.' };
  if (from >= to) return { error: 'La fecha de inicio debe ser anterior a la de fin.' };
  return { from: from.toISOString(), to: to.toISOString() };
}

@Component({
  standalone: true,
  selector: 'app-audit-page',
  imports: [AppDatePipe, RouterLink, UserRefComponent, MultiSelectComponent],
  template: `
    <section class="page">
      <header class="page-head">
        <p class="eyebrow">Auditoría</p>
        <h1>Registro de cambios</h1>
        <p>
          Quién hizo qué y cuándo. El registro no se puede modificar y cada consulta queda también
          registrada.
        </p>
      </header>

      <div class="card-surface toolbar">
        <label class="inline">
          <span class="muted">Rango</span>
          <select
            class="select"
            aria-label="Tipo de rango"
            [value]="mode()"
            (change)="mode.set($any($event.target).value)"
          >
            <option value="relative">Relativo</option>
            <option value="absolute">Absoluto</option>
          </select>
        </label>
        @if (mode() === 'relative') {
          <label class="inline">
            <span class="muted">Últimos</span>
            <input
              class="input amount"
              type="number"
              min="1"
              step="1"
              aria-label="Cantidad"
              [value]="amount()"
              (input)="amount.set($any($event.target).valueAsNumber)"
            />
            <select
              class="select"
              aria-label="Unidad"
              [value]="unit()"
              (change)="unit.set($any($event.target).value)"
            >
              <option value="minutes">minutos</option>
              <option value="hours">horas</option>
              <option value="days">días</option>
              <option value="weeks">semanas</option>
            </select>
          </label>
        } @else {
          <label class="inline">
            <span class="muted">Desde</span>
            <input
              class="input"
              type="datetime-local"
              aria-label="Desde"
              [value]="fromLocal()"
              (input)="fromLocal.set($any($event.target).value)"
            />
          </label>
          <label class="inline">
            <span class="muted">Hasta</span>
            <input
              class="input"
              type="datetime-local"
              aria-label="Hasta"
              [value]="toLocal()"
              (input)="toLocal.set($any($event.target).value)"
            />
          </label>
        }
        <button class="btn" type="button" (click)="load()" [disabled]="busy()">Buscar</button>
        <app-multi-select
          label="Tipo"
          [options]="categoryOptions()"
          [selected]="categories()"
          (changed)="categories.set($event)"
        />
        <app-multi-select
          label="Acción"
          [options]="actionOptions()"
          [selected]="actions()"
          (changed)="actions.set($event)"
        />
        <app-multi-select
          label="Quién"
          [options]="actorOptions()"
          [selected]="actors()"
          (changed)="actors.set($event)"
        />
        <app-multi-select
          label="Aplicación"
          [options]="appOptions()"
          [selected]="apps()"
          (changed)="apps.set($event)"
        />
        <input
          class="input grow"
          type="search"
          placeholder="Buscar en el texto"
          aria-label="Filtrar auditoría"
          [value]="text()"
          (input)="text.set($any($event.target).value)"
        />
        <button
          class="btn secondary"
          type="button"
          (click)="downloadCsv()"
          [disabled]="!filtered().length"
        >
          Descargar CSV
        </button>
      </div>

      @if (error()) {
        <p role="alert" class="card-surface">{{ error() }}</p>
      }

      <div class="card-surface">
        <p class="muted count" role="status">
          @if (busy()) {
            Cargando…
          } @else if (!searched()) {
            Elige el rango y pulsa «Buscar». Cada consulta queda registrada.
          } @else {
            {{ filtered().length }} de {{ entries().length }} registros
            @if (entries().length >= limit) {
              · se muestran los {{ limit }} más recientes; acota el rango para ver más
            }
          }
        </p>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Cuándo</th>
                <th scope="col">Quién</th>
                <th scope="col">Qué hizo</th>
                <th scope="col">Sobre</th>
                <th scope="col">App</th>
                <th scope="col">Detalle</th>
              </tr>
            </thead>
            <tbody>
              @for (e of filtered(); track e.id) {
                <tr>
                  <td class="nowrap">{{ e.createdAt | appDate: 'dd/MM/yyyy HH:mm:ss' }}</td>
                  <td><app-user-ref [id]="e.actor" fallback="Sistema" /></td>
                  <td>
                    <span [title]="e.action">{{ label(e.action) }}</span>
                  </td>
                  <td>
                    @if (hasObject(e)) {
                      @if (target(e); as t) {
                        <a class="entity" [routerLink]="t.link" [queryParams]="t.query ?? {}">
                          @if (e.targetType === 'USER') {
                            <app-user-ref [id]="e.targetId" />
                          } @else {
                            {{ e.targetId }}
                          }
                        </a>
                      } @else {
                        <span class="muted">
                          @if (e.targetType === 'USER') {
                            <app-user-ref [id]="e.targetId" />
                          } @else {
                            {{ e.targetId }}
                          }
                        </span>
                      }
                    } @else {
                      <span class="muted">—</span>
                    }
                  </td>
                  <td>
                    @if (e.appCode) {
                      <a class="entity" [routerLink]="['/app/apps', e.appCode]">{{ e.appCode }}</a>
                    } @else {
                      <span class="muted">—</span>
                    }
                  </td>
                  <td class="details" [title]="e.details || ''">{{ detail(e) }}</td>
                </tr>
              } @empty {
                @if (!busy() && searched()) {
                  <tr>
                    <td colspan="6" class="muted">No hay registros en este rango.</td>
                  </tr>
                }
              }
            </tbody>
          </table>
        </div>
      </div>
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
      }
      .inline {
        display: flex;
        align-items: center;
        gap: 8px;
      }
      .amount {
        width: 80px;
      }
      .grow {
        flex: 1 1 220px;
      }
      .count {
        margin-bottom: 8px;
      }
      .nowrap {
        white-space: nowrap;
      }
      .details {
        font-size: 0.9rem;
        color: var(--muted);
        max-width: 360px;
        overflow-wrap: anywhere;
      }
    `,
  ],
})
export class AuditPageComponent {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);
  private readonly names = inject(UserNamesService);
  private request?: Subscription;
  readonly limit = 1000;
  readonly mode = signal<RangeMode>('relative');
  readonly amount = signal(7);
  readonly unit = signal<RangeUnit>('days');
  readonly fromLocal = signal('');
  readonly toLocal = signal('');
  readonly searched = signal(false);
  readonly actions = signal<string[]>([]);
  readonly actors = signal<string[]>([]);
  readonly apps = signal<string[]>([]);
  readonly categories = signal<string[]>([]);
  readonly text = signal('');
  readonly entries = signal<AuditEntry[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly label = actionLabel;
  readonly target = auditTargetLink;
  readonly detail = auditDetail;
  readonly hasObject = auditHasObject;

  readonly categoryOptions = computed<MultiOption[]>(() =>
    [...new Set(this.entries().map(auditCategory))].sort().map((c) => ({ value: c, label: c })),
  );
  readonly actionOptions = computed<MultiOption[]>(() =>
    [...new Set(this.entries().map((e) => e.action))]
      .map((a) => ({ value: a, label: actionLabel(a) }))
      .sort((x, y) => x.label.localeCompare(y.label, 'es')),
  );
  readonly actorOptions = computed<MultiOption[]>(() =>
    [
      ...new Set(
        this.entries()
          .map((e) => e.actor)
          .filter((a): a is string => !!a),
      ),
    ]
      .map((a) => ({ value: a, label: this.names.name(a) ?? a }))
      .sort((x, y) => x.label.localeCompare(y.label, 'es')),
  );
  readonly appOptions = computed<MultiOption[]>(() =>
    [
      ...new Set(
        this.entries()
          .map((e) => e.appCode)
          .filter((a): a is string => !!a),
      ),
    ]
      .sort()
      .map((a) => ({ value: a, label: a })),
  );
  readonly filtered = computed(() => {
    const actions = this.actions();
    const actors = this.actors();
    const apps = this.apps();
    const categories = this.categories();
    const q = this.text().trim().toLowerCase();
    return this.entries().filter(
      (e) =>
        (!actions.length || actions.includes(e.action)) &&
        (!actors.length || (!!e.actor && actors.includes(e.actor))) &&
        (!apps.length || (!!e.appCode && apps.includes(e.appCode))) &&
        (!categories.length || categories.includes(auditCategory(e))) &&
        (!q ||
          [
            e.actor,
            e.actor ? this.names.name(e.actor) : null,
            e.targetId,
            e.appCode,
            e.details,
            auditDetail(e),
            e.requestId,
            actionLabel(e.action),
          ].some((v) => v?.toLowerCase().includes(q))),
    );
  });

  load(): void {
    const range = resolveRange(
      this.mode(),
      this.amount(),
      this.unit(),
      this.fromLocal(),
      this.toLocal(),
    );
    if ('error' in range) {
      this.error.set(range.error);
      return;
    }
    this.request?.unsubscribe();
    this.busy.set(true);
    this.error.set(null);
    this.request = this.api
      .audit(range.from, range.to, this.limit)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) => {
          this.entries.set(rows);
          this.searched.set(true);
          rows.forEach((e) => e.actor && this.names.ensure(e.actor));
          this.busy.set(false);
        },
        error: (err: unknown) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  downloadCsv(): void {
    const header = [
      'createdAt',
      'actor',
      'action',
      'targetType',
      'targetId',
      'appCode',
      'requestId',
      'details',
    ];
    // Quote every cell and neutralise leading formula characters for spreadsheet apps.
    const cell = (v: string | null) => {
      const text = (v ?? '').replace(/"/g, '""');
      return `"${/^[=+\-@]/.test(text) ? "'" + text : text}"`;
    };
    const rows = this.filtered().map((e) =>
      [e.createdAt, e.actor, e.action, e.targetType, e.targetId, e.appCode, e.requestId, e.details]
        .map(cell)
        .join(','),
    );
    const blob = new Blob([[header.join(','), ...rows].join('\n')], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `auditoria-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }
}
