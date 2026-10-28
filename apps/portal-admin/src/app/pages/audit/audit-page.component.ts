import { DatePipe } from '@angular/common';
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

type Period = '1' | '7' | '30';

@Component({
  standalone: true,
  selector: 'app-audit-page',
  imports: [DatePipe, RouterLink, UserRefComponent, MultiSelectComponent],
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
          <span class="muted">Periodo</span>
          <select
            class="select"
            aria-label="Periodo"
            [value]="period()"
            (change)="setPeriod($any($event.target).value)"
          >
            <option value="1">Últimas 24 horas</option>
            <option value="7">Últimos 7 días</option>
            <option value="30">Últimos 30 días</option>
          </select>
        </label>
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
        <button class="btn secondary" type="button" (click)="load()" [disabled]="busy()">
          Recargar
        </button>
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
          } @else {
            {{ filtered().length }} de {{ entries().length }} registros
            @if (entries().length >= limit) {
              · se muestran los {{ limit }} más recientes; acota el periodo para ver más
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
                  <td class="nowrap">{{ e.createdAt | date: 'dd/MM/yyyy HH:mm:ss' }}</td>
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
                @if (!busy()) {
                  <tr>
                    <td colspan="6" class="muted">No hay registros en este periodo.</td>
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
  readonly period = signal<Period>('7');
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

  constructor() {
    this.load();
  }

  setPeriod(value: Period): void {
    this.period.set(value);
    this.load();
  }

  load(): void {
    this.request?.unsubscribe();
    const to = new Date();
    const from = new Date(to.getTime() - Number(this.period()) * 24 * 3600 * 1000);
    this.busy.set(true);
    this.error.set(null);
    this.request = this.api
      .audit(from.toISOString(), to.toISOString(), this.limit)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) => {
          this.entries.set(rows);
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
