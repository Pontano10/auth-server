import { DatePipe, DecimalPipe } from '@angular/common';
import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { AdminApiService, AuditEntry } from '../../services/admin-api.service';
import { simulatedActivity } from '../../services/simulated-data';
import { actionLabel, auditTargetLink } from '../audit/audit-target';
import { SimulatedBannerComponent } from '../shared/simulated-banner.component';

@Component({
  standalone: true,
  selector: 'app-overview-page',
  imports: [DatePipe, DecimalPipe, RouterLink, SimulatedBannerComponent],
  template: `
    <section class="page">
      <header class="page-head">
        <p class="eyebrow">Panel</p>
        <h1>Actividad del sistema</h1>
        <p>Resumen de las últimas 24 horas y de los últimos cambios administrativos.</p>
      </header>

      <app-simulated-banner
        reason="El servidor ya mide inicios de sesión, tokens y bloqueos, pero solo los expone para Prometheus; falta un resumen que el portal pueda leer."
      />

      <div class="stat-grid">
        <div class="stat">
          <p class="label">Inicios de sesión correctos</p>
          <p class="value">{{ activity.loginsOk | number }}</p>
        </div>
        <div class="stat">
          <p class="label">Intentos fallidos</p>
          <p class="value">{{ activity.loginsFailed | number }}</p>
        </div>
        <div class="stat">
          <p class="label">Cuentas bloqueadas</p>
          <p class="value">{{ activity.loginsBlocked | number }}</p>
        </div>
        <div class="stat">
          <p class="label">Tokens emitidos</p>
          <p class="value">{{ activity.tokensIssued | number }}</p>
        </div>
        <div class="stat">
          <p class="label">Reutilización de refresh</p>
          <p class="value">{{ activity.refreshReuse | number }}</p>
        </div>
        <div class="stat">
          <p class="label">Rechazos por límite</p>
          <p class="value">{{ activity.rateLimited | number }}</p>
        </div>
      </div>

      <div class="card-surface">
        <h3>Inicios de sesión por hora <span class="badge sim">Simulado</span></h3>
        <svg
          class="bars"
          [attr.viewBox]="'0 0 ' + activity.hourly.length * 12 + ' 80'"
          preserveAspectRatio="none"
          role="img"
          aria-label="Inicios de sesión por hora en las últimas 24 horas (simulado)"
        >
          @for (v of activity.hourly; track $index) {
            <rect
              [attr.x]="$index * 12 + 2"
              [attr.y]="80 - (v / maxHourly()) * 76"
              width="8"
              [attr.height]="(v / maxHourly()) * 76"
            >
              <title>{{ v }} inicios</title>
            </rect>
          }
        </svg>
        <p class="muted axis"><span>hace 24 h</span><span>ahora</span></p>
      </div>

      <div class="card-surface">
        <div class="row-space">
          <h3>Últimos cambios <span class="badge ok">Datos reales</span></h3>
          <a class="entity" routerLink="/app/audit">Ver toda la auditoría</a>
        </div>
        @if (auditError()) {
          <p class="muted">No se pudo leer la auditoría.</p>
        }
        <table class="data-table">
          <tbody>
            @for (e of recent(); track e.id) {
              <tr>
                <td class="nowrap">{{ e.createdAt | date: 'dd/MM HH:mm' }}</td>
                <td>{{ e.actor || 'Sistema' }}</td>
                <td>{{ label(e.action) }}</td>
                <td>
                  @if (target(e); as t) {
                    <a class="entity" [routerLink]="t.link" [queryParams]="t.query ?? {}">{{
                      e.targetId || e.targetType
                    }}</a>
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
      .bars rect {
        fill: var(--accent);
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
  readonly activity = simulatedActivity();
  readonly maxHourly = computed(() => Math.max(1, ...this.activity.hourly));
  readonly recent = signal<AuditEntry[]>([]);
  readonly auditError = signal(false);
  readonly label = actionLabel;
  readonly target = auditTargetLink;

  constructor() {
    const to = new Date();
    const from = new Date(to.getTime() - 24 * 3600 * 1000);
    this.api
      .audit(from.toISOString(), to.toISOString(), 8)
      .pipe(takeUntilDestroyed(inject(DestroyRef)))
      .subscribe({
        next: (rows) => this.recent.set(rows),
        error: () => this.auditError.set(true),
      });
  }
}
