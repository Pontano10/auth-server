import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { forkJoin } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { ASVS_RULES, AsvsInput, evaluateAsvs } from './asvs-controls';

/**
 * One-glance ASVS view: the level that results from the effective global settings, each mapped
 * control with its setting and value, and what blocks the next level. Estimate, not certification.
 */
@Component({
  standalone: true,
  selector: 'app-asvs-panel',
  template: `
    <section class="stack">
      <div class="card-surface section-box">
        <div class="row space">
          <div>
            <h3>Nivel ASVS según los ajustes</h3>
            <p class="muted">
              Se calcula con los ajustes globales guardados sobre {{ total }} controles de ASVS
              5.0.0 relacionados con un ajuste (de 345). No es una certificación.
            </p>
          </div>
          @if (result(); as r) {
            <span class="level-badge">{{
              r.level === 0 ? 'Por debajo de L1' : 'L' + r.level
            }}</span>
          }
        </div>
        @if (error()) {
          <p class="muted" role="alert">{{ error() }}</p>
        }
        @if (result(); as r) {
          @if (r.missing.length) {
            <div class="improvements">
              <strong>Para subir a {{ r.level === 0 ? 'L1' : 'L' + (r.level + 1) }}:</strong>
              <ul>
                @for (m of r.missing; track m.rule.id) {
                  <li>{{ m.rule.setting }}: {{ m.rule.target }} (ahora {{ m.actual }}).</li>
                }
              </ul>
            </div>
          } @else {
            <p class="muted">Cumple todos los controles relacionados con un ajuste.</p>
          }
        }
      </div>
      @if (result(); as r) {
        <div class="card-surface section-box">
          <table class="table">
            <thead>
              <tr>
                <th>Control</th>
                <th>Nivel</th>
                <th>Ajuste</th>
                <th>Requisito</th>
                <th>Valor actual</th>
                <th>Estado</th>
              </tr>
            </thead>
            <tbody>
              @for (row of r.rows; track row.rule.id) {
                <tr>
                  <td>
                    {{ row.rule.title }}<br /><small class="muted">{{ row.rule.id }}</small>
                  </td>
                  <td>L{{ row.rule.level }}</td>
                  <td>{{ row.rule.setting }}</td>
                  <td>{{ row.rule.target }}</td>
                  <td>{{ row.actual }}</td>
                  <td [class.ok]="row.met" [class.bad]="!row.met">
                    {{ row.met ? 'Cumple' : 'No cumple' }}
                  </td>
                </tr>
              }
            </tbody>
          </table>
          <p class="muted small">
            Los controles sin ajuste asociado (MFA, tokens, auditoría...) se añaden aquí según se
            relacionen con un ajuste y su evidencia.
          </p>
        </div>
      }
    </section>
  `,
  styles: [
    `
      .level-badge {
        padding: 2px 10px;
        border-radius: 999px;
        font-weight: 600;
        font-size: 13px;
        background: var(--surface-2);
      }
      .ok {
        color: var(--ok);
      }
      .bad {
        color: var(--danger);
      }
      .small {
        font-size: 12px;
      }
    `,
  ],
})
export class AsvsPanelComponent {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  readonly total = ASVS_RULES.length;
  readonly input = signal<AsvsInput | null>(null);
  readonly error = signal<string | null>(null);
  readonly result = computed(() => {
    const i = this.input();
    return i ? evaluateAsvs(i) : null;
  });

  constructor() {
    forkJoin({
      policy: this.api.getGlobalSecurityPolicy(),
      session: this.api.getSessionSecurity('global'),
    })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: ({ policy, session }) =>
          this.input.set({
            policy,
            sessionMaxSeconds: session.effectiveMaxSeconds,
            sessionIdleSeconds: session.effectiveIdleSeconds,
          }),
        error: (err) => this.error.set(humanizeError(err)),
      });
  }
}
