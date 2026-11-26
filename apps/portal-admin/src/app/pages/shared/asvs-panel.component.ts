import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable, forkJoin, map, of } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { AsvsInput, AsvsScope, asvsInput, evaluateAsvs } from './asvs-controls';

const SCOPE_TEXT: Record<AsvsScope, string> = {
  global: 'los ajustes globales guardados',
  app: 'los ajustes efectivos de esta aplicación (aplicación y global)',
  client: 'los ajustes efectivos de este cliente (cliente, aplicación y global)',
};

/**
 * One-glance ASVS view: the level that results from the effective settings of one scope
 * (global, application or client), each mapped control with its setting and value, and what
 * blocks the next level. Estimate, not certification.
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
              Se calcula con {{ scopeText() }} sobre {{ total() }} controles de ASVS 5.0.0
              relacionados con un ajuste (de 345). No es una certificación.
            </p>
          </div>
          <div class="row gap">
            @if (result(); as r) {
              <span class="level-badge" aria-live="polite">{{
                r.level === 0 ? 'Por debajo de L1' : 'L' + r.level
              }}</span>
            }
            <button class="btn secondary" type="button" (click)="load()" [disabled]="loading()">
              Recalcular
            </button>
          </div>
        </div>
        @if (error()) {
          <p class="muted" role="alert">{{ error() }}</p>
        }
        @if (loading() && !result()) {
          <p class="muted">Calculando…</p>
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
            @if (scope === 'client') {
              Los controles de OAuth dependen del cliente: solo se muestran los que aplican a sus
              tipos de concesión.
            } @else {
              Los controles de OAuth (PKCE, refresh token, autenticación del cliente) se evalúan en
              cada cliente.
            }
            Los controles sin ajuste asociado se revisan en la matriz del programa de seguridad.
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
export class AsvsPanelComponent implements OnChanges {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  /** Scope evaluated; `key` is the app code or the client id. */
  @Input() scope: AsvsScope = 'global';
  @Input() key = '';

  readonly input = signal<AsvsInput | null>(null);
  readonly error = signal<string | null>(null);
  readonly loading = signal(false);
  readonly scopeText = signal(SCOPE_TEXT.global);
  readonly result = computed(() => {
    const i = this.input();
    return i ? evaluateAsvs(i) : null;
  });
  readonly total = computed(() => this.result()?.rows.length ?? 0);

  ngOnChanges(): void {
    this.load();
  }

  load(): void {
    if (this.scope !== 'global' && !this.key) return;
    const scope = this.scope;
    this.scopeText.set(SCOPE_TEXT[scope]);
    this.loading.set(true);
    this.error.set(null);
    this.sources(scope, this.key)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (input) => {
          this.input.set(input);
          this.loading.set(false);
        },
        error: (err) => {
          this.input.set(null);
          this.error.set(humanizeError(err));
          this.loading.set(false);
        },
      });
  }

  private sources(scope: AsvsScope, key: string): Observable<AsvsInput> {
    const global = this.api.getGlobalSecurityPolicy();
    const session = this.api.getSessionSecurity(scope, key);
    if (scope === 'global') {
      return forkJoin({ global, session }).pipe(map((s) => asvsInput('global', s)));
    }
    const emailOverrides = this.api.emailLoginScopes();
    if (scope === 'app') {
      const effective = this.api.getAppSecurityPolicy(key).pipe(map((v) => v.effective));
      return forkJoin({ global, session, emailOverrides, effective, appCode: of(key) }).pipe(
        map((s) => asvsInput('app', s)),
      );
    }
    const effective = this.api.getClientSecurityPolicy(key).pipe(map((v) => v.effective));
    const client = this.api.getClient(key);
    return forkJoin({ global, session, emailOverrides, effective, client }).pipe(
      map((s) => asvsInput('client', s)),
    );
  }
}
