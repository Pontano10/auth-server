import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable, Subject, catchError, forkJoin, map, of, switchMap } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { AsvsInput, AsvsScope, asvsInput, controlId, evaluateAsvs } from './asvs-controls';

const SCOPE_TEXT: Record<AsvsScope, string> = {
  global: 'los ajustes globales guardados',
  app: 'los ajustes que realmente se aplican a esta aplicación',
  client: 'los ajustes que realmente se aplican a este cliente',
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
    <section class="stack" [attr.aria-busy]="loading()">
      <div class="card-surface section-box">
        <div class="row space">
          <div>
            <h3>Nivel ASVS según los ajustes</h3>
            <p class="muted">
              Se calcula con {{ scopeText() }}. De los 345 requisitos de ASVS 5.0.0, aquí se miden
              los {{ total() || '' }} que dependen de un ajuste. Es una estimación, no una
              certificación.
            </p>
          </div>
          <div class="row gap">
            <span class="level-badge" aria-hidden="true">{{ badge() }}</span>
            <span class="sr-only" role="status">{{ statusLabel() }}</span>
            <button
              #recalc
              class="btn secondary"
              type="button"
              (click)="load(recalc)"
              [disabled]="loading()"
            >
              {{ loading() ? 'Calculando…' : 'Recalcular' }}
            </button>
          </div>
        </div>
        @if (error()) {
          <p class="muted" role="alert">
            No se pudo calcular el nivel ({{ error() }}). Pulsa «Recalcular»; si sigue fallando,
            comprueba que tu sesión sigue abierta.
          </p>
        }
        @if (result(); as r) {
          @if (r.missing.length) {
            <div class="improvements">
              <strong>Para subir al Nivel {{ r.level + 1 }} hace falta:</strong>
              <ul>
                @for (m of r.missing; track m.rule.id) {
                  <li>
                    {{ m.rule.setting }}: {{ m.rule.target }} (ahora {{ m.actual }}).
                    @if (m.rule.why) {
                      <br /><span class="muted small">Por qué: {{ m.rule.why }}</span>
                    }
                  </li>
                }
              </ul>
            </div>
          } @else if (r.level === 3) {
            <p class="muted">Cumple todos los requisitos que dependen de un ajuste.</p>
          }
          @if (input()?.person === false) {
            <p class="muted small">
              Es un cliente de máquina: nadie inicia sesión con él, así que solo se miden sus
              controles de OAuth.
            </p>
          } @else {
            <p class="muted small">
              Se mide a una persona sin rol de administración. Las exigencias de MFA por rol solo
              endurecen y no cambian este nivel.
            </p>
          }
          @if (scope === 'app') {
            <p class="muted small">
              Son los valores de la aplicación. Cada cliente puede cambiarlos (por ejemplo, quitar
              el MFA obligatorio) y se mide aparte, en su pestaña de seguridad.
            </p>
          } @else if (scope === 'global') {
            <p class="muted small">
              Son los valores por defecto. Aplicaciones y clientes pueden cambiarlos y se miden
              aparte.
            </p>
          }
        }
      </div>
      @if (result(); as r) {
        <details class="card-surface section-box" [open]="scope === 'global'">
          <summary>Detalle por requisito ({{ r.rows.length }})</summary>
          <div
            class="table-wrap"
            tabindex="0"
            role="region"
            aria-label="Detalle de requisitos ASVS"
          >
            <table class="table">
              <caption class="sr-only">
                Requisitos de ASVS 5.0.0 medidos con un ajuste, su valor actual y si se cumplen
              </caption>
              <thead>
                <tr>
                  <th scope="col">Requisito</th>
                  <th scope="col">Nivel</th>
                  <th scope="col" class="hide-narrow">Ajuste</th>
                  <th scope="col">Se pide</th>
                  <th scope="col">Valor actual</th>
                  <th scope="col">Estado</th>
                </tr>
              </thead>
              <tbody>
                @for (row of r.rows; track row.rule.id) {
                  <tr>
                    <td>
                      {{ row.rule.title }}<br /><small class="muted"
                        >ASVS {{ idOf(row.rule) }}</small
                      >
                      @if (row.rule.why) {
                        <br /><small class="muted">{{ row.rule.why }}</small>
                      }
                    </td>
                    <td>Nivel {{ row.rule.level }}</td>
                    <td class="hide-narrow">{{ row.rule.setting }}</td>
                    <td>{{ row.rule.target }}</td>
                    <td>{{ row.actual }}</td>
                    <td [class.ok]="row.met" [class.bad]="!row.met">
                      {{ row.met ? 'Cumple' : 'No cumple' }}
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
          <p class="muted small">
            Los requisitos que no dependen de un ajuste se revisan en la matriz del programa de
            seguridad.
          </p>
        </details>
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
      .table-wrap {
        overflow-x: auto;
      }
      summary {
        cursor: pointer;
        font-weight: 600;
      }
      .sr-only {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip: rect(0 0 0 0);
        white-space: nowrap;
      }
      @media (max-width: 640px) {
        .hide-narrow {
          display: none;
        }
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
  readonly badge = computed(() => {
    const r = this.result();
    if (this.loading() && !r) return 'Calculando…';
    if (!r) return '—';
    return r.level === 0 ? 'Por debajo de L1 (estimado)' : `L${r.level} estimado`;
  });
  readonly statusLabel = computed(() => {
    const r = this.result();
    if (this.loading()) return 'Calculando el nivel ASVS';
    if (!r) return 'Nivel ASVS sin calcular';
    return r.level === 0
      ? 'Nivel ASVS estimado según los ajustes: por debajo del nivel 1'
      : `Nivel ASVS estimado según los ajustes: nivel ${r.level}`;
  });
  readonly idOf = controlId;

  private readonly requests = new Subject<{ scope: AsvsScope; key: string; focus?: HTMLElement }>();

  constructor() {
    this.requests
      .pipe(
        switchMap(({ scope, key, focus }) =>
          this.sources(scope, key).pipe(
            map((input) => ({ input, error: null as string | null, focus })),
            catchError((err) => of({ input: null, error: humanizeError(err), focus })),
          ),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(({ input, error, focus }) => {
        this.input.set(input);
        this.error.set(error);
        this.loading.set(false);
        // After change detection re-enables the button.
        if (focus) setTimeout(() => focus.focus());
      });
  }

  ngOnChanges(): void {
    // A different app or client must never show the previous one's level.
    this.input.set(null);
    this.load();
  }

  load(focus?: HTMLElement): void {
    if (this.scope !== 'global' && !this.key) return;
    this.scopeText.set(SCOPE_TEXT[this.scope]);
    this.loading.set(true);
    this.error.set(null);
    this.requests.next({ scope: this.scope, key: this.key, focus });
  }

  private sources(scope: AsvsScope, key: string): Observable<AsvsInput> {
    const code = scope === 'global' ? undefined : key;
    const common = {
      global: this.api.getGlobalSecurityPolicy(),
      session: this.api.getSessionSecurity(scope, key),
      mfa: this.api.getMfaPolicy(scope, code),
      loginMethods: this.api.getLoginMethods(scope, code),
    };
    if (scope === 'global') {
      return forkJoin(common).pipe(map((s) => asvsInput('global', s)));
    }
    if (scope === 'app') {
      const effective = this.api.getAppSecurityPolicy(key).pipe(map((v) => v.effective));
      return forkJoin({ ...common, effective, appCode: of(key) }).pipe(
        map((s) => asvsInput('app', s)),
      );
    }
    return forkJoin({
      ...common,
      effective: this.api.getClientSecurityPolicy(key).pipe(map((v) => v.effective)),
      client: this.api.getClient(key),
      dpop: this.api.getClientDpop(key),
      par: this.api.getClientPar(key),
    }).pipe(map((s) => asvsInput('client', s)));
  }
}
