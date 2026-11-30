import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Observable } from 'rxjs';
import {
  AdminApiService,
  MfaFactorId,
  MfaPolicyImpact,
  MfaPolicySetting,
  MfaPolicyView,
  MfaScope,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { MFA_LEVEL_LABEL, MFA_METHOD_INFO, mfaSourceLabel } from './mfa-policy';
import { MfaImpactComponent, impactFromError, impactIsClear } from './mfa-impact.component';

/** A change waiting for the administrator after its preview: a setting, or «inherit everything». */
interface Pending {
  setting: MfaPolicySetting | null;
  impact: MfaPolicyImpact;
}

/** A tri-state choice in the form: inherit, yes or no. */
type Choice = 'inherit' | 'on' | 'off';

/**
 * The second-factor policy of one scope (global, application or client), in one place: whether
 * it is required, which methods count, the minimum level and how many factors in a row. Each value
 * inherits from the level above unless this scope sets it; the effective column says what applies.
 */
@Component({
  standalone: true,
  selector: 'app-mfa-policy-panel',
  imports: [FormsModule, MfaImpactComponent],
  template: `
    <section class="stack mfa-policy">
      <div class="card-surface section-box">
        <h3>Verificación en dos pasos (MFA)</h3>
        <p class="muted small" id="mfa-policy-help">
          {{ intro() }} El segundo factor de un proveedor externo (Google, Microsoft…) nunca cuenta:
          quien entra con él pasa también por la verificación de este sistema.
        </p>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (notice()) {
          <p class="muted small" role="status">{{ notice() }}</p>
        }
        @if (view(); as v) {
          <form class="stack" (ngSubmit)="save(v)" aria-describedby="mfa-policy-help">
            <div class="grid-three">
              <label class="field">
                <span>{{
                  scope === 'global' ? 'Exigir MFA en todas las aplicaciones' : 'Exigir MFA'
                }}</span>
                <select class="select" name="mfaRequire" [(ngModel)]="require" [disabled]="busy()">
                  @if (scope !== 'global') {
                    <option value="inherit">Heredar ({{ yesNo(v.inherited.requireMfa) }})</option>
                  }
                  <option value="on">Sí</option>
                  <option value="off">No</option>
                </select>
                <small class="muted"
                  >En uso: <strong>{{ yesNo(v.effective.requireMfa) }}</strong> ·
                  {{ source(v.effective.requireSource) }}</small
                >
              </label>
              <label class="field">
                <span>Nivel mínimo de los métodos</span>
                <select class="select" name="mfaLevel" [(ngModel)]="minLevel" [disabled]="busy()">
                  @if (scope !== 'global') {
                    <option value="inherit">
                      Heredar ({{ levelLabel(v.inherited.minLevel) }})
                    </option>
                  }
                  @for (l of levels; track l) {
                    <option [value]="'' + l">{{ levelLabel(l) }}</option>
                  }
                </select>
                <small class="muted"
                  >En uso: <strong>{{ levelLabel(v.effective.minLevel) }}</strong> ·
                  {{ source(v.effective.minLevelSource) }}</small
                >
              </label>
              <label class="field">
                <span>Factores seguidos</span>
                <select class="select" name="mfaFactors" [(ngModel)]="factors" [disabled]="busy()">
                  @if (scope !== 'global') {
                    <option value="inherit">Heredar ({{ v.inherited.factors }})</option>
                  }
                  @for (n of counts; track n) {
                    <option [value]="'' + n">
                      {{ n }}{{ n === 1 ? ' factor' : ' factores distintos' }}
                    </option>
                  }
                </select>
                <small class="muted"
                  >En uso: <strong>{{ v.effective.factors }}</strong> ·
                  {{ source(v.effective.factorsSource) }}</small
                >
              </label>
            </div>

            <div class="table-scroll">
              <table class="data-table">
                <caption class="muted small">
                  Métodos aceptados. Con varios factores, cada paso usa un método distinto y la
                  persona puede elegir cuál entre los que tenga configurados.
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Método</th>
                    <th scope="col">Fiabilidad</th>
                    <th scope="col">Aquí</th>
                    <th scope="col">En uso</th>
                  </tr>
                </thead>
                <tbody>
                  @for (m of v.catalog; track m.id) {
                    <tr>
                      <th scope="row">
                        <span [id]="'mfa-m-' + m.id">{{ info(m.id).name }}</span>
                        <span class="muted small hint">{{ info(m.id).help }}</span>
                      </th>
                      <td>
                        <span
                          class="badge"
                          [class.ok]="m.level === 3"
                          [class.warn]="m.level === 1"
                          >{{ levelLabel(m.level) }}</span
                        >
                        <span class="muted small hint">{{ info(m.id).asvs }}</span>
                      </td>
                      <td>
                        @if (m.available) {
                          <select
                            class="select"
                            [name]="'mfaMethod' + m.id"
                            [attr.aria-labelledby]="'mfa-m-' + m.id"
                            [ngModel]="methods[m.id]"
                            (ngModelChange)="methods[m.id] = $event"
                            [disabled]="busy()"
                          >
                            @if (scope !== 'global') {
                              <option value="inherit">
                                Heredar ({{ v.inherited.methods[m.id] ? 'aceptado' : 'no' }})
                              </option>
                            }
                            <option value="on">Aceptar</option>
                            <option value="off">No aceptar</option>
                          </select>
                        } @else {
                          <span class="muted small">Requiere proveedor</span>
                        }
                      </td>
                      <td>
                        <strong>{{
                          v.effective.methods[m.id]
                            ? m.level < v.effective.minLevel
                              ? 'Por debajo del mínimo'
                              : 'Aceptado'
                            : 'No'
                        }}</strong>
                        <span
                          class="scope-chip"
                          [class.own]="isHere(v.effective.methodSources[m.id])"
                          >{{ source(v.effective.methodSources[m.id]) }}</span
                        >
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>

            <p class="muted small">
              Métodos que cuentan ahora: <strong>{{ allowedNames(v) }}</strong
              >. Antes de guardar se comprueba quién se quedaría sin un método aceptado, aquí y en
              los clientes que heredan de este ámbito.
            </p>
            @if (pending(); as p) {
              <app-mfa-impact
                [impact]="p.impact"
                [busy]="busy()"
                (accepted)="accept(p)"
                (dismissed)="pending.set(null)"
              />
            }
            <div class="row gap">
              <button class="btn primary" type="submit" [disabled]="busy()">Guardar MFA</button>
              @if (scope !== 'global' && hasOwn(v)) {
                <button class="btn" type="button" [disabled]="busy()" (click)="inheritAll()">
                  Volver a heredar todo
                </button>
              }
            </div>
          </form>
        } @else if (!error()) {
          <p class="muted small" role="status">Cargando…</p>
        }
      </div>
    </section>
  `,
  styles: [
    `
      .grid-three {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 12px;
      }
      .hint {
        display: block;
        font-weight: 400;
      }
      caption {
        text-align: left;
        padding-bottom: 6px;
      }
      td strong {
        margin-right: 8px;
      }
    `,
  ],
})
export class MfaPolicyPanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) scope: MfaScope = 'global';
  /** Application code or client id; empty for the global scope. */
  @Input() code = '';

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly notice = signal<string | null>(null);
  readonly view = signal<MfaPolicyView | null>(null);
  readonly pending = signal<Pending | null>(null);
  readonly levels = [1, 2, 3];
  readonly counts = [1, 2, 3];

  require: Choice = 'inherit';
  minLevel = 'inherit';
  factors = 'inherit';
  methods: Partial<Record<MfaFactorId, Choice>> = {};

  readonly here = computed(() => this.scope.toUpperCase());

  intro(): string {
    switch (this.scope) {
      case 'global':
        return 'Valores para todas las aplicaciones; cada aplicación y cada cliente pueden cambiarlos.';
      case 'app':
        return 'Esta aplicación hereda los valores globales salvo los que cambies aquí; cada cliente puede cambiarlos después.';
      default:
        return 'Este cliente hereda los valores de su aplicación salvo los que cambies aquí.';
    }
  }

  ngOnChanges(): void {
    this.view.set(null);
    this.error.set(null);
    this.notice.set(null);
    this.pending.set(null);
    if (this.scope === 'global' || this.code)
      this.run(this.api.getMfaPolicy(this.scope, this.code || undefined));
  }

  info(id: MfaFactorId) {
    return MFA_METHOD_INFO[id];
  }

  levelLabel(level: number): string {
    return MFA_LEVEL_LABEL[level] ?? String(level);
  }

  yesNo(value: boolean): string {
    return value ? 'Sí' : 'No';
  }

  source(source: string | undefined): string {
    return mfaSourceLabel(source, this.here());
  }

  isHere(source: string | undefined): boolean {
    return source === this.here();
  }

  hasOwn(v: MfaPolicyView): boolean {
    const o = v.own;
    return (
      o.requireMfa !== null ||
      o.minLevel !== null ||
      o.factors !== null ||
      Object.values(o.methods ?? {}).some((x) => x !== null && x !== undefined)
    );
  }

  allowedNames(v: MfaPolicyView): string {
    const names = v.effective.allowed.map((id) => MFA_METHOD_INFO[id]?.name ?? id);
    return names.length ? names.join(', ') : 'ninguno';
  }

  /** First asks who would be left without an accepted method; saves directly if nobody. */
  save(v: MfaPolicyView): void {
    this.check(this.setting(v));
  }

  inheritAll(): void {
    if (this.scope === 'global' || !this.code) return;
    this.check(null);
  }

  /** The administrator saw the list and saves anyway, accepting that many accounts. */
  accept(p: Pending): void {
    this.commit(p.setting, p.impact.affected, p.impact.fingerprint);
  }

  private check(setting: MfaPolicySetting | null): void {
    this.busy.set(true);
    this.error.set(null);
    this.notice.set(null);
    this.pending.set(null);
    this.api
      .previewMfaPolicy(this.scope, this.code || undefined, setting)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (impact) => {
          if (impactIsClear(impact)) {
            this.commit(setting);
            return;
          }
          this.pending.set({ setting, impact });
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  private commit(
    setting: MfaPolicySetting | null,
    acceptAffected?: number,
    acceptFingerprint?: string | null,
  ): void {
    const conflict = (err: unknown) => {
      const impact = impactFromError(err);
      // The data changed since the preview: show the new list instead of a bare error.
      if (impact) this.pending.set({ setting, impact });
      else this.error.set(humanizeError(err));
      this.busy.set(false);
    };
    this.busy.set(true);
    this.error.set(null);
    this.pending.set(null);
    if (setting === null) {
      this.api
        .clearMfaPolicy(
          this.scope as 'app' | 'client',
          this.code,
          acceptAffected,
          acceptFingerprint,
        )
        .pipe(takeUntilDestroyed(this.destroyRef))
        .subscribe({
          next: () =>
            this.run(this.api.getMfaPolicy(this.scope, this.code), 'Vuelve a heredar todo.'),
          error: conflict,
        });
      return;
    }
    this.api
      .setMfaPolicy(this.scope, this.code || undefined, setting, acceptAffected, acceptFingerprint)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.view.set(res);
          this.fill(res);
          this.notice.set('Política de MFA guardada.');
          this.busy.set(false);
        },
        error: conflict,
      });
  }

  private setting(v: MfaPolicyView): MfaPolicySetting {
    const methods: MfaPolicySetting['methods'] = {};
    for (const m of v.catalog) {
      const c = this.methods[m.id];
      if (!m.available) continue;
      if (c === 'on') methods[m.id] = true;
      else if (c === 'off') methods[m.id] = false;
    }
    return {
      requireMfa: this.require === 'inherit' ? null : this.require === 'on',
      methods,
      minLevel: this.minLevel === 'inherit' ? null : Number(this.minLevel),
      factors: this.factors === 'inherit' ? null : Number(this.factors),
    };
  }

  private fill(v: MfaPolicyView): void {
    const tri = (x: boolean | null | undefined): Choice =>
      x === null || x === undefined ? 'inherit' : x ? 'on' : 'off';
    const global = this.scope === 'global';
    this.require = global ? (v.own.requireMfa ? 'on' : 'off') : tri(v.own.requireMfa);
    this.minLevel = String(v.own.minLevel ?? (global ? v.effective.minLevel : 'inherit'));
    this.factors = String(v.own.factors ?? (global ? v.effective.factors : 'inherit'));
    this.methods = {};
    for (const m of v.catalog) {
      const own = v.own.methods?.[m.id];
      this.methods[m.id] =
        global && own == null ? (v.effective.methods[m.id] ? 'on' : 'off') : tri(own);
    }
  }

  private run(call: Observable<MfaPolicyView>, done?: string): void {
    this.busy.set(true);
    this.error.set(null);
    this.notice.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (res) => {
        this.view.set(res);
        this.fill(res);
        if (done) this.notice.set(done);
        this.busy.set(false);
      },
      error: (err) => {
        this.error.set(humanizeError(err));
        this.busy.set(false);
      },
    });
  }
}
