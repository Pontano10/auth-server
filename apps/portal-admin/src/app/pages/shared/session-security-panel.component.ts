import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import {
  AdminApiService,
  SessionSecurityResponse,
  SessionSecurityScope,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { ScopeLevel, ScopeSourceComponent } from './scope-source.component';

/** Same bounds as the server (SessionSecurityService). */
const MIN_SECONDS = 60;
const MAX_SECONDS = 2_592_000;

const blank = (value: number | null | undefined): number | null =>
  typeof value === 'number' && Number.isFinite(value) ? value : null;

const toUnit = (seconds: number | null, unit: number): number | null =>
  seconds === null ? null : seconds / unit;

function rangeError(value: number | null, unit: number, name: string): string | null {
  if (value === null) return null;
  const seconds = Math.round(value * unit);
  if (value >= 1 && seconds >= MIN_SECONDS && seconds <= MAX_SECONDS) return null;
  return `Debe estar entre 1 y ${MAX_SECONDS / unit} ${name}.`;
}

/** Mirrors SessionSecurityLevels on the server: L3 12 h / 15 min, L2 24 h / 30 min, L1 30 days. */
function levelFor(maxSeconds: number, idleSeconds: number): 'L0' | 'L1' | 'L2' | 'L3' {
  if (maxSeconds <= 12 * 3600 && idleSeconds <= 15 * 60) return 'L3';
  if (maxSeconds <= 24 * 3600 && idleSeconds <= 30 * 60) return 'L2';
  return maxSeconds <= MAX_SECONDS ? 'L1' : 'L0';
}

const SOURCE_LABEL = { CLIENT: 'este cliente', APP: 'la aplicación', GLOBAL: 'el nivel global' };

/**
 * Session lifetime at one level (global, application or client). The client wins, then the
 * application, then the global value; an empty field inherits. The meter shows the estimated
 * level L1 to L3 of the effective values and what to change to reach the next one.
 */
@Component({
  standalone: true,
  selector: 'app-session-security-panel',
  imports: [FormsModule, ScopeSourceComponent],
  template: `
    <section class="stack session-security">
      <div class="card-surface section-box">
        <div class="row space">
          <div>
            <h3>Nivel de seguridad de la sesión</h3>
            <p class="muted">
              Estimación con los valores guardados, según NIST 800-63B. No es una certificación.
            </p>
          </div>
          @if (view(); as v) {
            <span class="level-badge" [class]="'level-' + v.level.toLowerCase()">
              Nivel {{ v.level === 'L0' ? 'por debajo de L1' : v.level }}
            </span>
          }
        </div>
        @if (error()) {
          <p class="muted" role="alert">{{ error() }}</p>
        }
        @if (view(); as v) {
          <div class="meter" role="img" [attr.aria-label]="'Nivel estimado ' + v.level">
            @for (n of [1, 2, 3]; track n) {
              <span [class.on]="rank() >= n" [class]="'seg seg-' + n"></span>
            }
          </div>
          @for (w of v.warnings; track w) {
            <p class="session-warning" role="status">{{ w }}</p>
          }
          @if (v.nextLevel) {
            <div class="improvements">
              <strong>Para subir a {{ v.nextLevel }}:</strong>
              <ul>
                @for (i of v.improvements; track i) {
                  <li>{{ i }}</li>
                }
              </ul>
            </div>
          } @else {
            <p class="muted">Ya cumple el nivel más alto (L3).</p>
          }
          <p class="muted small">
            L3: hasta 12 h y 15 min de inactividad. L2: hasta 24 h y 30 min. L1: hasta 30 días.
          </p>
        }
      </div>

      @if (view(); as v) {
        <div class="card-surface section-box">
          <h3>Duración de la sesión</h3>
          <p class="muted">
            @if (scope === 'global') {
              Valores por defecto de todas las aplicaciones y clientes.
            } @else {
              Se aplica primero el valor del cliente, si no el de la aplicación y si no el global.
              Deja un campo vacío para heredarlo.
            }
          </p>
          <div class="grid-two">
            <label class="field">
              <span>Duración máxima (horas)</span>
              <input
                class="input"
                type="number"
                min="1"
                [max]="maxHoursLimit"
                [placeholder]="scope === 'global' ? '' : 'Heredado'"
                [(ngModel)]="maxHours"
                name="sessionMaxHours"
              />
              <span class="source-line">
                Se aplica <strong>{{ hours(appliedMax(v)) }}</strong>
                <app-scope-source
                  [here]="level()"
                  [source]="v.maxSource"
                  [capped]="v.enforcedMaxSeconds < v.effectiveMaxSeconds"
                />
              </span>
              <small class="muted">Entre 1 h y 30 días.</small>
              @if (v.enforcedMaxSeconds < v.effectiveMaxSeconds) {
                <small class="muted"
                  >El servidor no admite más de {{ hours(v.enforcedMaxSeconds) }}: se aplica ese
                  máximo.</small
                >
              }
              @if (maxError()) {
                <small class="field-error" role="alert">{{ maxError() }}</small>
              }
            </label>
            <label class="field">
              <span>Inactividad permitida (minutos)</span>
              <input
                class="input"
                type="number"
                min="1"
                [max]="idleMinutesLimit"
                [placeholder]="scope === 'global' ? '' : 'Heredado'"
                [(ngModel)]="idleMinutes"
                name="sessionIdleMinutes"
              />
              <span class="source-line">
                Se aplica <strong>{{ minutes(v.effectiveIdleSeconds) }}</strong>
                <app-scope-source [here]="level()" [source]="v.idleSource" />
              </span>
              <small class="muted">Entre 1 min y 30 días.</small>
              @if (idleError()) {
                <small class="field-error" role="alert">{{ idleError() }}</small>
              }
            </label>
          </div>
          <p class="preview" role="status">
            @if (preview(); as p) {
              Con estos valores:
              <strong>{{ p.level === 'L0' ? 'por debajo de L1' : p.level }}</strong
              >{{ dirty() ? ' (sin guardar)' : '' }}
            } @else if (dirty()) {
              Guarda para ver el nivel con los valores heredados.
            }
          </p>
          <div class="row gap">
            <button
              class="btn primary"
              type="button"
              (click)="save()"
              [disabled]="busy() || !!maxError() || !!idleError() || !dirty()"
            >
              Guardar
            </button>
            @if (dirty()) {
              <button class="btn secondary" type="button" (click)="reset()" [disabled]="busy()">
                Descartar cambios
              </button>
            }
          </div>
        </div>
      }
    </section>
  `,
  styles: [
    `
      .source-line {
        display: inline-flex;
        flex-wrap: wrap;
        gap: 6px;
        align-items: center;
        font-weight: 400;
        font-size: 0.88rem;
      }
      .meter {
        display: flex;
        gap: 4px;
        margin: 8px 0 14px;
        max-width: 240px;
      }
      .seg {
        flex: 1;
        height: 8px;
        border-radius: 4px;
        background: var(--surface-2);
        border: 1px solid var(--border);
      }
      .seg.on.seg-1 {
        background: var(--danger);
      }
      .seg.on.seg-2 {
        background: var(--warn);
      }
      .seg.on.seg-3 {
        background: var(--ok);
      }
      .level-badge {
        padding: 2px 10px;
        border-radius: 999px;
        font-weight: 600;
        font-size: 13px;
        background: var(--surface-2);
        color: var(--text);
      }
      .level-badge.level-l1 {
        background: var(--danger-soft);
        color: var(--danger);
      }
      .level-badge.level-l2 {
        background: var(--warn-soft);
        color: var(--warn);
      }
      .level-badge.level-l3 {
        background: var(--ok-soft);
        color: var(--ok);
      }
      .session-warning {
        background: var(--warn-soft);
        color: var(--warn);
        padding: 8px 12px;
        border-radius: var(--radius-sm);
      }
      .improvements ul {
        margin: 6px 0 12px;
        padding-left: 20px;
      }
      .small {
        font-size: 12px;
      }
      .field-error {
        color: var(--danger);
      }
      .preview {
        min-height: 1.4em;
        margin: 10px 0;
      }
    `,
  ],
})
export class SessionSecurityPanelComponent implements OnChanges {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  @Input({ required: true }) scope: SessionSecurityScope = 'global';
  @Input() key = '';

  readonly view = signal<SessionSecurityResponse | null>(null);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly rank = computed(() => Number(this.view()?.level.slice(1) ?? 0));

  readonly maxHoursLimit = MAX_SECONDS / 3600;

  /** Level of this panel, for the «heredado / definido aquí» chip. */
  level(): ScopeLevel {
    return this.scope === 'client' ? 'CLIENT' : this.scope === 'app' ? 'APP' : 'GLOBAL';
  }

  appliedMax(v: SessionSecurityResponse): number {
    return Math.min(v.effectiveMaxSeconds, v.enforcedMaxSeconds);
  }
  readonly idleMinutesLimit = MAX_SECONDS / 60;

  private readonly maxDraft = signal<number | null>(null);
  private readonly idleDraft = signal<number | null>(null);

  get maxHours(): number | null {
    return this.maxDraft();
  }
  set maxHours(value: number | null) {
    this.maxDraft.set(blank(value));
  }
  get idleMinutes(): number | null {
    return this.idleDraft();
  }
  set idleMinutes(value: number | null) {
    this.idleDraft.set(blank(value));
  }

  readonly maxError = computed(() => rangeError(this.maxDraft(), 3600, 'horas'));
  readonly idleError = computed(() => rangeError(this.idleDraft(), 60, 'minutos'));

  readonly dirty = computed(() => {
    const v = this.view();
    if (!v) return false;
    return (
      this.maxDraft() !== toUnit(v.ownMaxSeconds, 3600) ||
      this.idleDraft() !== toUnit(v.ownIdleSeconds, 60)
    );
  });

  /** Level of the typed values; a blank field uses the inherited value, known only if nothing is saved here. */
  readonly preview = computed(() => {
    const v = this.view();
    if (!v || this.maxError() || this.idleError()) return null;
    const max = this.draftSeconds(this.maxDraft(), 3600, v.ownMaxSeconds, v.effectiveMaxSeconds);
    const idle = this.draftSeconds(this.idleDraft(), 60, v.ownIdleSeconds, v.effectiveIdleSeconds);
    if (max === null || idle === null) return null;
    return { level: levelFor(max, idle) };
  });

  ngOnChanges(): void {
    this.load();
  }

  load(): void {
    if (this.scope !== 'global' && !this.key) return;
    this.api
      .getSessionSecurity(this.scope, this.key)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (view) => this.show(view),
        error: (err) => this.error.set(humanizeError(err)),
      });
  }

  reset(): void {
    const v = this.view();
    if (v) this.show(v);
  }

  save(): void {
    if (this.maxError() || this.idleError()) return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .updateSessionSecurity(this.scope, this.key, {
        maxSeconds: this.maxHours ? Math.round(this.maxHours * 3600) : null,
        idleSeconds: this.idleMinutes ? Math.round(this.idleMinutes * 60) : null,
      })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (view) => {
          this.busy.set(false);
          this.show(view);
        },
        error: (err) => {
          this.busy.set(false);
          this.error.set(humanizeError(err));
        },
      });
  }

  label(source: 'CLIENT' | 'APP' | 'GLOBAL'): string {
    return SOURCE_LABEL[source];
  }

  hours(seconds: number): string {
    return seconds % 3600 === 0 ? `${seconds / 3600} h` : this.minutes(seconds);
  }

  minutes(seconds: number): string {
    return seconds % 60 === 0 ? `${seconds / 60} min` : `${seconds} s`;
  }

  private draftSeconds(
    draft: number | null,
    unit: number,
    own: number | null,
    effective: number,
  ): number | null {
    if (draft !== null) return Math.round(draft * unit);
    return own === null ? effective : null;
  }

  private show(view: SessionSecurityResponse): void {
    this.view.set(view);
    this.error.set(null);
    this.maxDraft.set(toUnit(view.ownMaxSeconds, 3600));
    this.idleDraft.set(toUnit(view.ownIdleSeconds, 60));
  }
}
