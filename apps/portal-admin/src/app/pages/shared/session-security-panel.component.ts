import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import {
  AdminApiService,
  SessionProfile,
  SessionSecurityResponse,
  SessionSecurityScope,
  SessionSecurityUpdateRequest,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { ScopeLevel, ScopeSourceComponent } from './scope-source.component';

/** Same bounds as the server (SessionSecurityService). */
const MIN_SECONDS = 60;
const MAX_SECONDS = 2_592_000;
const MAX_APP_SECONDS = 7_776_000;
const MAX_ACCESS_SECONDS = 86_400;
const DAY = 86_400;

type NamedProfile = Exclude<SessionProfile, 'CUSTOM'>;
type AppMode = 'inherit' | 'same' | 'own';

/** Same values as SessionSecurityService.Profile; app 0 = same as single sign-on. */
export const SESSION_PROFILES: {
  id: NamedProfile;
  name: string;
  hint: string;
  max: number;
  idle: number;
  appMax: number;
  appIdle: number;
  access: number;
}[] = [
  {
    id: 'HIGH_SECURITY',
    name: 'Alta seguridad',
    hint: 'Administración y datos sensibles: 12 h y 15 min sin actividad (L3).',
    max: 12 * 3600,
    idle: 15 * 60,
    appMax: 0,
    appIdle: 0,
    access: 300,
  },
  {
    id: 'BALANCED',
    name: 'Equilibrado',
    hint: 'La mayoría de aplicaciones web: 24 h y 30 min sin actividad (L2).',
    max: DAY,
    idle: 30 * 60,
    appMax: 0,
    appIdle: 0,
    access: 300,
  },
  {
    id: 'REMEMBER_ME',
    name: 'Recordarme',
    hint: 'Herramientas de uso diario: 30 días y 7 días sin uso (L1).',
    max: 30 * DAY,
    idle: 7 * DAY,
    appMax: 0,
    appIdle: 0,
    access: 300,
  },
  {
    id: 'MOBILE_APP',
    name: 'App móvil',
    hint: 'Inicio único corto; la app sigue dentro 90 días si se usa al menos cada 30 (L1).',
    max: 12 * 3600,
    idle: 15 * 60,
    appMax: 90 * DAY,
    appIdle: 30 * DAY,
    access: 300,
  },
];

const blank = (value: number | null | undefined): number | null =>
  typeof value === 'number' && Number.isFinite(value) ? value : null;

const toUnit = (seconds: number | null, unit: number): number | null =>
  seconds === null ? null : seconds / unit;

function rangeError(
  value: number | null,
  unit: number,
  name: string,
  max = MAX_SECONDS,
): string | null {
  if (value === null) return null;
  const seconds = Math.round(value * unit);
  if (value >= 1 && seconds >= MIN_SECONDS && seconds <= max) return null;
  return `Debe estar entre 1 y ${max / unit} ${name}.`;
}

const seconds = (value: number | null, unit: number): number | null =>
  value === null ? null : Math.round(value * unit);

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
          <p class="summary" role="status">{{ summary(v) }}</p>
          @if (!v.machine) {
            <fieldset class="profiles">
              <legend>Perfil</legend>
              @if (scope !== 'global') {
                <label class="choice">
                  <input
                    type="radio"
                    name="sessionProfile"
                    value="inherit"
                    [checked]="profileChoice() === 'inherit'"
                    (change)="choose('inherit')"
                    [disabled]="busy()"
                  />
                  <span>
                    <strong>Heredar</strong>
                    <span class="muted small hint">Lo que diga el nivel superior.</span>
                  </span>
                </label>
              }
              @for (p of profiles; track p.id) {
                <label class="choice">
                  <input
                    type="radio"
                    name="sessionProfile"
                    [value]="p.id"
                    [checked]="profileChoice() === p.id"
                    (change)="choose(p.id)"
                    [disabled]="busy()"
                  />
                  <span>
                    <strong>{{ p.name }}</strong>
                    <span class="muted small hint">{{ p.hint }}</span>
                  </span>
                </label>
              }
              <label class="choice">
                <input
                  type="radio"
                  name="sessionProfile"
                  value="CUSTOM"
                  [checked]="profileChoice() === 'CUSTOM'"
                  (change)="choose('CUSTOM')"
                  [disabled]="busy()"
                />
                <span>
                  <strong>Personalizado</strong>
                  <span class="muted small hint">Cada valor a mano en «Ajustar cada valor».</span>
                </span>
              </label>
            </fieldset>
          }

          <details class="values" [open]="v.machine || profileChoice() === 'CUSTOM'">
            <summary>Ajustar cada valor</summary>
            <p class="muted small">
              @if (scope === 'global') {
                Valores por defecto de todas las aplicaciones y clientes.
              } @else {
                Se aplica primero el valor del cliente, si no el de la aplicación y si no el global.
                Deja un campo vacío para heredarlo.
              }
            </p>
            @if (!v.machine) {
              <h4>Inicio único</h4>
              <p class="muted small">
                Cuánto vale haber entrado una vez para no volver a escribir la contraseña en ninguna
                aplicación.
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

              <h4>Sesión de la aplicación</h4>
              <p class="muted small">
                Cuánto sigue dentro la aplicación sin pedir nada (token de refresco). Una app móvil
                puede durar más que el inicio único.
              </p>
              <label class="field">
                <span>Duración</span>
                <select class="select" name="sessionAppMode" [(ngModel)]="appMode">
                  @if (scope !== 'global') {
                    <option value="inherit">Heredar</option>
                  }
                  <option value="same">Igual que el inicio único</option>
                  <option value="own">Otra duración</option>
                </select>
                <span class="source-line">
                  Se aplica <strong>{{ hours(v.effectiveAppMaxSeconds) }}</strong> y
                  <strong>{{ minutes(v.effectiveAppIdleSeconds) }}</strong> sin uso
                  <app-scope-source [here]="level()" [source]="v.appMaxSource" />
                </span>
              </label>
              @if (appMode === 'own') {
                <div class="grid-two">
                  <label class="field">
                    <span>Duración máxima (horas)</span>
                    <input
                      class="input"
                      type="number"
                      min="1"
                      [max]="appMaxHoursLimit"
                      [(ngModel)]="appMaxHours"
                      name="sessionAppMaxHours"
                    />
                    <small class="muted">Entre 1 h y 90 días (2160 h).</small>
                    @if (appMaxError()) {
                      <small class="field-error" role="alert">{{ appMaxError() }}</small>
                    }
                  </label>
                  <label class="field">
                    <span>Sin uso (minutos)</span>
                    <input
                      class="input"
                      type="number"
                      min="1"
                      [max]="appIdleMinutesLimit"
                      [(ngModel)]="appIdleMinutes"
                      name="sessionAppIdleMinutes"
                    />
                    <small class="muted">Vacío: igual que la inactividad del inicio único.</small>
                    @if (appIdleError()) {
                      <small class="field-error" role="alert">{{ appIdleError() }}</small>
                    }
                  </label>
                </div>
              }
            }

            <h4>Token de acceso</h4>
            <label class="field">
              <span>Duración (minutos)</span>
              <input
                class="input"
                type="number"
                min="1"
                [max]="accessMinutesLimit"
                [placeholder]="scope === 'global' ? '' : 'Heredado'"
                [(ngModel)]="accessMinutes"
                name="sessionAccessMinutes"
              />
              <span class="source-line">
                Se aplica <strong>{{ minutes(v.enforcedAccessSeconds) }}</strong>
                <app-scope-source
                  [here]="level()"
                  [source]="v.accessSource"
                  [capped]="v.enforcedAccessSeconds < v.effectiveAccessSeconds"
                />
              </span>
              <small class="muted"
                >Lo que tarda en notarse un bloqueo o una baja. El token de identidad dura lo mismo.
                Recomendado: 5 min.</small
              >
              @if (accessError()) {
                <small class="field-error" role="alert">{{ accessError() }}</small>
              }
            </label>
          </details>

          <p class="preview" role="status">
            @if (preview(); as p) {
              Con estos valores:
              <strong>{{ p.level === 'L0' ? 'por debajo de L1' : p.level }}</strong>{{
                dirty() ? ' (sin guardar)' : ''
              }}
            } @else if (dirty()) {
              Guarda para ver el nivel con los valores heredados.
            }
          </p>
          <div class="row gap">
            <button
              class="btn primary"
              type="button"
              (click)="save()"
              [disabled]="busy() || invalid() || !dirty()"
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
      .profiles {
        border: 0;
        padding: 0;
        margin: 4px 0 12px;
        display: grid;
        gap: 8px;
      }
      .profiles legend {
        font-weight: 600;
        margin-bottom: 6px;
      }
      .choice {
        display: flex;
        gap: 10px;
        align-items: flex-start;
        cursor: pointer;
      }
      .choice input {
        margin-top: 4px;
      }
      .hint {
        display: block;
      }
      .values summary {
        cursor: pointer;
        font-weight: 600;
        margin: 6px 0;
      }
      .values h4 {
        margin: 14px 0 4px;
      }
      .summary {
        margin: 4px 0 12px;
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

  readonly profiles = SESSION_PROFILES;
  readonly appMaxHoursLimit = MAX_APP_SECONDS / 3600;
  readonly appIdleMinutesLimit = MAX_APP_SECONDS / 60;
  readonly accessMinutesLimit = MAX_ACCESS_SECONDS / 60;

  private readonly appModeDraft = signal<AppMode>('inherit');
  private readonly appMaxDraft = signal<number | null>(null);
  private readonly appIdleDraft = signal<number | null>(null);
  private readonly accessDraft = signal<number | null>(null);
  /** Drafts as loaded, to tell whether anything changed. */
  private readonly baseline = signal('');

  get appMode(): AppMode {
    return this.appModeDraft();
  }
  set appMode(value: AppMode) {
    this.appModeDraft.set(value);
  }
  get appMaxHours(): number | null {
    return this.appMaxDraft();
  }
  set appMaxHours(value: number | null) {
    this.appMaxDraft.set(blank(value));
  }
  get appIdleMinutes(): number | null {
    return this.appIdleDraft();
  }
  set appIdleMinutes(value: number | null) {
    this.appIdleDraft.set(blank(value));
  }
  get accessMinutes(): number | null {
    return this.accessDraft();
  }
  set accessMinutes(value: number | null) {
    this.accessDraft.set(blank(value));
  }

  readonly maxError = computed(() => rangeError(this.maxDraft(), 3600, 'horas'));
  readonly idleError = computed(() => rangeError(this.idleDraft(), 60, 'minutos'));
  readonly appMaxError = computed(() =>
    this.appModeDraft() === 'own'
      ? this.appMaxDraft() === null
        ? 'Indica la duración máxima.'
        : rangeError(this.appMaxDraft(), 3600, 'horas', MAX_APP_SECONDS)
      : null,
  );
  readonly appIdleError = computed(() =>
    this.appModeDraft() === 'own'
      ? rangeError(this.appIdleDraft(), 60, 'minutos', MAX_APP_SECONDS)
      : null,
  );
  readonly accessError = computed(() =>
    rangeError(this.accessDraft(), 60, 'minutos', MAX_ACCESS_SECONDS),
  );
  readonly invalid = computed(
    () =>
      !!(
        this.maxError() ||
        this.idleError() ||
        this.appMaxError() ||
        this.appIdleError() ||
        this.accessError()
      ),
  );

  /** What would be sent: seconds, null to inherit, 0 for «same as single sign-on». */
  readonly request = computed<SessionSecurityUpdateRequest>(() => {
    const mode = this.appModeDraft();
    const app = (value: number | null, unit: number): number | null =>
      mode === 'inherit' ? null : mode === 'same' ? 0 : (seconds(value, unit) ?? 0);
    return {
      maxSeconds: seconds(this.maxDraft(), 3600),
      idleSeconds: seconds(this.idleDraft(), 60),
      appMaxSeconds: app(this.appMaxDraft(), 3600),
      appIdleSeconds: app(this.appIdleDraft(), 60),
      accessSeconds: seconds(this.accessDraft(), 60),
    };
  });

  readonly dirty = computed(
    () => !!this.view() && JSON.stringify(this.request()) !== this.baseline(),
  );

  /** The profile the typed values make: inherit when nothing is set here, else a name or CUSTOM. */
  readonly profileChoice = computed<SessionProfile | 'inherit'>(() => {
    const r = this.request();
    if (
      this.scope !== 'global' &&
      [r.maxSeconds, r.idleSeconds, r.appMaxSeconds, r.appIdleSeconds, r.accessSeconds].every(
        (x) => x === null,
      )
    )
      return 'inherit';
    const same = (value: number | null | undefined, sso: number | null) =>
      value === sso ? 0 : value;
    const match = SESSION_PROFILES.find(
      (p) =>
        p.max === r.maxSeconds &&
        p.idle === r.idleSeconds &&
        p.appMax === same(r.appMaxSeconds, r.maxSeconds) &&
        p.appIdle === same(r.appIdleSeconds, r.idleSeconds) &&
        p.access === r.accessSeconds,
    );
    return match?.id ?? 'CUSTOM';
  });

  /** Picking a profile fills the five values; «Personalizado» keeps them to edit by hand. */
  choose(choice: SessionProfile | 'inherit'): void {
    if (choice === 'CUSTOM') {
      const v = this.view();
      if (!v) return;
      if (this.maxDraft() === null) this.maxDraft.set(v.effectiveMaxSeconds / 3600);
      if (this.idleDraft() === null) this.idleDraft.set(v.effectiveIdleSeconds / 60);
      if (this.accessDraft() === null) this.accessDraft.set(v.effectiveAccessSeconds / 60);
      if (this.appModeDraft() === 'inherit') this.appModeDraft.set('same');
      return;
    }
    if (choice === 'inherit') {
      this.fill(null, null, 'inherit', null, null, null);
      return;
    }
    const p = SESSION_PROFILES.find((x) => x.id === choice);
    if (!p) return;
    this.fill(
      p.max / 3600,
      p.idle / 60,
      p.appMax === 0 ? 'same' : 'own',
      p.appMax === 0 ? null : p.appMax / 3600,
      p.appIdle === 0 ? null : p.appIdle / 60,
      p.access / 60,
    );
  }

  /** One sentence with what applies now, in plain words. */
  summary(v: SessionSecurityResponse): string {
    const access = `El token de acceso dura ${this.minutes(v.enforcedAccessSeconds)}.`;
    if (v.machine) return `Cliente de máquina: no hay sesión. ${access}`;
    const name = this.profiles.find((p) => p.id === v.profile)?.name ?? 'Personalizado';
    const app =
      v.effectiveAppMaxSeconds === this.appliedMax(v) &&
      v.effectiveAppIdleSeconds === v.effectiveIdleSeconds
        ? 'La aplicación sigue dentro lo mismo.'
        : `La aplicación sigue dentro ${this.hours(v.effectiveAppMaxSeconds)} si se usa al menos cada ${this.minutes(v.effectiveAppIdleSeconds)}.`;
    return `${name}: hay que volver a identificarse tras ${this.hours(this.appliedMax(v))} o ${this.minutes(v.effectiveIdleSeconds)} sin actividad. ${app} ${access}`;
  }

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
    if (this.invalid()) return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .updateSessionSecurity(this.scope, this.key, this.request())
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

  private fill(
    max: number | null,
    idle: number | null,
    mode: AppMode,
    appMax: number | null,
    appIdle: number | null,
    access: number | null,
  ): void {
    this.maxDraft.set(max);
    this.idleDraft.set(idle);
    this.appModeDraft.set(mode);
    this.appMaxDraft.set(appMax);
    this.appIdleDraft.set(appIdle);
    this.accessDraft.set(access);
  }

  private show(view: SessionSecurityResponse): void {
    this.view.set(view);
    this.error.set(null);
    if (view.legacyTokenLifetimes) {
      // A client from before the profiles: show its own lifetimes so saving keeps them.
      this.fill(
        toUnit(view.ownMaxSeconds, 3600),
        toUnit(view.ownIdleSeconds, 60),
        'own',
        view.appMaxSetting / 3600,
        view.appIdleSetting / 60,
        view.effectiveAccessSeconds / 60,
      );
    } else {
      const own = view.ownAppMaxSeconds;
      const global = this.scope === 'global';
      const mode: AppMode =
        own === null ? (global ? 'same' : 'inherit') : own === 0 ? 'same' : 'own';
      this.fill(
        toUnit(view.ownMaxSeconds, 3600),
        toUnit(view.ownIdleSeconds, 60),
        mode,
        mode === 'own' ? toUnit(own, 3600) : null,
        mode === 'own' && view.ownAppIdleSeconds ? toUnit(view.ownAppIdleSeconds, 60) : null,
        toUnit(view.ownAccessSeconds ?? (global ? view.effectiveAccessSeconds : null), 60),
      );
    }
    this.baseline.set(JSON.stringify(this.request()));
  }
}
