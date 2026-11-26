import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { humanizeError } from '../../../utils/humanize-error';

import {
  Component,
  Input,
  OnChanges,
  SimpleChanges,
  computed,
  inject,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { PermissionsService } from '../../../core/permissions.service';
import {
  AdminApiService,
  AppSecurityPolicyViewResponse,
  SecurityPolicyConfigRequest,
} from '../../../services/admin-api.service';

import { accessLevel } from '../../shared/access-level';
import { AsvsPanelComponent } from '../../shared/asvs-panel.component';
import { AppSelfRegistrationPanelComponent } from '../../shared/app-self-registration-panel.component';
import { AppWebhookPanelComponent } from '../../shared/app-webhook-panel.component';
import { SessionSecurityPanelComponent } from '../../shared/session-security-panel.component';
import { ScopeSourceComponent } from '../../shared/scope-source.component';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { toSignal } from '@angular/core/rxjs-interop';
import { map } from 'rxjs';

type Section = 'session' | 'limits' | 'asvs' | 'registration' | 'webhook';
const SECTIONS: readonly Section[] = ['session', 'limits', 'asvs', 'registration', 'webhook'];
type NumericKey =
  'maxPwdAttempts' | 'lockPwdMinutes' | 'maxMfaAttempts' | 'lockMfaMinutes' | 'pwdMaxAgeDays';

@Component({
  standalone: true,
  selector: 'app-detail-security',
  imports: [
    AsvsPanelComponent,
    FormsModule,
    RouterLink,
    ScopeSourceComponent,
    SessionSecurityPanelComponent,
    AppWebhookPanelComponent,
    AppSelfRegistrationPanelComponent,
  ],
  template: `
    <div class="settings-layout">
      <nav class="settings-nav" aria-label="Secciones de seguridad">
        @for (item of sections(); track item.id) {
          <a
            [routerLink]="[]"
            [queryParams]="{ section: item.id === 'session' ? null : item.id }"
            queryParamsHandling="merge"
            [attr.aria-current]="section() === item.id ? 'page' : null"
            >{{ item.label }}</a
          >
        }
      </nav>
      <div class="stack">
        @switch (section()) {
          @case ('session') {
            <app-session-security-panel scope="app" [key]="appCode" />
          }
          @case ('limits') {
            <div class="card-surface section-box">
              <div class="row space">
                <div>
                  <h3>Bloqueos, caducidad y MFA</h3>
                  <p class="muted">
                    La aplicación usa los valores globales o los suyos propios. Cada cliente puede
                    cambiar después cualquiera de ellos. Los topes globales siempre limitan.
                  </p>
                </div>
                @if (securityPolicy()?.effective; as eff) {
                  <span class="level-chip" [title]="levelHint(eff)"
                    >Nivel de acceso: L{{ levelOf(eff) }}</span
                  >
                }
              </div>

              @if (errorSecurityPolicy()) {
                <p class="alert" role="alert">{{ errorSecurityPolicy() }}</p>
              }

              @if (securityPolicy(); as view) {
                <fieldset class="mode" [disabled]="busy()">
                  <legend class="sr-only">Origen de los valores</legend>
                  <label class="mode-option" [class.on]="!customize">
                    <input type="radio" name="secMode" [value]="false" [(ngModel)]="customize" />
                    <span>
                      <strong>Usar los valores globales</strong>
                      <span class="muted small"
                        >Si cambian en Seguridad global, esta app los sigue.</span
                      >
                    </span>
                  </label>
                  <label class="mode-option" [class.on]="customize">
                    <input type="radio" name="secMode" [value]="true" [(ngModel)]="customize" />
                    <span>
                      <strong>Personalizar para esta aplicación</strong>
                      <span class="muted small">Sus valores sustituyen a los globales.</span>
                    </span>
                  </label>
                </fieldset>

                <table class="data-table settings-table">
                  <thead>
                    <tr>
                      <th scope="col">Ajuste</th>
                      <th scope="col">Global</th>
                      <th scope="col">Esta aplicación</th>
                      <th scope="col">Se aplica</th>
                    </tr>
                  </thead>
                  <tbody>
                    @for (f of numericFields; track f.key) {
                      <tr>
                        <th scope="row">
                          <label [for]="'sec-' + f.key">{{ f.label }}</label>
                          <span class="muted small hint">{{ f.help }}</span>
                        </th>
                        <td class="muted">{{ formatField(f.key, view.globalDefaults[f.key]) }}</td>
                        <td>
                          <input
                            class="input num"
                            type="number"
                            [id]="'sec-' + f.key"
                            [min]="f.min"
                            [name]="f.name"
                            [disabled]="!customize || busy()"
                            [ngModel]="
                              customize ? securityModel[f.key] : view.globalDefaults[f.key]
                            "
                            (ngModelChange)="securityModel[f.key] = $event"
                          />
                          <span class="unit">{{ f.unit }}</span>
                        </td>
                        <td>
                          <strong>{{ formatField(f.key, view.effective[f.key]) }}</strong>
                          <app-scope-source
                            here="APP"
                            [source]="view.hasOverride ? 'APP' : 'GLOBAL'"
                            [capped]="
                              view.hasOverride &&
                              view.appOverride?.[f.key] !== view.effective[f.key]
                            "
                          />
                        </td>
                      </tr>
                    }
                    <tr>
                      <th scope="row">
                        <label for="sec-require-mfa">Exigir MFA</label>
                        <span class="muted small hint">Un cliente puede sobrescribirlo.</span>
                      </th>
                      <td class="muted">
                        {{
                          view.guardrails.requireMfa
                            ? 'Obligatorio en todo'
                            : view.globalDefaults.requireMfa
                              ? 'Sí'
                              : 'No'
                        }}
                      </td>
                      <td>
                        <label class="toggle" title="Exigir MFA en esta aplicación">
                          <input
                            id="sec-require-mfa"
                            type="checkbox"
                            name="secRequireMfa"
                            [disabled]="!customize || busy()"
                            [ngModel]="
                              customize ? securityModel.requireMfa : view.globalDefaults.requireMfa
                            "
                            (ngModelChange)="securityModel.requireMfa = $event"
                          />
                          <span class="toggle-slider"></span>
                        </label>
                      </td>
                      <td>
                        <strong>{{
                          view.effective.requireMfa || view.guardrails.requireMfa ? 'Sí' : 'No'
                        }}</strong>
                        <app-scope-source
                          here="APP"
                          [source]="view.hasOverride ? 'APP' : 'GLOBAL'"
                          [capped]="
                            view.guardrails.requireMfa &&
                            view.hasOverride &&
                            !view.appOverride?.requireMfa
                          "
                        />
                      </td>
                    </tr>
                  </tbody>
                </table>

                <label class="field contact">
                  <span>Correo de contacto para bloqueos</span>
                  <input
                    class="input"
                    [(ngModel)]="securityModel.contactEmail"
                    name="secContactEmail"
                    placeholder="Opcional"
                    [disabled]="!customize || busy()"
                  />
                </label>

                <p class="muted small guard">
                  Topes globales: intentos entre {{ view.guardrails.attemptsMin }} y
                  {{ view.guardrails.attemptsMax }}; bloqueo entre
                  {{ view.guardrails.lockMinutesMin }} y {{ view.guardrails.lockMinutesMax }} min{{
                    view.guardrails.maxAgeDaysCap
                      ? '; caducidad de hasta ' + view.guardrails.maxAgeDaysCap + ' días'
                      : ''
                  }}.
                </p>

                <div class="row gap">
                  @if (customize) {
                    <button
                      class="btn primary"
                      type="button"
                      (click)="saveSecurityPolicy()"
                      [disabled]="busy()"
                    >
                      Guardar
                    </button>
                  } @else if (view.hasOverride) {
                    <button
                      class="btn primary"
                      type="button"
                      (click)="deleteSecurityOverride()"
                      [disabled]="busy()"
                    >
                      Volver a los valores globales
                    </button>
                  }
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="loadSecurityPolicy()"
                    [disabled]="busy()"
                  >
                    Descartar cambios
                  </button>
                </div>
              } @else if (busy()) {
                <p class="muted" role="status">Cargando…</p>
              }
            </div>
          }
          @case ('asvs') {
            <app-asvs-panel scope="app" [key]="appCode" />
          }
          @case ('registration') {
            <app-app-self-registration-panel [appCode]="appCode" />
          }
          @case ('webhook') {
            <app-app-webhook-panel [appCode]="appCode" />
          }
        }
      </div>
    </div>
  `,
  styles: [
    `
      .mode {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
        gap: 10px;
        border: 0;
        padding: 0;
        margin: 12px 0 16px;
      }
      .mode-option {
        display: flex;
        gap: 10px;
        align-items: flex-start;
        padding: 12px 14px;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        cursor: pointer;
      }
      .mode-option.on {
        border-color: var(--accent);
        background: var(--accent-soft);
      }
      .mode-option > span {
        display: grid;
        gap: 2px;
      }
      .mode-option input {
        margin-top: 3px;
        accent-color: var(--accent);
      }
      .settings-table th[scope='row'] {
        text-transform: none;
        letter-spacing: 0;
        font-size: 0.9rem;
        color: var(--text);
        font-weight: 600;
      }
      .settings-table td,
      .settings-table th {
        vertical-align: middle;
      }
      .hint {
        display: block;
        font-weight: 400;
      }
      .num {
        width: 96px;
      }
      .unit {
        margin-left: 6px;
        color: var(--muted);
        font-size: 0.85rem;
      }
      td strong {
        margin-right: 8px;
      }
      .contact {
        margin-top: 16px;
        max-width: 420px;
      }
      .guard {
        margin: 4px 0 14px;
      }
      .level-chip {
        padding: 2px 10px;
        border-radius: 999px;
        background: var(--accent-soft);
        color: var(--accent);
        font-weight: 600;
        font-size: 0.8rem;
        white-space: nowrap;
      }
    `,
  ],
})
export class AppDetailSecurityComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);

  @Input({ required: true }) appCode = '';
  private readonly route = inject(ActivatedRoute);
  readonly section = toSignal(
    this.route.queryParamMap.pipe(
      map((q) => {
        const value = q.get('section') as Section;
        return SECTIONS.includes(value) ? value : 'session';
      }),
    ),
    { initialValue: 'session' as Section },
  );
  readonly sections = computed(() =>
    [
      { id: 'session' as Section, label: 'Sesión' },
      { id: 'limits' as Section, label: 'Bloqueos y MFA' },
      { id: 'asvs' as Section, label: 'Nivel ASVS' },
      { id: 'registration' as Section, label: 'Registro abierto' },
      { id: 'webhook' as Section, label: 'Avisos (webhook)' },
    ].filter((s) => s.id !== 'asvs' || this.perms.isSuperadmin()),
  );
  /** «Personalizar para esta aplicación» selected (an app override exists or is being made). */
  customize = false;
  readonly numericFields: {
    key: NumericKey;
    name: string;
    label: string;
    help: string;
    unit: string;
    min: number;
  }[] = [
    {
      key: 'maxPwdAttempts',
      name: 'secMaxPwdAttempts',
      label: 'Intentos de contraseña',
      help: 'Fallos seguidos antes de bloquear.',
      unit: '',
      min: 1,
    },
    {
      key: 'lockPwdMinutes',
      name: 'secLockPwdMinutes',
      label: 'Bloqueo por contraseña',
      help: 'Cuánto dura el bloqueo.',
      unit: 'min',
      min: 0,
    },
    {
      key: 'maxMfaAttempts',
      name: 'secMaxMfaAttempts',
      label: 'Intentos de MFA',
      help: 'Fallos del segundo factor.',
      unit: '',
      min: 1,
    },
    {
      key: 'lockMfaMinutes',
      name: 'secLockMfaMinutes',
      label: 'Bloqueo por MFA',
      help: 'Cuánto dura el bloqueo.',
      unit: 'min',
      min: 0,
    },
    {
      key: 'pwdMaxAgeDays',
      name: 'secPwdMaxAgeDays',
      label: 'Caducidad de la contraseña',
      help: '0 = no caduca.',
      unit: 'días',
      min: 0,
    },
  ];

  formatField(key: NumericKey, value: number | null | undefined): string {
    if (value === null || value === undefined) return '—';
    if (key === 'pwdMaxAgeDays') return value === 0 ? 'No caduca' : `${value} días`;
    if (key === 'lockPwdMinutes' || key === 'lockMfaMinutes') return `${value} min`;
    return `${value}`;
  }

  readonly busy = signal(false);
  readonly securityPolicy = signal<AppSecurityPolicyViewResponse | null>(null);
  readonly errorSecurityPolicy = signal<string | null>(null);
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());

  securityModel: SecurityPolicyConfigRequest = {
    maxPwdAttempts: 5,
    maxMfaAttempts: 5,
    pwdHistorySize: 5,
    pwdMaxAgeDays: 180,
    lockPwdMinutes: 15,
    lockMfaMinutes: 15,
    contactEmail: '',
  };

  levelOf = (p: SecurityPolicyConfigRequest) =>
    accessLevel({ ...p, requireMfa: !!p.requireMfa }).level;

  levelHint(p: SecurityPolicyConfigRequest): string {
    const m = accessLevel({ ...p, requireMfa: !!p.requireMfa }).missing;
    return m.length ? 'Para subir: ' + m.join('; ') : 'Nivel máximo';
  }

  ngOnChanges(changes: SimpleChanges): void {
    const change = changes['appCode'];
    if (!change || change.currentValue === change.previousValue) return;
    if (!this.appCode || !this.isSuperadmin()) return;
    this.loadSecurityPolicy();
  }

  loadSecurityPolicy(): void {
    if (!this.appCode || !this.isSuperadmin()) return;
    this.busy.set(true);
    this.errorSecurityPolicy.set(null);
    this.api
      .getAppSecurityPolicy(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.securityPolicy.set(res);
          this.customize = res.hasOverride;
          const base = res.appOverride ?? res.globalDefaults;
          this.securityModel = {
            ...base,
            contactEmail: base.contactEmail ?? '',
          };
          this.busy.set(false);
        },
        error: (err) => {
          this.errorSecurityPolicy.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  saveSecurityPolicy(): void {
    if (!this.appCode || !this.isSuperadmin()) return;
    this.busy.set(true);
    this.errorSecurityPolicy.set(null);
    const payload: SecurityPolicyConfigRequest = {
      maxPwdAttempts: Number(this.securityModel.maxPwdAttempts),
      maxMfaAttempts: Number(this.securityModel.maxMfaAttempts),
      // The server ignores it: password history is global (one password per user).
      pwdHistorySize: Number(this.securityPolicy()?.globalDefaults?.pwdHistorySize ?? 5),
      pwdMaxAgeDays: Number(this.securityModel.pwdMaxAgeDays),
      lockPwdMinutes: Number(this.securityModel.lockPwdMinutes),
      lockMfaMinutes: Number(this.securityModel.lockMfaMinutes),
      contactEmail: (this.securityModel.contactEmail ?? '').toString(),
      requireMfa: !!this.securityModel.requireMfa,
    };
    this.api
      .upsertAppSecurityPolicy(this.appCode, payload)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.securityPolicy.set(res);
          this.customize = res.hasOverride;
          const base = res.appOverride ?? res.globalDefaults;
          this.securityModel = {
            ...base,
            contactEmail: base.contactEmail ?? '',
          };
          this.busy.set(false);
        },
        error: (err) => {
          this.errorSecurityPolicy.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  deleteSecurityOverride(): void {
    if (!this.appCode || !this.isSuperadmin()) return;
    this.busy.set(true);
    this.errorSecurityPolicy.set(null);
    this.api
      .deleteAppSecurityPolicy(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.loadSecurityPolicy();
        },
        error: (err) => {
          this.errorSecurityPolicy.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
