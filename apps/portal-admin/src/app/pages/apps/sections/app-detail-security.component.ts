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

@Component({
  standalone: true,
  selector: 'app-detail-security',
  imports: [
    AsvsPanelComponent,
    FormsModule,
    SessionSecurityPanelComponent,
    AppWebhookPanelComponent,
    AppSelfRegistrationPanelComponent,
  ],
  template: `
    <section class="stack">
      <app-session-security-panel scope="app" [key]="appCode" />
      @if (isSuperadmin()) {
        <app-asvs-panel scope="app" [key]="appCode" />
      }
      <app-app-self-registration-panel [appCode]="appCode" />
      <app-app-webhook-panel [appCode]="appCode" />
      <div class="card-surface section-box">
        <div class="row space">
          <h3>Seguridad</h3>
          <div class="row gap">
            <button
              class="btn secondary"
              type="button"
              (click)="loadSecurityPolicy()"
              [disabled]="busy()"
            >
              Recargar
            </button>
            <button
              class="btn primary"
              type="button"
              (click)="saveSecurityPolicy()"
              [disabled]="busy()"
            >
              Guardar
            </button>
            @if (securityPolicy()?.hasOverride) {
              <button
                class="btn danger"
                type="button"
                (click)="deleteSecurityOverride()"
                [disabled]="busy()"
              >
                Eliminar override
              </button>
            }
          </div>
        </div>

        @if (errorSecurityPolicy()) {
          <p class="muted">{{ errorSecurityPolicy() }}</p>
        }

        <div class="grid-two">
          <label class="field">
            <span>Intentos de contraseña</span>
            <input
              class="input"
              type="number"
              min="1"
              [(ngModel)]="securityModel.maxPwdAttempts"
              name="secMaxPwdAttempts"
            />
          </label>
          <label class="field">
            <span>Intentos de MFA</span>
            <input
              class="input"
              type="number"
              min="1"
              [(ngModel)]="securityModel.maxMfaAttempts"
              name="secMaxMfaAttempts"
            />
          </label>
          <label class="field">
            <span>Exigir MFA en esta aplicación</span>
            <input type="checkbox" [(ngModel)]="securityModel.requireMfa" name="secRequireMfa" />
            <small class="muted">
              @if (securityPolicy()?.guardrails?.requireMfa) {
                El nivel global ya lo exige en todas las aplicaciones.
              } @else {
                Un cliente puede sobrescribirlo.
              }
            </small>
          </label>
          <label class="field">
            <span>Caducidad (días)</span>
            <input
              class="input"
              type="number"
              min="0"
              [(ngModel)]="securityModel.pwdMaxAgeDays"
              name="secPwdMaxAgeDays"
            />
          </label>
          <label class="field">
            <span>Bloqueo por contraseña (min)</span>
            <input
              class="input"
              type="number"
              min="0"
              [(ngModel)]="securityModel.lockPwdMinutes"
              name="secLockPwdMinutes"
            />
          </label>
          <label class="field">
            <span>Bloqueo por MFA (min)</span>
            <input
              class="input"
              type="number"
              min="0"
              [(ngModel)]="securityModel.lockMfaMinutes"
              name="secLockMfaMinutes"
            />
          </label>
          <label class="field" style="grid-column: 1 / -1">
            <span>Email de contacto</span>
            <input
              class="input"
              [(ngModel)]="securityModel.contactEmail"
              name="secContactEmail"
              placeholder="Opcional"
            />
          </label>
        </div>

        <div class="row gap" style="margin-top: 12px; flex-wrap: wrap">
          @if (securityPolicy()?.effective; as eff) {
            <span class="role-chip" [title]="levelHint(eff)"
              >Nivel de acceso: L{{ levelOf(eff) }}</span
            >
          }
          <span class="role-chip">Override: {{ securityPolicy()?.hasOverride ? 'Sí' : 'No' }}</span>
          <span class="role-chip"
            >Topes globales: intentos {{ securityPolicy()?.guardrails?.attemptsMin }}–{{
              securityPolicy()?.guardrails?.attemptsMax
            }}, bloqueo {{ securityPolicy()?.guardrails?.lockMinutesMin }}–{{
              securityPolicy()?.guardrails?.lockMinutesMax
            }}
            min</span
          >
          <span class="role-chip"
            >Efectiva: {{ securityPolicy()?.effective?.pwdMaxAgeDays ?? '-' }} días</span
          >
          <span class="role-chip"
            >Default global: {{ securityPolicy()?.globalDefaults?.pwdMaxAgeDays ?? '-' }} días</span
          >
        </div>
      </div>
    </section>
  `,
  styleUrls: ['../app-detail-shared.css'],
})
export class AppDetailSecurityComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);

  @Input({ required: true }) appCode = '';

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
          const base = res.appOverride ?? res.effective;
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
          const base = res.appOverride ?? res.effective;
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
