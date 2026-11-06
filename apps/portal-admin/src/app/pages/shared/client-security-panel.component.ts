import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import {
  AdminApiService,
  ClientSecurityPolicyOverride,
  ClientSecurityPolicyViewResponse,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { accessLevel } from './access-level';

type Field =
  'maxPwdAttempts' | 'maxMfaAttempts' | 'lockPwdMinutes' | 'lockMfaMinutes' | 'pwdMaxAgeDays';

const num = (v: number | string | null | undefined): number | null =>
  v === null || v === undefined || v === '' ? null : Number(v);

/**
 * Limits of one client: password and MFA attempts, lockouts, password age and MFA requirement.
 * An empty field inherits the application's value; the global caps still apply on top.
 */
@Component({
  standalone: true,
  selector: 'app-client-security-panel',
  imports: [FormsModule],
  template: `
    <section class="stack client-security">
      <div class="card-surface section-box">
        <h3>Límites de acceso del cliente</h3>
        <p class="muted small">
          Precedencia: cliente, aplicación y global. Déjalos vacíos para heredar. Los topes globales
          se aplican siempre.
        </p>
        @if (error()) {
          <p class="muted">{{ error() }}</p>
        }
        @if (view(); as v) {
          <div class="grid-two">
            @for (f of fields; track f.key) {
              <label class="field">
                <span>{{ f.label }} (aplicación: {{ v.appEffective[f.key] }})</span>
                <input
                  class="input"
                  type="number"
                  min="0"
                  placeholder="Heredar"
                  [(ngModel)]="model[f.key]"
                  [name]="'cl_' + f.key"
                />
              </label>
            }
            <label class="field">
              <span
                >MFA obligatorio (aplicación: {{ v.appEffective.requireMfa ? 'sí' : 'no' }})</span
              >
              <select
                class="input"
                [ngModel]="mfaValue()"
                (ngModelChange)="setMfa($event)"
                name="cl_requireMfa"
              >
                <option value="">Heredar</option>
                <option value="yes">Exigir</option>
                <option value="no">No exigir</option>
              </select>
            </label>
          </div>
          <div class="row gap" style="margin-top: 12px; flex-wrap: wrap">
            <span class="role-chip" [title]="levelHint(v.effective)"
              >Nivel de acceso: L{{ levelOf(v.effective) }}</span
            >
            <span class="role-chip">Propios: {{ v.hasOverride ? 'sí' : 'no' }}</span>
            <span class="role-chip"
              >Efectivos: {{ v.effective.maxPwdAttempts }} intentos, bloqueo
              {{ v.effective.lockPwdMinutes }} min, caduca
              {{ v.effective.pwdMaxAgeDays || 'nunca' }}, MFA
              {{ v.effective.requireMfa ? 'sí' : 'no' }}</span
            >
          </div>
          <div class="row gap" style="margin-top: 12px">
            <button class="btn primary" type="button" [disabled]="busy()" (click)="save()">
              Guardar
            </button>
            <button
              class="btn"
              type="button"
              [disabled]="busy() || !v.hasOverride"
              (click)="reset()"
            >
              Volver a heredar
            </button>
          </div>
        }
      </div>
    </section>
  `,
})
export class ClientSecurityPanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) clientId = '';

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly view = signal<ClientSecurityPolicyViewResponse | null>(null);
  model: ClientSecurityPolicyOverride = {};

  readonly fields: { key: Field; label: string }[] = [
    { key: 'maxPwdAttempts', label: 'Intentos de contraseña' },
    { key: 'maxMfaAttempts', label: 'Intentos de MFA' },
    { key: 'lockPwdMinutes', label: 'Bloqueo por contraseña (min)' },
    { key: 'lockMfaMinutes', label: 'Bloqueo por MFA (min)' },
    { key: 'pwdMaxAgeDays', label: 'Caducidad (días)' },
  ];

  ngOnChanges(): void {
    if (this.clientId) this.load();
  }

  levelOf = (p: ClientSecurityPolicyViewResponse['effective']) => accessLevel(p).level;

  levelHint(p: ClientSecurityPolicyViewResponse['effective']): string {
    const m = accessLevel(p).missing;
    return m.length ? 'Para subir: ' + m.join('; ') : 'Nivel máximo';
  }

  mfaValue(): '' | 'yes' | 'no' {
    const v = this.model.requireMfa;
    return v == null ? '' : v ? 'yes' : 'no';
  }

  setMfa(value: '' | 'yes' | 'no'): void {
    this.model.requireMfa = value === '' ? null : value === 'yes';
  }

  save(): void {
    this.run(
      this.api.upsertClientSecurityPolicy(this.clientId, {
        maxPwdAttempts: num(this.model.maxPwdAttempts),
        maxMfaAttempts: num(this.model.maxMfaAttempts),
        lockPwdMinutes: num(this.model.lockPwdMinutes),
        lockMfaMinutes: num(this.model.lockMfaMinutes),
        pwdMaxAgeDays: num(this.model.pwdMaxAgeDays),
        requireMfa: this.model.requireMfa ?? null,
      }),
    );
  }

  reset(): void {
    this.busy.set(true);
    this.error.set(null);
    this.api
      .deleteClientSecurityPolicy(this.clientId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => this.load(),
        error: (err) => this.fail(err),
      });
  }

  private load(): void {
    this.run(this.api.getClientSecurityPolicy(this.clientId));
  }

  private run(call: ReturnType<AdminApiService['getClientSecurityPolicy']>): void {
    this.busy.set(true);
    this.error.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (res) => {
        this.view.set(res);
        this.model = { ...(res.override ?? {}) };
        this.busy.set(false);
      },
      error: (err) => this.fail(err),
    });
  }

  private fail(err: unknown): void {
    this.error.set(humanizeError(err));
    this.busy.set(false);
  }
}
