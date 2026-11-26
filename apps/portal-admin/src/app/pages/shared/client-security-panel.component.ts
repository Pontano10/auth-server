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
import { ScopeSourceComponent } from './scope-source.component';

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
  imports: [FormsModule, ScopeSourceComponent],
  template: `
    <section class="stack client-security">
      <div class="card-surface section-box">
        <div class="row space">
          <div>
            <h3>Bloqueos, caducidad y MFA del cliente</h3>
            <p class="muted">
              Deja un campo vacío para usar el valor de la aplicación. Los topes globales se aplican
              siempre.
            </p>
          </div>
          @if (view(); as v) {
            <span class="level-chip" [title]="levelHint(v.effective)"
              >Nivel de acceso: L{{ levelOf(v.effective) }}</span
            >
          }
        </div>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (view(); as v) {
          <table class="data-table settings-table">
            <thead>
              <tr>
                <th scope="col">Ajuste</th>
                <th scope="col">Aplicación</th>
                <th scope="col">Este cliente</th>
                <th scope="col">Se aplica</th>
              </tr>
            </thead>
            <tbody>
              @for (f of fields; track f.key) {
                <tr>
                  <th scope="row">
                    <label [for]="'cl-' + f.key">{{ f.label }}</label>
                  </th>
                  <td class="muted">{{ format(f.key, v.appEffective[f.key]) }}</td>
                  <td>
                    <input
                      class="input num"
                      type="number"
                      min="0"
                      placeholder="Heredar"
                      [id]="'cl-' + f.key"
                      [(ngModel)]="model[f.key]"
                      [name]="'cl_' + f.key"
                    />
                  </td>
                  <td>
                    <strong>{{ format(f.key, v.effective[f.key]) }}</strong>
                    <app-scope-source
                      here="CLIENT"
                      [source]="isOwn(v, f.key) ? 'CLIENT' : 'APP'"
                      [capped]="isOwn(v, f.key) && v.override?.[f.key] !== v.effective[f.key]"
                    />
                  </td>
                </tr>
              }
              <tr>
                <th scope="row"><label for="cl-require-mfa">MFA obligatorio</label></th>
                <td class="muted">{{ v.appEffective.requireMfa ? 'Sí' : 'No' }}</td>
                <td>
                  <select
                    id="cl-require-mfa"
                    class="select num-select"
                    [ngModel]="mfaValue()"
                    (ngModelChange)="setMfa($event)"
                    name="cl_requireMfa"
                  >
                    <option value="">Heredar</option>
                    <option value="yes">Exigir</option>
                    <option value="no">No exigir</option>
                  </select>
                </td>
                <td>
                  <strong>{{ v.effective.requireMfa ? 'Sí' : 'No' }}</strong>
                  <app-scope-source
                    here="CLIENT"
                    [source]="
                      v.override?.requireMfa !== null && v.override?.requireMfa !== undefined
                        ? 'CLIENT'
                        : 'APP'
                    "
                    [capped]="v.override?.requireMfa === false && !!v.effective.requireMfa"
                  />
                </td>
              </tr>
            </tbody>
          </table>
          <div class="row gap actions">
            <button class="btn primary" type="button" [disabled]="busy()" (click)="save()">
              Guardar
            </button>
            <button
              class="btn secondary"
              type="button"
              [disabled]="busy() || !v.hasOverride"
              (click)="reset()"
            >
              Volver a heredar todo
            </button>
          </div>
        }
      </div>
    </section>
  `,
  styles: [
    `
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
      .num {
        width: 110px;
      }
      .num-select {
        width: 140px;
      }
      td strong {
        margin-right: 8px;
      }
      .actions {
        margin-top: 14px;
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

  isOwn(v: ClientSecurityPolicyViewResponse, key: Field): boolean {
    const own = v.override?.[key];
    return own !== null && own !== undefined;
  }

  format(key: Field, value: number | null | undefined): string {
    if (value === null || value === undefined) return '—';
    if (key === 'pwdMaxAgeDays') return value === 0 ? 'No caduca' : `${value} días`;
    if (key === 'lockPwdMinutes' || key === 'lockMfaMinutes') return `${value} min`;
    return `${value}`;
  }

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
