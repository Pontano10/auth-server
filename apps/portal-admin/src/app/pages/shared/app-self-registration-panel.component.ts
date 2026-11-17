import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { forkJoin } from 'rxjs';
import { AdminApiService, AppSelfRegistrationResponse } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * Registro abierto de una aplicación (P2.13): apagado por defecto. Solo superadministrador; la
 * escritura exige step-up (lo gestiona el interceptor). El rol por defecto es obligatorio y debe
 * ser de la propia aplicación: quien se registra recibe exactamente ese rol.
 */
@Component({
  standalone: true,
  selector: 'app-app-self-registration-panel',
  imports: [FormsModule],
  template: `
    <section class="stack app-self-registration">
      <div class="card-surface section-box">
        <h3>Registro abierto</h3>
        <p class="muted small">
          Permite que cualquier persona cree una cuenta desde el inicio de sesión de esta
          aplicación: confirma su correo con un enlace y después elige usuario y contraseña. Recibe
          solo el rol por defecto. Está apagado por defecto; elige un rol sin privilegios.
        </p>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (!loaded() && !error()) {
          <p class="muted small" role="status">Cargando…</p>
        }
        @if (loaded()) {
          <div class="row gap" style="flex-wrap: wrap">
            <span class="role-chip" data-testid="self-registration-state"
              >Registro abierto: {{ enabled() ? 'activo' : 'apagado' }}</span
            >
          </div>
          <label class="remember">
            <input
              type="checkbox"
              name="self-registration-enabled"
              [ngModel]="enabled()"
              (ngModelChange)="enabled.set($event)"
              [disabled]="busy()"
            />
            <span>Permitir el registro abierto</span>
          </label>
          <label class="field">
            <span>Rol por defecto</span>
            <select
              name="self-registration-role"
              [ngModel]="role()"
              (ngModelChange)="role.set($event)"
              [disabled]="busy()"
            >
              <option value="">— elige un rol —</option>
              @for (r of roleNames(); track r) {
                <option [value]="r">{{ r }}</option>
              }
            </select>
          </label>
          <label class="field">
            <span>Versión de los términos (opcional)</span>
            <input
              type="text"
              name="self-registration-terms-version"
              maxlength="64"
              autocomplete="off"
              [ngModel]="termsVersion()"
              (ngModelChange)="termsVersion.set($event)"
              [disabled]="busy()"
            />
          </label>
          <label class="field">
            <span>Dirección de los términos (HTTPS, opcional)</span>
            <input
              type="url"
              name="self-registration-terms-url"
              maxlength="500"
              autocomplete="off"
              [ngModel]="termsUrl()"
              (ngModelChange)="termsUrl.set($event)"
              [disabled]="busy()"
            />
          </label>
          <div class="row gap">
            <button
              class="btn primary"
              type="button"
              data-testid="self-registration-save"
              [disabled]="busy() || (enabled() && !role())"
              (click)="save()"
            >
              Guardar
            </button>
          </div>
          @if (enabled() && !role()) {
            <p class="muted small" data-testid="self-registration-hint">
              {{
                roleNames().length
                  ? 'Elige un rol por defecto para activar el registro.'
                  : 'Crea primero un rol sin privilegios en la pestaña Roles para poder activarlo.'
              }}
            </p>
          }
          <p class="muted small" role="status">{{ saved() ? 'Guardado.' : '' }}</p>
        }
      </div>
    </section>
  `,
})
export class AppSelfRegistrationPanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) appCode = '';

  readonly loaded = signal(false);
  readonly busy = signal(false);
  readonly saved = signal(false);
  readonly error = signal<string | null>(null);
  readonly roleNames = signal<string[]>([]);
  readonly enabled = signal(false);
  readonly role = signal('');
  readonly termsVersion = signal('');
  readonly termsUrl = signal('');

  ngOnChanges(): void {
    this.loaded.set(false);
    this.error.set(null);
    if (!this.appCode) return;
    forkJoin({
      config: this.api.getAppSelfRegistration(this.appCode),
      roles: this.api.listRoles(this.appCode),
    })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: ({ config, roles }) => {
          this.roleNames.set(roles.map((r) => r.name));
          this.apply(config);
          this.loaded.set(true);
        },
        error: (err) => this.error.set(humanizeError(err)),
      });
  }

  save(): void {
    this.busy.set(true);
    this.saved.set(false);
    this.error.set(null);
    this.api
      .setAppSelfRegistration(this.appCode, {
        enabled: this.enabled(),
        defaultRole: this.role() || null,
        termsVersion: this.termsVersion().trim() || null,
        termsUrl: this.termsUrl().trim() || null,
      })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.apply(res);
          this.busy.set(false);
          this.saved.set(true);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  private apply(c: AppSelfRegistrationResponse): void {
    this.enabled.set(c.enabled);
    this.role.set(c.defaultRole ?? '');
    this.termsVersion.set(c.termsVersion ?? '');
    this.termsUrl.set(c.termsUrl ?? '');
  }
}
