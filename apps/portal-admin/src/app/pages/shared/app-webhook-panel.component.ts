import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { AdminApiService, AppWebhookResponse } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * Webhook de eventos de usuario de una aplicación (P2.14). Solo superadministrador; las
 * escrituras exigen step-up (el interceptor lo gestiona). El secreto se muestra una sola vez.
 */
@Component({
  standalone: true,
  selector: 'app-app-webhook-panel',
  imports: [FormsModule],
  template: `
    <section class="stack app-webhook">
      <div class="card-surface section-box">
        <h3>Eventos de usuario (webhook)</h3>
        <p class="muted small">
          Avisa a la aplicación, con un POST firmado, cuando una persona vinculada se bloquea,
          desbloquea, se elimina o cambia o verifica su correo. El cuerpo no lleva datos personales.
          Está apagado por defecto y el destino debe estar permitido por el operador.
        </p>
        @if (error()) {
          <p class="muted" role="alert">{{ error() }}</p>
        }
        @if (state(); as s) {
          <div class="row gap" style="flex-wrap: wrap">
            <span class="role-chip" data-testid="webhook-state"
              >Webhook: {{ s.enabled ? 'activo' : 'apagado' }}</span
            >
            @if (s.hasSecret) {
              <span class="role-chip" data-testid="webhook-has-secret">Secreto configurado</span>
            }
          </div>
          <label class="field">
            <span>URL de destino (HTTPS)</span>
            <input
              type="url"
              name="webhook-url"
              autocomplete="off"
              placeholder="https://aplicacion.example/eventos"
              [ngModel]="url()"
              (ngModelChange)="url.set($event)"
              [disabled]="busy()"
            />
          </label>
          <div class="row gap" style="flex-wrap: wrap">
            <button
              class="btn primary"
              type="button"
              data-testid="webhook-save"
              [disabled]="busy() || !url().trim()"
              (click)="save(true)"
            >
              {{ s.enabled ? 'Guardar' : 'Activar' }}
            </button>
            @if (s.enabled) {
              <button class="btn" type="button" [disabled]="busy()" (click)="save(false)">
                Apagar
              </button>
            }
            @if (s.url) {
              <button
                class="btn"
                type="button"
                data-testid="webhook-rotate"
                [disabled]="busy()"
                (click)="rotate()"
              >
                Rotar secreto
              </button>
            }
          </div>
        }
        @if (secret(); as value) {
          <div class="card-surface section-box" role="status" data-testid="webhook-secret-box">
            <p>
              <strong>Copia el secreto ahora: no se volverá a mostrar.</strong>
            </p>
            <code data-testid="webhook-secret">{{ value }}</code>
            @if (previousUntil()) {
              <p class="muted small">
                El secreto anterior sigue firmando hasta {{ previousUntil() }} para que la
                aplicación migre sin cortes.
              </p>
            }
            <button class="btn" type="button" (click)="dismissSecret()">Ya lo he guardado</button>
          </div>
        }
      </div>
    </section>
  `,
})
export class AppWebhookPanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) appCode = '';

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly state = signal<AppWebhookResponse | null>(null);
  readonly url = signal('');
  readonly secret = signal<string | null>(null);
  readonly previousUntil = signal<string | null>(null);

  ngOnChanges(): void {
    this.state.set(null);
    this.error.set(null);
    this.secret.set(null);
    if (!this.appCode) return;
    this.api
      .getAppWebhook(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => this.apply(res),
        error: (err) => this.error.set(humanizeError(err)),
      });
  }

  save(enabled: boolean): void {
    this.busy.set(true);
    this.error.set(null);
    this.api
      .setAppWebhook(this.appCode, enabled, this.url().trim())
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.apply(res);
          if (res.secret) {
            this.secret.set(res.secret);
            this.previousUntil.set(null);
          }
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  rotate(): void {
    this.busy.set(true);
    this.error.set(null);
    this.api
      .rotateAppWebhookSecret(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.secret.set(res.secret);
          this.previousUntil.set(res.previousValidUntil);
          this.state.update((s) => (s ? { ...s, hasSecret: true } : s));
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  dismissSecret(): void {
    this.secret.set(null);
    this.previousUntil.set(null);
  }

  private apply(res: AppWebhookResponse): void {
    this.state.set({ ...res, secret: null });
    this.url.set(res.url ?? '');
  }
}
