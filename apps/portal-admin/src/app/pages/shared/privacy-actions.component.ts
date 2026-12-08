import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { AuthService } from '../../auth/auth.service';
import { AdminApiService, ErasurePreview } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/** The person's data rights: a copy of their data and the erasure of the account. */
@Component({
  standalone: true,
  selector: 'app-privacy-actions',
  imports: [FormsModule],
  template: `
    <div class="card">
      <h3>Descargar mis datos</h3>
      <p class="muted">
        Un archivo con lo que el servidor guarda sobre ti: cuenta, datos personales, roles, permisos
        dados, accesos de los últimos 180 días (con IP y navegador) y los registros de actividad
        sobre tu cuenta.
      </p>
      <button class="btn primary" type="button" (click)="download()" [disabled]="busy()">
        Descargar mis datos
      </button>
    </div>

    <div class="card">
      <h3>Qué guardamos y cuánto tiempo</h3>
      <ul class="list">
        <li>Tu usuario, correo y contraseña (cifrada): mientras tengas la cuenta.</li>
        <li>
          Intentos de acceso con IP y navegador: 180 días, para seguridad y reclamaciones legales.
        </li>
        <li>Registro de actividad de administración: 1 año.</li>
        <li>Datos personales opcionales y foto: hasta que los quites o borres la cuenta.</li>
        @if (preview()?.conservaRastro) {
          <li>
            Si eliminas la cuenta: tu nombre, usuario, último correo y tus accesos (IP, navegador y
            sesión) se guardan aparte, con acceso restringido, durante
            {{ preview()?.conservarDias }} días, para que la organización pueda defenderse ante una
            reclamación (RGPD art. 17.3.e).
          </li>
        }
      </ul>
    </div>

    <div class="card danger-zone">
      <h3>Eliminar mi cuenta</h3>
      @if (requested()) {
        <p role="status">
          Tu petición se ha enviado a la administración de {{ requested() }}. Te contactarán para
          completarla.
        </p>
      } @else if (preview()?.modo === 'REQUEST') {
        <p class="muted">
          Tu cuenta es de trabajo en {{ preview()?.aplicacionesPeticion?.join(', ') }}: al
          confirmar, se envía una petición de borrado a su administración en lugar de borrarla.
        </p>
      }
      @if (preview()?.pendiente?.length) {
        <p class="muted">Ya hay una petición pendiente.</p>
      }
      <p class="muted">
        Se cierran todas tus sesiones y se borran tus datos personales, factores de acceso, permisos
        y roles. La cuenta queda anonimizada y no se puede recuperar. Los accesos con IP se
        conservan hasta cumplir los 180 días. No se puede eliminar una cuenta con rol de
        administración.
      </p>
      <label class="field">
        <span>Escribe <strong>ELIMINAR</strong> para confirmar</span>
        <input class="input" name="confirmErase" autocomplete="off" [(ngModel)]="confirmation" />
      </label>
      <button
        class="btn danger"
        type="button"
        (click)="erase()"
        [disabled]="busy() || confirmation.trim() !== 'ELIMINAR'"
      >
        Eliminar mi cuenta
      </button>
    </div>

    @if (error()) {
      <p class="muted" role="alert">{{ error() }}</p>
    }
  `,
  styles: [
    `
      :host {
        display: flex;
        flex-direction: column;
        gap: 14px;
      }
      .card {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 18px;
        background: var(--surface);
        box-shadow: var(--shadow);
      }
      h3 {
        margin: 0 0 10px;
      }
      .muted {
        color: var(--muted);
      }
      .list {
        margin: 0;
        padding-left: 20px;
        color: var(--muted);
      }
      .danger-zone {
        border-color: var(--danger);
      }
      .field {
        display: flex;
        flex-direction: column;
        gap: 4px;
        margin: 10px 0;
        max-width: 320px;
      }
    `,
  ],
})
export class PrivacyActionsComponent implements OnChanges {
  private readonly api = inject(AdminApiService);
  private readonly auth = inject(AuthService);
  private readonly destroyRef = inject(DestroyRef);

  @Input({ required: true }) userId = '';

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  /** AR-8: what erasing would do and keep; null while unknown (the old text still applies). */
  readonly preview = signal<ErasurePreview | null>(null);
  /** Apps that received the request, when erasing became a request. */
  readonly requested = signal<string | null>(null);
  confirmation = '';

  ngOnChanges(): void {
    if (!this.userId) return;
    this.api
      .erasurePreview(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({ next: (p) => this.preview.set(p), error: () => this.preview.set(null) });
  }

  download(): void {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .dataExport(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (doc) => {
          const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
          const url = URL.createObjectURL(blob);
          const link = document.createElement('a');
          link.href = url;
          link.download = `mis-datos-${new Date().toISOString().slice(0, 10)}.json`;
          link.click();
          URL.revokeObjectURL(url);
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  erase(): void {
    if (this.busy() || this.confirmation.trim() !== 'ELIMINAR') return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .eraseAccount(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (result) => {
          this.busy.set(false);
          if (result.requested) {
            this.confirmation = '';
            this.requested.set(
              this.preview()?.aplicacionesPeticion?.join(', ') || (result.apps ?? []).join(', '),
            );
            return;
          }
          this.auth.sessionRevoked();
        },
        error: (err) => {
          this.error.set(
            (err as { status?: number })?.status === 409
              ? 'Esta cuenta tiene un rol de administración. Pide que se lo quiten antes de eliminarla.'
              : humanizeError(err),
          );
          this.busy.set(false);
        },
      });
  }
}
