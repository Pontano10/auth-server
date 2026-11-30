import { Component, DestroyRef, computed, inject, output, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import {
  AdminApiService,
  ConfigClientDocument,
  ConfigDocument,
  ConfigImportResult,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

const KIND_LABELS: Record<string, string> = {
  APP: 'Aplicación',
  ROL: 'Rol',
  AUDIENCIA: 'Audiencia',
  ENDPOINT: 'Endpoint',
  CLIENTE: 'Cliente',
  CLIENTE_AUDIENCIAS: 'Audiencias del cliente',
  GRUPO: 'Grupo',
  MFA: 'Verificación en dos pasos',
  METODOS_INICIO: 'Métodos de inicio',
  SESION: 'Sesión',
};

const ACTION_LABELS: Record<string, string> = {
  CREAR: 'Crear',
  ACTUALIZAR: 'Actualizar',
};

/** Exports the configuration of all apps and imports it back after a preview. */
@Component({
  standalone: true,
  selector: 'app-config-transfer',
  imports: [FormsModule],
  template: `
    <div class="transfer">
      <div class="row gap">
        <button class="btn secondary" type="button" (click)="download()" [disabled]="busy()">
          Exportar configuración
        </button>
        <button class="btn secondary" type="button" (click)="picker.click()" [disabled]="busy()">
          Importar configuración
        </button>
        <input
          #picker
          class="file"
          type="file"
          accept="application/json,.json"
          aria-label="Fichero de configuración a importar"
          (change)="choose($event)"
        />
      </div>
      <p class="muted small">
        La copia incluye apps, roles, audiencias, endpoints y clientes, con su verificación en dos
        pasos, sus métodos de inicio y su sesión. La copia completa lleva además los ajustes
        globales, las exigencias por rol y los grupos con sus roles y atributos (sin miembros). No
        incluye secretos, usuarios ni claves. Al importar nunca se borra nada.
      </p>
      @if (message()) {
        <p class="ok" role="status">{{ message() }}</p>
      }
      @if (error()) {
        <p class="muted" role="alert">{{ error() }}</p>
      }
      @if (plan(); as result) {
        <section class="card preview" aria-label="Vista previa de la importación">
          <h3>Vista previa de «{{ fileName() }}»</h3>
          @if (!result.ok) {
            <p role="alert" class="problem">
              No se puede importar: {{ result.error || 'el documento no es válido.' }}
            </p>
          } @else {
            <p role="status">
              {{ counts().create }} por crear, {{ counts().update }} por actualizar,
              {{ counts().same }} sin cambios.
            </p>
          }
          @if (affected(); as mfa) {
            <div class="affected" role="region" aria-labelledby="mfa-affected-title">
              <p id="mfa-affected-title" class="problem" role="alert">
                <strong
                  >{{ mfa.afectadas }}
                  {{ mfa.afectadas === 1 ? 'cuenta no podrá entrar' : 'cuentas no podrán entrar' }}
                  con los métodos que tiene configurados.</strong
                >
              </p>
              <p id="mfa-affected-help" class="muted small">
                Al entrar se les pedirá un segundo paso con un método que todavía no tienen. Revisa
                la lista antes de aplicar; puedes cambiar el documento o avisarles antes.
                @if (mfa.incluyeTuCuenta) {
                  Tu cuenta está en la lista.
                }
              </p>
              @if (mfa.cuentas.length) {
                <ul class="accounts" tabindex="0" role="group" aria-label="Cuentas afectadas">
                  @for (name of mfa.cuentas; track name) {
                    <li>{{ name }}</li>
                  }
                </ul>
                @if (mfa.cuentas.length < mfa.afectadas) {
                  <p class="muted small">Y {{ mfa.afectadas - mfa.cuentas.length }} más.</p>
                }
              }
              <p class="confirm">
                <input
                  id="mfa-accept"
                  type="checkbox"
                  aria-describedby="mfa-affected-help"
                  [ngModel]="accepted()"
                  (ngModelChange)="accept($event)"
                  name="mfa-accept"
                />
                <label for="mfa-accept">Importar igualmente ({{ mfa.afectadas }})</label>
              </p>
              @if (acceptanceReset()) {
                <p class="muted small" role="status">
                  Se ha revisado de nuevo el documento: vuelve a marcar la casilla para confirmar.
                </p>
              }
            </div>
          }
          @if (changes().length) {
            <ul class="changes">
              @for (item of changes(); track $index) {
                <li>
                  <span class="badge" [class.warn]="item.accion === 'ACTUALIZAR'">{{
                    actionLabel(item.accion)
                  }}</span>
                  {{ kindLabel(item.tipo) }}: <strong>{{ item.clave }}</strong>
                </li>
              }
            </ul>
          }
          @if (secretClients().length) {
            <div class="secrets">
              <p class="muted small">
                Los clientes con secreto necesitan uno solo si son nuevos. Los que ya existen
                conservan el suyo.
              </p>
              @for (client of secretClients(); track client.clientId) {
                <label>
                  <span>Secreto de {{ client.clientId }}</span>
                  <input
                    class="input"
                    type="password"
                    autocomplete="new-password"
                    [name]="'secret-' + client.clientId"
                    [ngModel]="secrets()[client.clientId] ?? ''"
                    (ngModelChange)="setSecret(client.clientId, $event)"
                  />
                </label>
              }
            </div>
          }
          @if (affected() && !accepted()) {
            <p id="apply-help" class="muted small">
              Para aplicar, marca antes «Importar igualmente».
            </p>
          }
          <div class="row gap">
            <button class="btn secondary" type="button" (click)="preview()" [disabled]="busy()">
              Revisar de nuevo
            </button>
            <button
              class="btn primary"
              type="button"
              (click)="apply()"
              [attr.aria-describedby]="affected() && !accepted() ? 'apply-help' : null"
              [disabled]="
                busy() ||
                !result.ok ||
                counts().create + counts().update === 0 ||
                (!!affected() && !accepted())
              "
            >
              Aplicar cambios
            </button>
            <button class="btn secondary" type="button" (click)="cancel()" [disabled]="busy()">
              Cancelar
            </button>
          </div>
        </section>
      }
    </div>
  `,
  styles: [
    `
      :host {
        display: block;
      }
      .transfer {
        margin-bottom: 12px;
      }
      .row {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
      }
      .row.gap {
        gap: 8px;
      }
      .file {
        display: none;
      }
      .muted {
        color: var(--muted);
        margin: 6px 0 0;
      }
      .small {
        font-size: 0.85rem;
      }
      .ok {
        color: var(--ok);
        margin: 8px 0 0;
      }
      .problem {
        color: var(--danger);
      }
      .preview {
        margin-top: 12px;
      }
      .preview h3 {
        margin: 0 0 8px;
      }
      .changes {
        list-style: none;
        margin: 8px 0 12px;
        padding: 0;
        display: flex;
        flex-direction: column;
        gap: 6px;
        max-height: 260px;
        overflow: auto;
      }
      .secrets {
        margin-bottom: 12px;
      }
      .affected {
        margin: 8px 0 12px;
      }
      .accounts {
        margin: 4px 0;
        padding-left: 20px;
        max-height: 160px;
        overflow: auto;
      }
      .confirm {
        display: flex;
        align-items: center;
        gap: 8px;
        margin: 8px 0 0;
        min-height: 24px;
      }
      .confirm input {
        width: 24px;
        height: 24px;
        margin: 0;
      }
      .secrets label {
        display: flex;
        flex-direction: column;
        gap: 4px;
        margin-bottom: 8px;
        color: var(--muted);
      }
    `,
  ],
})
export class ConfigTransferComponent {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  /** Emitted after an import has been applied, so the list can reload. */
  readonly applied = output<void>();

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly message = signal<string | null>(null);
  readonly fileName = signal('');
  readonly plan = signal<ConfigImportResult | null>(null);
  readonly secrets = signal<Record<string, string>>({});
  /** The administrator accepts the accounts the preview lists (P2.26). */
  readonly accepted = signal(false);
  /** A new preview cleared an acceptance already given: say so instead of unticking in silence. */
  readonly acceptanceReset = signal(false);
  private readonly document = signal<ConfigDocument | null>(null);

  readonly counts = computed(() => {
    const actions = this.plan()?.acciones ?? [];
    return {
      create: actions.filter((a) => a.accion === 'CREAR').length,
      update: actions.filter((a) => a.accion === 'ACTUALIZAR').length,
      same: actions.filter((a) => a.accion === 'SIN_CAMBIOS').length,
    };
  });
  /** The MFA summary only when the import would leave someone without a way in. */
  readonly affected = computed(() => {
    const mfa = this.plan()?.mfa;
    return mfa && mfa.afectadas > 0 ? mfa : null;
  });
  readonly changes = computed(() =>
    (this.plan()?.acciones ?? []).filter((a) => a.accion !== 'SIN_CAMBIOS'),
  );
  readonly secretClients = computed<ConfigClientDocument[]>(() => {
    const method = (c: ConfigClientDocument) =>
      c.tokenEndpointAuthMethod ?? (c.confidential ? 'client_secret_basic' : 'none');
    return (this.document()?.apps ?? [])
      .flatMap((app) => app.clients ?? [])
      .filter((c) => c.confidential && method(c).startsWith('client_secret'));
  });

  kindLabel(kind: string): string {
    return KIND_LABELS[kind] ?? kind;
  }

  actionLabel(action: string): string {
    return ACTION_LABELS[action] ?? action;
  }

  accept(value: boolean): void {
    this.accepted.set(value);
    this.acceptanceReset.set(false);
  }

  setSecret(clientId: string, value: string): void {
    this.secrets.update((current) => ({ ...current, [clientId]: value }));
  }

  download(): void {
    this.busy.set(true);
    this.error.set(null);
    this.message.set(null);
    this.api
      .exportConfig()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (doc) => {
          const blob = new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' });
          const url = URL.createObjectURL(blob);
          const link = document.createElement('a');
          link.href = url;
          link.download = `configuracion-${new Date().toISOString().slice(0, 10)}.json`;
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

  async choose(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    this.error.set(null);
    this.message.set(null);
    try {
      const parsed = JSON.parse(await file.text()) as ConfigDocument;
      if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.apps)) {
        throw new Error('formato');
      }
      this.document.set(parsed);
      this.fileName.set(file.name);
      this.secrets.set({});
      this.preview();
    } catch {
      this.error.set('El fichero no es una exportación de configuración válida.');
    }
  }

  preview(): void {
    this.send(false);
  }

  apply(): void {
    this.send(true);
  }

  cancel(): void {
    this.plan.set(null);
    this.document.set(null);
    this.secrets.set({});
    this.accepted.set(false);
    this.acceptanceReset.set(false);
  }

  private send(apply: boolean): void {
    const document = this.document();
    if (!document) return;
    this.busy.set(true);
    this.error.set(null);
    // Only the accounts seen in this preview are accepted; a different set is refused (409).
    const accept = apply && this.accepted() ? this.affected()?.afectadas : undefined;
    const fingerprint = apply && this.accepted() ? this.affected()?.huella : undefined;
    this.api
      .importConfig(document, this.filledSecrets(), apply, accept, fingerprint)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (result) => {
          this.busy.set(false);
          if (apply) {
            this.message.set(
              `Importación aplicada: ${result.acciones.filter((a) => a.accion !== 'SIN_CAMBIOS').length} cambios.`,
            );
            this.cancel();
            this.applied.emit();
          } else {
            const hadAccepted = this.accepted();
            this.accepted.set(false);
            this.plan.set(result);
            this.acceptanceReset.set(hadAccepted && (result.mfa?.afectadas ?? 0) > 0);
          }
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  private filledSecrets(): Record<string, string> {
    const entries = Object.entries(this.secrets()).filter(([, value]) => value.trim() !== '');
    return Object.fromEntries(entries);
  }
}
