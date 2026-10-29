import { HttpClient, HttpErrorResponse, HttpHeaders } from '@angular/common/http';
import { Component, DestroyRef, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { AuthService } from '../../auth/auth.service';
import { PORTAL_CONFIG } from '../../auth/portal-config';

interface PasskeyEntry {
  id: string;
  label: string;
  backupEligible: boolean;
}

interface PasskeyCeremony {
  ceremonyId: string;
  publicKey: Record<string, unknown>;
}

class PasskeyApiError extends Error {
  constructor(
    readonly status: number,
    readonly path: string,
  ) {
    super(`La operación de passkeys respondió HTTP ${status}.`);
  }
}

@Component({
  standalone: true,
  selector: 'app-passkey-management',
  imports: [FormsModule],
  template: `
    <section class="passkeys" [attr.aria-busy]="busy()">
      <h2>Passkeys</h2>
      <p class="muted">
        Gestiona las llaves de acceso de tu cuenta. Para añadir o retirar una necesitas haberte
        autenticado hace menos de cinco minutos y, si ya tienes factores, volver a demostrar uno.
        Cada cambio cierra las sesiones y revoca los accesos existentes.
      </p>

      @if (!sameOrigin) {
        <div class="notice" role="note">
          <p>
            La gestión integrada requiere que el portal y el servidor de identidad compartan origen.
            En desarrollo local puedes continuar en la página segura del servidor.
          </p>
          <a class="button secondary" [href]="auth.passkeyManagementUrl()">
            Abrir gestión de passkeys
          </a>
        </div>
      } @else {
        @if (error()) {
          <p class="message error" role="alert" tabindex="-1">{{ error() }}</p>
        }
        @if (status()) {
          <p class="message" role="status" aria-live="polite" tabindex="-1">{{ status() }}</p>
        }

        <div class="actions">
          <button type="button" (click)="auth.login(true)" [disabled]="busy()">
            Volver a autenticarme
          </button>
          @if (credentials().length > 0 && !closed()) {
            <button type="button" (click)="verifyWithPasskey()" [disabled]="busy()">
              Verificar con una passkey
            </button>
          }
          <button type="button" (click)="load()" [disabled]="busy() || closed()">
            Actualizar lista
          </button>
        </div>

        @if (!closed()) {
          <div class="card">
            <h3>Inscribir una passkey</h3>
            <form (ngSubmit)="register()">
              <label for="passkey-label">Nombre</label>
              <input
                id="passkey-label"
                name="passkeyLabel"
                [(ngModel)]="label"
                maxlength="64"
                autocomplete="off"
                required
              />
              <label class="check">
                <input type="checkbox" name="passkeyEnforce" [(ngModel)]="enforce" />
                Exigir passkeys como segundo factor de mi cuenta
              </label>
              <p class="muted">
                Si activas esta opción, se pedirá una passkey como segundo factor en los accesos
                protegidos por MFA.
              </p>
              <button type="submit" [disabled]="busy() || !label.trim()">Inscribir passkey</button>
            </form>
          </div>

          <div class="card">
            <h3>Credenciales inscritas</h3>
            @if (!credentials().length) {
              <p class="muted">Todavía no tienes passkeys inscritas.</p>
            } @else {
              <ul>
                @for (credential of credentials(); track credential.id) {
                  <li>
                    <span>
                      <strong>{{ credential.label }}</strong>
                      <span class="muted">
                        —
                        {{
                          credential.backupEligible
                            ? 'admite sincronización'
                            : 'sin backup declarado'
                        }}
                      </span>
                    </span>
                    <button
                      class="danger"
                      type="button"
                      (click)="remove(credential)"
                      [disabled]="busy()"
                    >
                      Retirar {{ credential.label }}
                    </button>
                  </li>
                }
              </ul>
            }
          </div>
        }
      }
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
      }
      .passkeys {
        display: grid;
        gap: 14px;
      }
      h2,
      h3,
      p {
        margin-top: 0;
      }
      .muted {
        color: var(--muted);
      }
      .card,
      .notice {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 18px;
        background: var(--surface);
        box-shadow: var(--shadow);
      }
      .notice {
        background: var(--surface-2);
      }
      form {
        display: grid;
        gap: 10px;
      }
      input:not([type='checkbox']) {
        width: min(100%, 28rem);
        box-sizing: border-box;
        padding: 8px 10px;
        border: 1px solid var(--border);
        border-radius: 8px;
        background: var(--surface);
        color: var(--text);
      }
      .check {
        display: flex;
        align-items: flex-start;
        gap: 8px;
      }
      button,
      .button {
        width: fit-content;
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 8px 12px;
        background: var(--surface-2);
        color: var(--text);
        font: inherit;
        cursor: pointer;
      }
      button:disabled {
        cursor: not-allowed;
        opacity: 0.6;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
      }
      .danger {
        color: var(--danger);
        border-color: var(--danger);
      }
      .button {
        display: inline-block;
        text-decoration: none;
      }
      .message {
        margin-bottom: 0;
      }
      .error {
        color: var(--danger);
      }
      ul {
        list-style: none;
        margin: 0;
        padding: 0;
        display: grid;
        gap: 10px;
      }
      li {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 10px;
        border-top: 1px solid var(--border);
        padding-top: 10px;
      }
    `,
  ],
})
export class PasskeyManagementComponent {
  readonly auth = inject(AuthService);
  private readonly http = inject(HttpClient);
  private readonly destroyRef = inject(DestroyRef);
  private readonly config = inject(PORTAL_CONFIG);
  readonly credentials = signal<PasskeyEntry[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly status = signal<string | null>(null);
  readonly closed = signal(false);
  readonly sameOrigin = new URL(this.config.authServerBase).origin === window.location.origin;
  label = 'Mi passkey';
  enforce = true;
  private disposed = false;
  private abort: AbortController | null = null;

  constructor() {
    this.destroyRef.onDestroy(() => {
      this.disposed = true;
      this.abort?.abort();
      this.label = '';
    });
    if (this.sameOrigin) void this.load();
  }

  async load(): Promise<void> {
    if (!this.sameOrigin || this.closed()) return;
    await this.run(async () => {
      this.credentials.set(await this.request<PasskeyEntry[]>('/passkeys/list'));
    });
  }

  async verifyWithPasskey(): Promise<void> {
    await this.run(async () => {
      this.requireWebAuthn();
      const ceremony = await this.request<PasskeyCeremony>('/passkeys/authenticate/options', {});
      this.abort = new AbortController();
      const credential = (await navigator.credentials.get({
        publicKey: this.requestOptions(ceremony),
        signal: this.abort.signal,
      })) as PublicKeyCredential | null;
      if (!credential) throw new DOMException('La ceremonia se ha cancelado.', 'NotAllowedError');
      await this.request('/passkeys/authenticate/verify', {
        ceremonyId: ceremony.ceremonyId,
        credential: this.serialize(credential),
      });
      this.status.set('Passkey verificada. Ya puedes gestionar tus credenciales.');
    });
  }

  async register(): Promise<void> {
    const label = this.label.trim();
    if (!label || label.length > 64) return;
    await this.run(async () => {
      this.requireWebAuthn();
      const ceremony = await this.request<PasskeyCeremony>('/passkeys/register/options', {
        label,
        enforce: this.enforce,
      });
      this.abort = new AbortController();
      const credential = (await navigator.credentials.create({
        publicKey: this.creationOptions(ceremony),
        signal: this.abort.signal,
      })) as PublicKeyCredential | null;
      if (!credential) throw new DOMException('La ceremonia se ha cancelado.', 'NotAllowedError');
      const result = await this.request<{ reauthenticationRequired: boolean }>(
        '/passkeys/register/verify',
        { ceremonyId: ceremony.ceremonyId, credential: this.serialize(credential) },
      );
      if (result.reauthenticationRequired) {
        this.label = '';
        this.endSession(
          'Passkey inscrita. El servidor cerró tus sesiones y revocó los accesos; vuelve a autenticarte para continuar.',
        );
      } else {
        this.credentials.set(await this.request<PasskeyEntry[]>('/passkeys/list'));
        this.status.set('Passkey inscrita.');
      }
    });
  }

  async remove(credential: PasskeyEntry): Promise<void> {
    if (!window.confirm(`¿Retirar ${credential.label} y cerrar tus sesiones?`)) return;
    await this.run(async () => {
      const result = await this.request<{ reauthenticationRequired: boolean }>(
        `/passkeys/${encodeURIComponent(credential.id)}/remove`,
        {},
      );
      if (result.reauthenticationRequired) {
        this.endSession(
          'Passkey retirada. El servidor cerró tus sesiones y revocó los accesos; vuelve a autenticarte para continuar.',
        );
      } else {
        this.credentials.update((current) => current.filter((item) => item.id !== credential.id));
        this.status.set('Passkey retirada.');
      }
    });
  }

  private async run(work: () => Promise<void>): Promise<void> {
    if (this.busy() || this.disposed) return;
    this.busy.set(true);
    this.error.set(null);
    this.status.set(null);
    try {
      await work();
    } catch (error) {
      if (!this.disposed) this.error.set(this.messageFor(error));
    } finally {
      if (!this.disposed) this.busy.set(false);
    }
  }

  private request<T>(path: string, body?: unknown): Promise<T> {
    const url = new URL(
      path.replace(/^\//, ''),
      `${this.config.authServerBase.replace(/\/+$/, '')}/`,
    ).href;
    const headers =
      body === undefined
        ? undefined
        : new HttpHeaders({
            'Content-Type': 'application/json',
            'X-XSRF-TOKEN': this.csrfToken(),
          });
    return firstValueFrom(
      this.http
        .request<T>(body === undefined ? 'GET' : 'POST', url, {
          body,
          headers,
          redirect: 'error',
          withCredentials: true,
        })
        .pipe(takeUntilDestroyed(this.destroyRef)),
    ).catch((error: unknown) => {
      if (error instanceof HttpErrorResponse) throw new PasskeyApiError(error.status, path);
      throw error;
    });
  }

  private csrfToken(): string {
    const value = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/)?.[1];
    return value ? decodeURIComponent(value) : '';
  }

  private requireWebAuthn(): void {
    if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials)
      throw new Error('Este navegador no dispone de WebAuthn en un contexto seguro.');
  }

  private requestOptions(ceremony: PasskeyCeremony): PublicKeyCredentialRequestOptions {
    const options = { ...ceremony.publicKey };
    if (typeof options['challenge'] === 'string')
      options['challenge'] = this.decode(options['challenge']);
    if (Array.isArray(options['allowCredentials']))
      options['allowCredentials'] = this.decodeDescriptors(options['allowCredentials']);
    return options as unknown as PublicKeyCredentialRequestOptions;
  }

  private creationOptions(ceremony: PasskeyCeremony): PublicKeyCredentialCreationOptions {
    const options = { ...ceremony.publicKey };
    if (typeof options['challenge'] === 'string')
      options['challenge'] = this.decode(options['challenge']);
    if (options['user'] && typeof options['user'] === 'object') {
      const user = { ...(options['user'] as Record<string, unknown>) };
      if (typeof user['id'] === 'string') user['id'] = this.decode(user['id']);
      options['user'] = user;
    }
    if (Array.isArray(options['excludeCredentials']))
      options['excludeCredentials'] = this.decodeDescriptors(options['excludeCredentials']);
    return options as unknown as PublicKeyCredentialCreationOptions;
  }

  private decodeDescriptors(values: unknown[]): PublicKeyCredentialDescriptor[] {
    return values.map((value) => {
      const descriptor = { ...(value as Record<string, unknown>) };
      if (typeof descriptor['id'] === 'string') descriptor['id'] = this.decode(descriptor['id']);
      return descriptor as unknown as PublicKeyCredentialDescriptor;
    });
  }

  private decode(value: string): Uint8Array {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
    return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
  }

  private serialize(credential: PublicKeyCredential): string {
    const response = credential.response as AuthenticatorResponse & {
      attestationObject?: ArrayBuffer;
      authenticatorData?: ArrayBuffer;
      signature?: ArrayBuffer;
      userHandle?: ArrayBuffer | null;
      getTransports?: () => string[];
    };
    const wire: Record<string, unknown> = {
      clientDataJSON: this.encode(response.clientDataJSON),
    };
    for (const name of [
      'attestationObject',
      'authenticatorData',
      'signature',
      'userHandle',
    ] as const) {
      const value = response[name];
      if (value instanceof ArrayBuffer) wire[name] = this.encode(value);
    }
    if (response.getTransports) wire['transports'] = response.getTransports();
    return JSON.stringify({
      id: credential.id,
      rawId: this.encode(credential.rawId),
      type: credential.type,
      response: wire,
      clientExtensionResults: credential.getClientExtensionResults(),
    });
  }

  private encode(value: ArrayBuffer): string {
    return btoa(String.fromCharCode(...new Uint8Array(value)))
      .replace(/=/g, '')
      .replace(/\+/g, '-')
      .replace(/\//g, '_');
  }

  private messageFor(error: unknown): string {
    if (error instanceof PasskeyApiError) {
      if (error.status === 404) return 'Las passkeys no están habilitadas en este servidor.';
      if (error.status === 409) {
        return error.path.endsWith('/remove')
          ? 'Inscribe otra passkey antes de retirar la última requerida.'
          : 'Has alcanzado el límite de passkeys que admite tu cuenta.';
      }
      if (error.status === 429) return 'Espera unos segundos antes de solicitar otro reto.';
      if (error.status === 401 || error.status === 403)
        return 'Vuelve a autenticarte; si ya tienes factores, demuestra uno de nuevo.';
      return 'No se ha podido completar la operación. Actualiza el estado antes de repetir un cambio.';
    }
    if (error instanceof DOMException && ['NotAllowedError', 'AbortError'].includes(error.name))
      return 'La ceremonia se ha cancelado o ha caducado. Puedes iniciar otra.';
    if (error instanceof DOMException && error.name === 'InvalidStateError')
      return 'Este autenticador ya tiene una passkey inscrita. Usa otra llave o dispositivo.';
    return error instanceof Error ? error.message : 'No se ha podido verificar la passkey.';
  }

  private endSession(message: string): void {
    this.closed.set(true);
    this.credentials.set([]);
    this.status.set(message);
    this.auth.sessionRevoked(message);
  }
}
