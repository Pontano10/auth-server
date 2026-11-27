import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router } from '@angular/router';
import { map } from 'rxjs';
import { humanizeError } from '../../../utils/humanize-error';

import {
  Component,
  Input,
  OnChanges,
  SimpleChanges,
  computed,
  effect,
  inject,
  signal,
  untracked,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { PermissionsService } from '../../../core/permissions.service';
import {
  AdminApiService,
  AudienceResponse,
  ClientCreateRequest,
  ClientResponse,
} from '../../../services/admin-api.service';

import { SessionSecurityPanelComponent } from '../../shared/session-security-panel.component';
import { ClientFirstPartyPanelComponent } from '../../shared/client-first-party-panel.component';
import { ClientDpopPanelComponent } from '../../shared/client-dpop-panel.component';
import { ClientParPanelComponent } from '../../shared/client-par-panel.component';
import { ClientGroupModePanelComponent } from '../../shared/client-group-mode-panel.component';
import { AsvsPanelComponent } from '../../shared/asvs-panel.component';
import { ClientSecurityPanelComponent } from '../../shared/client-security-panel.component';
import { ScopeLadderComponent } from '../../shared/scope-ladder.component';
import { ScopeSourceComponent } from '../../shared/scope-source.component';

/**
 * Scopes de la API de administración por máquina (P2.15/P2.23). Solo sirven a un cliente
 * confidencial con client_credentials y la audiencia auth-server-machine:<APP>; cada uno abre un
 * tipo de operación sobre personas o grupos de su propia aplicación.
 */
type ClientTab = 'general' | 'auth' | 'tokens' | 'perms' | 'security' | 'access';

export const MACHINE_SCOPES = [
  {
    value: 'users.read',
    note: 'Máquina: leer personas',
    help: 'Lista y consulta las personas de esta aplicación, sus roles y sus atributos.',
  },
  {
    value: 'users.write',
    note: 'Máquina: alta y baja',
    help: 'Da de alta o edita personas de esta aplicación (sin fijar contraseñas) y las quita de ella. La cuenta global no se borra.',
  },
  {
    value: 'users.roles',
    note: 'Máquina: roles',
    help: 'Da o quita roles de esta aplicación a sus personas.',
  },
  {
    value: 'users.attributes',
    note: 'Máquina: atributos',
    help: 'Fija los atributos de esta aplicación en sus personas.',
  },
  {
    value: 'users.block',
    note: 'Máquina: bloquear',
    help: 'Bloquea o desbloquea a una persona solo en esta aplicación.',
  },
  {
    value: 'users.sessions.revoke',
    note: 'Máquina: cerrar sesiones',
    help: 'Cierra las sesiones de una persona en esta aplicación.',
  },
  {
    value: 'users.recovery',
    note: 'Máquina: recuperación',
    help: 'Envía a una persona el correo para elegir una contraseña nueva (si su correo está verificado).',
  },
  {
    value: 'users.invite',
    note: 'Máquina: invitar',
    help: 'Envía invitaciones a esta aplicación con uno de sus roles.',
  },
  {
    value: 'groups.read',
    note: 'Máquina: leer grupos',
    help: 'Lista los grupos de esta aplicación con sus atributos (por ejemplo, el pool de cada uno).',
  },
  {
    value: 'groups.write',
    note: 'Máquina: gestionar grupos',
    help: 'Crea grupos propiedad de esta aplicación y cambia su nombre, estado, roles y atributos.',
  },
  {
    value: 'groups.members',
    note: 'Máquina: miembros',
    help: 'Añade o quita personas de esta aplicación en sus grupos.',
  },
];

@Component({
  standalone: true,
  selector: 'app-detail-clients',
  imports: [
    AsvsPanelComponent,
    FormsModule,
    SessionSecurityPanelComponent,
    ClientSecurityPanelComponent,
    ClientFirstPartyPanelComponent,
    ClientDpopPanelComponent,
    ClientParPanelComponent,
    ClientGroupModePanelComponent,
    ScopeLadderComponent,
    ScopeSourceComponent,
  ],
  template: `
    <section class="stack">
      @if (!editing()) {
        <div class="card-surface section-box">
          <div class="row space">
            <h3>Clientes</h3>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="loadClients()"
                [disabled]="busy()"
              >
                Recargar
              </button>
              <button class="btn primary" type="button" (click)="newClient()" [disabled]="busy()">
                Nuevo cliente
              </button>
            </div>
          </div>
          @if (errorClients()) {
            <p class="muted">{{ errorClients() }}</p>
          }
          <table class="data-table client-table">
            <thead>
              <tr>
                <th>Cliente</th>
                <th>Tipo</th>
                <th>Scopes</th>
                <th>Tokens (acceso / refresco)</th>
              </tr>
            </thead>
            <tbody>
              @for (c of clients(); track c.clientId) {
                <tr
                  class="client"
                  tabindex="0"
                  (click)="openClient(c)"
                  (keydown.enter)="openClient(c)"
                  (keydown.space)="$event.preventDefault(); openClient(c)"
                  [class.selected]="selectedClient()?.clientId === c.clientId"
                >
                  <td>
                    <strong>{{ c.clientId }}</strong>
                  </td>
                  <td>{{ c.confidential ? 'Confidencial' : 'Público' }}</td>
                  <td class="muted">{{ c.scopes.join(', ') || 'N/A' }}</td>
                  <td class="muted">{{ c.accessTokenTtl }} s / {{ c.refreshTokenTtl }} s</td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="4" class="muted">Esta aplicación aún no tiene clientes.</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      } @else {
        <header class="page-header client-head">
          <div>
            <h1>
              {{ selectedClient()?.clientId || 'Nuevo cliente' }}
              @if (selectedClient(); as sc) {
                <span class="badge">{{ sc.confidential ? 'Confidencial' : 'Público' }}</span>
              }
            </h1>
            <p class="lead">
              @if (selectedClient()) {
                Cliente de la aplicación {{ appCode }}. Los valores vacíos heredan de la aplicación.
              } @else {
                Registra una aplicación web, móvil o backend que iniciará sesión con esta app.
              }
            </p>
          </div>
          @if (selectedClient() && isSuperadmin()) {
            <div class="actions">
              <button class="btn danger" type="button" (click)="deleteClient()" [disabled]="busy()">
                Eliminar
              </button>
            </div>
          }
        </header>
        <nav class="subtabs" aria-label="Secciones del cliente">
          @for (t of visibleFormTabs(); track t.id) {
            <button
              type="button"
              class="subtab"
              [attr.aria-current]="formTab() === t.id ? 'page' : null"
              (click)="formTab.set(t.id)"
            >
              {{ t.label }}
            </button>
          }
        </nav>
        @if (selectedClient(); as selected) {
          @if (isSuperadmin() && formTab() === 'security') {
            <div class="stack pane-outside">
              <app-scope-ladder
                here="CLIENT"
                [names]="{ APP: appCode, CLIENT: selected.clientId }"
              />
              <app-session-security-panel scope="client" [key]="selected.clientId" />
              <app-client-security-panel [clientId]="selected.clientId" />
              <app-client-dpop-panel [clientId]="selected.clientId" />
              <app-client-par-panel [clientId]="selected.clientId" />
              <app-asvs-panel scope="client" [key]="selected.clientId" />
            </div>
          }
          @if (isSuperadmin() && formTab() === 'access') {
            <div class="stack pane-outside">
              <app-client-first-party-panel
                [clientId]="selected.clientId"
                [confidential]="selected.confidential"
              />
              <app-client-group-mode-panel [clientId]="selected.clientId" />
            </div>
          }
        }
        <form
          class="card-surface form"
          (ngSubmit)="saveClient()"
          #clientForm="ngForm"
          [hidden]="!isFormTab()"
        >
          <fieldset class="form-fields" [disabled]="busy()">
            <div class="pane" [hidden]="formTab() !== 'general'">
              <div class="grid-two client-top-grid">
                <label class="field">
                  <span>ID de cliente</span>
                  <input
                    class="input"
                    name="clientId"
                    [(ngModel)]="clientModel.clientId"
                    required
                    [readonly]="!!selectedClient()"
                    placeholder="Ej: portal-admin-spa"
                  />
                </label>

                <div class="field span-two">
                  <span>Tipo de cliente</span>
                  <div class="type-grid">
                    <button
                      class="type-card"
                      type="button"
                      [class.active]="!clientModel.confidential"
                      (click)="setClientType('public')"
                      [disabled]="busy()"
                    >
                      <div class="type-top">
                        <strong>Público</strong>
                      </div>
                      <div class="type-middle muted small">SPA/móvil y PKCE y sin secreto</div>
                      <div
                        class="type-badges"
                        aria-label="Tecnologías típicas para cliente público"
                      >
                        <span class="type-badge">Angular</span>
                        <span class="type-badge">React</span>
                        <span class="type-badge">Android</span>
                      </div>
                    </button>
                    <button
                      class="type-card"
                      type="button"
                      [class.active]="clientModel.confidential"
                      (click)="setClientType('confidential')"
                      [disabled]="busy()"
                    >
                      <div class="type-top">
                        <strong>Confidencial</strong>
                      </div>
                      <div class="type-middle muted small">
                        Backend confidencial: secreto o clave privada
                      </div>
                      <div
                        class="type-badges"
                        aria-label="Tecnologías típicas para cliente confidencial"
                      >
                        <span class="type-badge">Spring</span>
                        <span class="type-badge">JSF</span>
                        <span class="type-badge">PHP</span>
                      </div>
                    </button>
                  </div>
                </div>
              </div>
              <label class="field">
                <span>Redirect URIs</span>
                <textarea
                  class="textarea"
                  rows="2"
                  [(ngModel)]="redirectUrisRaw"
                  name="redirectUris"
                ></textarea>
              </label>
              <label class="field">
                <span>Post logout URIs</span>
                <textarea
                  class="textarea"
                  rows="2"
                  [(ngModel)]="postLogoutUrisRaw"
                  name="postLogoutUris"
                ></textarea>
              </label>
              <label class="field">
                <span>URL de cierre de sesión por Back-Channel</span>
                <input
                  class="input"
                  type="url"
                  maxlength="512"
                  name="backchannelLogoutUri"
                  [(ngModel)]="clientModel.backchannelLogoutUri"
                  placeholder="https://aplicacion.example/logout"
                />
                <span class="muted small"
                  >La aplicación recibirá aquí el cierre de sesión. El destino debe estar autorizado
                  en el servidor.</span
                >
              </label>
              <label class="row gap small">
                <input
                  type="checkbox"
                  name="backchannelLogoutSessionRequired"
                  [(ngModel)]="clientModel.backchannelLogoutSessionRequired"
                  [disabled]="!clientModel.backchannelLogoutUri"
                />
                <span>La aplicación requiere el identificador de sesión (sid)</span>
              </label>
            </div>
            <div class="pane" [hidden]="formTab() !== 'auth'">
              <div class="grid-two">
                <div class="field mfa-field">
                  <span>Seguridad</span>
                  <div class="row gap mfa-inline">
                    <label class="row gap small toggle-label">
                      <span>Requiere MFA</span>
                      <span class="toggle">
                        <input
                          type="checkbox"
                          [(ngModel)]="clientModel.requireMfa"
                          name="requireMfa"
                          (change)="handleClientMfaToggle()"
                        />
                        <span class="toggle-slider"></span>
                      </span>
                    </label>
                    <label class="inline-select no-label">
                      <select
                        class="select"
                        name="clientMfaMethod"
                        [(ngModel)]="clientModel.mfaMethod"
                        [disabled]="!clientModel.requireMfa"
                        [required]="clientModel.requireMfa"
                        aria-label="Método MFA del cliente"
                      >
                        <option value="">Ninguno</option>
                        <option value="COORDINATE_CARD">Tarjeta de coordenadas</option>
                        <option value="WEBAUTHN">Passkey (WebAuthn)</option>
                        <option value="EMAIL_CODE">Código por email</option>
                      </select>
                    </label>
                  </div>
                </div>
              </div>

              @if (clientModel.confidential) {
                <label class="field">
                  <span>Autenticación en el token endpoint</span>
                  <select
                    class="select"
                    name="tokenEndpointAuthMethod"
                    [(ngModel)]="clientModel.tokenEndpointAuthMethod"
                    (change)="handleClientAuthMethodChange()"
                  >
                    <option value="client_secret_basic">Secreto por HTTP Basic</option>
                    <option value="client_secret_post">Secreto en el cuerpo</option>
                    <option value="private_key_jwt">JWT firmado con clave privada</option>
                  </select>
                  <span class="muted small"
                    >El método se fija por cliente. El servidor no acepta un método alternativo como
                    fallback.</span
                  >
                </label>
              }

              @if (
                clientModel.confidential &&
                (clientModel.tokenEndpointAuthMethod === 'client_secret_basic' ||
                  clientModel.tokenEndpointAuthMethod === 'client_secret_post')
              ) {
                <div class="field">
                  <div class="row space">
                    <span>Secreto del cliente</span>
                    <div class="row gap">
                      @if (!showClientSecretInput()) {
                        <label class="row gap small toggle-label">
                          <span>Avanzado: usar PKCE</span>
                          <span class="toggle">
                            <input
                              type="checkbox"
                              [(ngModel)]="clientModel.requirePkce"
                              name="requirePkceAdvanced"
                            />
                            <span class="toggle-slider"></span>
                          </span>
                        </label>
                      }
                      @if (selectedClient() && !showClientSecretInput()) {
                        <button
                          class="btn secondary"
                          type="button"
                          (click)="startClientSecretRotation()"
                          [disabled]="busy()"
                        >
                          Cambiar/rotar
                        </button>
                      }
                    </div>
                  </div>

                  @if (showClientSecretInput()) {
                    <div class="row gap">
                      <input
                        class="input"
                        name="secret"
                        type="password"
                        autocomplete="new-password"
                        [(ngModel)]="clientModel.secret"
                        [required]="!selectedClient() || rotatingClientSecret"
                        minlength="12"
                        placeholder="Introduce un secreto seguro"
                      />
                      <button
                        class="btn secondary"
                        type="button"
                        (click)="generateClientSecret()"
                        [disabled]="busy()"
                      >
                        Generar
                      </button>
                      <button
                        class="btn secondary"
                        type="button"
                        (click)="copyClientSecret()"
                        [disabled]="busy() || !clientModel.secret"
                      >
                        {{ secretCopied() ? 'Copiado' : 'Copiar' }}
                      </button>
                      <label class="row gap small toggle-label">
                        <span>Avanzado: usar PKCE</span>
                        <span class="toggle">
                          <input
                            type="checkbox"
                            [(ngModel)]="clientModel.requirePkce"
                            name="requirePkceAdvanced"
                          />
                          <span class="toggle-slider"></span>
                        </span>
                      </label>
                      @if (selectedClient()) {
                        <button
                          class="btn secondary"
                          type="button"
                          (click)="cancelClientSecretRotation()"
                          [disabled]="busy()"
                        >
                          Cancelar
                        </button>
                      }
                    </div>
                    @if (selectedClient()) {
                      <p class="muted small">
                        El secreto actual no se puede ver. Al guardar con un valor nuevo se
                        reemplaza.
                      </p>
                    }
                    <p class="muted small">
                      Copia el secreto antes de guardar. Se retirará del formulario al completar la
                      operación.
                    </p>
                  } @else {
                    <p class="muted small">
                      El secreto no se muestra. Usa "Cambiar/rotar" si necesitas reemplazarlo.
                    </p>
                  }
                </div>
              }

              @if (
                clientModel.confidential &&
                clientModel.tokenEndpointAuthMethod === 'private_key_jwt'
              ) {
                <div class="grid-two wide">
                  <label class="field">
                    <span>Algoritmo de firma de la assertion</span>
                    <select
                      class="select"
                      name="tokenEndpointAuthSigningAlg"
                      [(ngModel)]="clientModel.tokenEndpointAuthSigningAlg"
                      required
                    >
                      <option value="RS256">RS256 (RSA)</option>
                      <option value="PS256">PS256 (RSA-PSS)</option>
                      <option value="ES256">ES256 (P-256)</option>
                    </select>
                  </label>
                  <label class="field">
                    <span>JWK Set público del cliente</span>
                    <textarea
                      class="textarea"
                      rows="8"
                      name="clientJwks"
                      [(ngModel)]="clientModel.clientJwks"
                      maxlength="16384"
                      [required]="clientModel.tokenEndpointAuthMethod === 'private_key_jwt'"
                      spellcheck="false"
                      placeholder='{"keys":[{"kty":"RSA","kid":"rotacion-1","use":"sig","alg":"RS256","n":"...","e":"AQAB"}]}'
                    ></textarea>
                    <span class="muted small"
                      >Registra solo claves públicas. El servidor guarda este JWK Set localmente y
                      nunca consulta URL de claves enviadas en una assertion. Para rotar, añade la
                      clave nueva antes de empezar a firmar con su kid.</span
                    >
                  </label>
                </div>
              }
            </div>
            <div class="pane" [hidden]="formTab() !== 'tokens'">
              <div class="grid-two wide">
                <label class="field">
                  <span>Formato del access token</span>
                  <select
                    class="input"
                    name="clientTokenFormat"
                    [(ngModel)]="clientModel.accessTokenFormat"
                  >
                    <option value="INHERIT">Heredar de la aplicación</option>
                    <option value="OPAQUE">Opaco</option>
                    <option value="JWT">JWT firmado</option>
                  </select>
                  <app-scope-source
                    here="CLIENT"
                    [source]="
                      clientModel.accessTokenFormat && clientModel.accessTokenFormat !== 'INHERIT'
                        ? 'CLIENT'
                        : 'APP'
                    "
                  />
                  <span class="muted small"
                    >Afecta a próximas emisiones; el ID token siempre es un JWT firmado.</span
                  >
                </label>
                <label class="field">
                  <span>Identificador OIDC (sub)</span>
                  <select
                    class="input"
                    name="clientSubjectType"
                    [(ngModel)]="clientModel.subjectType"
                    [disabled]="subjectPolicyLocked()"
                    (ngModelChange)="onSubjectTypeChanged($event)"
                  >
                    <option value="public">Público</option>
                    <option value="pairwise">Pairwise por sector</option>
                  </select>
                  <span class="muted small">
                    Público reutiliza el identificador estable del usuario entre clientes. Pairwise
                    ofrece un alias diferente por sector y requiere configurar
                    OIDC_PAIRWISE_SUBJECT_SECRET en auth-server.
                  </span>
                  @if (subjectPolicyLocked()) {
                    <span class="muted small">
                      El tipo de sub y su sector efectivo quedan fijados después de emitir la
                      primera identidad; registra otro cliente para cambiarlos.
                    </span>
                  }
                </label>
                @if (clientModel.subjectType === 'pairwise') {
                  <label class="field span-two">
                    <span>URL del documento sector_identifier_uri (opcional)</span>
                    <input
                      class="input"
                      type="url"
                      maxlength="512"
                      name="sectorIdentifierUri"
                      [(ngModel)]="clientModel.sectorIdentifierUri"
                      placeholder="https://rp.example/oidc-sector.json"
                    />
                    <span class="muted small">
                      Debe ser HTTPS y servir un array JSON con todos los redirect URIs registrados.
                      Si se omite, todos los redirect URIs deben usar el mismo host.
                    </span>
                  </label>
                }
                <label class="field">
                  <span class="label-with-help">
                    <span>Duración access token (seg.)</span>
                    <span
                      class="help-icon"
                      title="Tiempo de validez del access token. Pasado este tiempo, el cliente necesitará renovarlo (normalmente usando el refresh token). Valor en segundos."
                      aria-label="Ayuda: duración del access token"
                      >i</span
                    >
                  </span>
                  <input
                    class="input"
                    type="number"
                    [(ngModel)]="clientModel.accessTokenTtl"
                    name="accessTtl"
                    min="1"
                    max="86400"
                    required
                  />
                </label>
                <label class="field">
                  <span class="label-with-help">
                    <span>Duración ID token (seg.)</span>
                    <span
                      class="help-icon"
                      title="Tiempo de validez del ID token (token de identidad OIDC). Valor en segundos."
                      aria-label="Ayuda: duración del ID token"
                      >i</span
                    >
                  </span>
                  <input
                    class="input"
                    type="number"
                    [(ngModel)]="clientModel.idTokenTtl"
                    name="idTtl"
                    min="1"
                    max="86400"
                    required
                  />
                </label>
                <label class="field">
                  <span class="label-with-help">
                    <span>Duración refresh token (seg.)</span>
                    <span
                      class="help-icon"
                      title="Tiempo máximo de validez del refresh token. Sirve para emitir nuevos access tokens sin reautenticar mientras esté vigente y no se revoque. Valor en segundos."
                      aria-label="Ayuda: duración del refresh token"
                      >i</span
                    >
                  </span>
                  <input
                    class="input"
                    type="number"
                    [(ngModel)]="clientModel.refreshTokenTtl"
                    name="refreshTtl"
                    min="1"
                    max="7776000"
                    required
                  />
                </label>
              </div>
            </div>
            <div class="pane" [hidden]="formTab() !== 'perms'">
              <div class="grid-two wide">
                <div class="field">
                  <span>Scopes</span>
                  <div class="pill-box">
                    @for (s of scopeOptions; track s.value) {
                      <label class="row gap small" [attr.title]="s.help">
                        <input
                          type="checkbox"
                          [checked]="isScopeChecked(s.value)"
                          (change)="toggleScope(s.value, $event)"
                          [disabled]="s.required"
                        />
                        <span>{{ s.value }}</span>
                        <span class="muted">{{ s.note }}</span>
                      </label>
                      <small class="muted perm-help">{{ s.help }}</small>
                    }
                  </div>
                </div>
                <div class="field">
                  <span>Grant types</span>
                  <div class="pill-box">
                    @for (g of grantOptions; track g.value) {
                      <label class="row gap small" [attr.title]="g.help">
                        <input
                          type="checkbox"
                          [checked]="isGrantChecked(g.value)"
                          (change)="toggleGrant(g.value, $event)"
                        />
                        <span>{{ g.value }}</span>
                        <span class="muted">{{ g.note }}</span>
                      </label>
                      <small class="muted perm-help">{{ g.help }}</small>
                    }
                  </div>
                </div>
              </div>
              <div class="field">
                <span>Audiencia del cliente (máximo una)</span>
                <div class="pill-box">
                  @for (a of audiences(); track a.id) {
                    <label class="row gap small">
                      <input
                        type="checkbox"
                        [checked]="isClientAudienceChecked(a.id)"
                        (change)="toggleClientAudience(a.id, $event)"
                      />
                      <span>{{ a.aud }}</span>
                      <span class="muted">{{ a.description || '' }}</span>
                    </label>
                  }
                  @if (!audiences().length) {
                    <p class="muted small">No hay audiencias para esta app.</p>
                  }
                </div>
              </div>
            </div>
            @if (errorClients()) {
              <p class="muted">{{ errorClients() }}</p>
            }
            <div class="row gap">
              <button class="btn primary" type="submit" [disabled]="clientForm.invalid || busy()">
                {{ selectedClient() ? 'Guardar' : 'Crear cliente' }}
              </button>
              <button class="btn secondary" type="button" (click)="backToList()">
                {{ selectedClient() ? 'Cerrar' : 'Cancelar' }}
              </button>
            </div>
          </fieldset>
        </form>
      }
    </section>
  `,
  styleUrls: ['../app-detail-shared.css'],
})
export class AppDetailClientsComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);

  @Input({ required: true }) appCode = '';

  readonly busy = signal(false);
  readonly clients = signal<ClientResponse[]>([]);
  readonly selectedClient = signal<ClientResponse | null>(null);
  readonly errorClients = signal<string | null>(null);
  readonly audiences = signal<AudienceResponse[]>([]);
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());

  readonly formTabs = [
    { id: 'general', label: 'General', form: true },
    { id: 'auth', label: 'Autenticación', form: true },
    { id: 'tokens', label: 'Tokens', form: true },
    { id: 'perms', label: 'Permisos', form: true },
    { id: 'security', label: 'Seguridad', form: false },
    { id: 'access', label: 'Grupos y consentimiento', form: false },
  ] as const;
  readonly formTab = signal<ClientTab>('general');
  /** The last two tabs save on their own and only exist once the client does. */
  readonly visibleFormTabs = computed(() =>
    this.formTabs.filter((t) => t.form || (this.selectedClient() && this.isSuperadmin())),
  );
  readonly isFormTab = computed(
    () => this.formTabs.find((t) => t.id === this.formTab())?.form ?? true,
  );

  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  /** ?client=<id> opens that client; ?client=new opens the empty form; none shows the list. */
  readonly clientParam = toSignal(
    this.route.queryParamMap.pipe(map((params) => params.get('client'))),
    { initialValue: null as string | null },
  );
  readonly editing = computed(() => this.clientParam() !== null);
  private lastParam: string | null | undefined;

  constructor() {
    effect(() => {
      const param = this.clientParam();
      const list = this.clients();
      untracked(() => {
        const changed = param !== this.lastParam;
        if (param === null) {
          if (changed && this.selectedClient()) this.resetClientForm();
        } else if (param === 'new') {
          if (changed) {
            this.resetClientForm();
            this.formTab.set('general');
          }
        } else if (this.selectedClient()?.clientId !== param) {
          const found = list.find((c) => c.clientId === param);
          if (found) {
            this.selectClient(found);
            this.formTab.set(this.initialTab());
          }
        }
        this.lastParam = param;
      });
    });
  }

  openClient(c: ClientResponse): void {
    this.setClientParam(c.clientId);
  }

  newClient(): void {
    this.setClientParam('new');
  }

  backToList(): void {
    this.setClientParam(null);
  }

  /** ?section=security|access|tokens|perms|auth opens that tab (links from other pages). */
  private initialTab(): ClientTab {
    const wanted = this.route.snapshot.queryParamMap.get('section');
    return this.formTabs.some((t) => t.id === wanted) ? (wanted as ClientTab) : 'general';
  }

  private setClientParam(client: string | null, replaceUrl = false): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { client, section: null },
      queryParamsHandling: 'merge',
      replaceUrl,
    });
  }

  rotatingClientSecret = false;
  readonly secretCopied = signal(false);
  clientModel: ClientCreateRequest = {
    clientId: '',
    secret: '',
    requirePkce: true,
    accessTokenFormat: 'INHERIT',
    subjectType: 'public',
    sectorIdentifierUri: '',
    confidential: false,
    accessTokenTtl: 900,
    idTokenTtl: 900,
    refreshTokenTtl: 2592000,
    requireMfa: false,
    mfaMethod: '',
    redirectUris: [],
    postLogoutRedirectUris: [],
    backchannelLogoutUri: '',
    backchannelLogoutSessionRequired: false,
    tokenEndpointAuthMethod: 'none',
    tokenEndpointAuthSigningAlg: 'RS256',
    clientJwks: '',
    scopes: ['openid', 'profile', 'email', 'offline_access'],
    grantTypes: ['authorization_code', 'refresh_token'],
  };
  redirectUrisRaw = '';
  postLogoutUrisRaw = '';
  scopeOptions = [
    {
      value: 'openid',
      note: 'Obligatorio',
      required: true,
      help: 'Obligatorio por el estándar OpenID Connect: es lo que convierte la petición en un inicio de sesión y hace que el cliente reciba un ID token con el identificador de la persona.',
    },
    {
      value: 'profile',
      note: 'Datos de perfil',
      help: 'Comparte el nombre, el nombre de usuario y, si la persona los rellenó, su idioma y su zona horaria.',
    },
    {
      value: 'email',
      note: 'Email',
      help: 'Comparte el correo electrónico y si está verificado.',
    },
    {
      value: 'phone',
      note: 'Teléfono',
      help: 'Comparte el teléfono, solo si la persona lo rellenó en su perfil.',
    },
    {
      value: 'attributes',
      note: 'Atributos',
      help: 'Incluye en el token los atributos personalizados que esta aplicación guarda sobre la persona (departamento, número de empleado…).',
    },
    {
      value: 'offline_access',
      note: 'Refresh tokens',
      help: 'Permite seguir renovando el acceso sin que la persona vuelva a iniciar sesión, mientras no se revoque. Requiere el grant refresh_token. Los roles no necesitan scope: siempre van en el token de la aplicación.',
    },
    ...MACHINE_SCOPES,
  ];
  grantOptions = [
    {
      value: 'authorization_code',
      note: 'Flujo PKCE/Code',
      help: 'Inicio de sesión de una persona: el cliente la redirige aquí y recibe un código que cambia por tokens (con PKCE). Es el flujo normal de web y móvil.',
    },
    {
      value: 'refresh_token',
      note: 'Renovar tokens',
      help: 'Permite cambiar un refresh token por un access token nuevo sin pedir la contraseña otra vez. Pide solo lo que el cliente necesita: sin él, la sesión del cliente termina cuando caduca el access token.',
    },
    {
      value: 'urn:ietf:params:oauth:grant-type:token-exchange',
      note: 'Intercambio de tokens',
      help: 'Permite que el cliente (confidencial) cambie el token de una persona por otro más limitado dirigido a otra de sus audiencias, para llamar a otra API en su nombre. No emite refresh ni ID token y el nuevo token nunca dura más que el original. Actívalo solo si el cliente llama a varias APIs.',
    },
  ];
  clientAudienceIds: number[] = [];

  ngOnChanges(changes: SimpleChanges): void {
    const change = changes['appCode'];
    if (!change || change.currentValue === change.previousValue) return;
    if (!this.appCode) return;
    this.resetClientForm();
    this.loadClients();
    this.loadAudiences();
  }

  loadClients(): void {
    if (!this.appCode) return;
    this.busy.set(true);
    this.errorClients.set(null);
    this.api
      .listClients(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => {
          this.clients.set(list);
          this.busy.set(false);
        },
        error: (err) => {
          this.errorClients.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  loadAudiences(): void {
    if (!this.appCode) return;
    this.api
      .listAudiences(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => this.audiences.set(list),
        error: (err) => this.errorClients.set(this.humanize(err)),
      });
  }

  selectClient(c: ClientResponse): void {
    if (this.busy()) return;
    this.selectedClient.set(c);
    this.rotatingClientSecret = false;
    this.clientModel = {
      clientId: c.clientId,
      secret: '',
      requirePkce: c.requirePkce,
      accessTokenFormat: c.accessTokenFormat ?? 'INHERIT',
      subjectType: c.subjectType ?? 'public',
      sectorIdentifierUri: c.sectorIdentifierUri ?? '',
      confidential: c.confidential,
      accessTokenTtl: c.accessTokenTtl,
      idTokenTtl: c.idTokenTtl,
      refreshTokenTtl: c.refreshTokenTtl,
      requireMfa: c.requireMfa,
      mfaMethod: this.normalizeMfaMethod(c.mfaMethod),
      redirectUris: [...c.redirectUris],
      postLogoutRedirectUris: [...c.postLogoutRedirectUris],
      backchannelLogoutUri: c.backchannelLogoutUri ?? '',
      backchannelLogoutSessionRequired: c.backchannelLogoutSessionRequired ?? false,
      tokenEndpointAuthMethod:
        c.tokenEndpointAuthMethod ?? (c.confidential ? 'client_secret_basic' : 'none'),
      tokenEndpointAuthSigningAlg: c.tokenEndpointAuthSigningAlg ?? 'RS256',
      clientJwks: c.clientJwks ?? '',
      scopes: [...c.scopes],
      grantTypes: [...c.grantTypes],
    };
    this.redirectUrisRaw = c.redirectUris.join('\n');
    this.postLogoutUrisRaw = c.postLogoutRedirectUris.join('\n');
    this.loadClientAudiences(c.clientId);
  }

  resetClientForm(): void {
    this.secretCopied.set(false);
    this.selectedClient.set(null);
    this.rotatingClientSecret = false;
    this.clientModel = {
      clientId: '',
      secret: '',
      requirePkce: true,
      accessTokenFormat: 'INHERIT',
      subjectType: 'public',
      sectorIdentifierUri: '',
      confidential: false,
      accessTokenTtl: 900,
      idTokenTtl: 900,
      refreshTokenTtl: 2592000,
      requireMfa: false,
      mfaMethod: '',
      redirectUris: [],
      postLogoutRedirectUris: [],
      backchannelLogoutUri: '',
      backchannelLogoutSessionRequired: false,
      tokenEndpointAuthMethod: 'none',
      tokenEndpointAuthSigningAlg: 'RS256',
      clientJwks: '',
      scopes: ['openid', 'profile', 'email', 'offline_access'],
      grantTypes: ['authorization_code', 'refresh_token'],
    };
    this.redirectUrisRaw = '';
    this.postLogoutUrisRaw = '';
    this.clientAudienceIds = [];
  }

  setClientType(type: 'public' | 'confidential'): void {
    if (type === 'public' && !this.clientModel.confidential) return;
    if (type === 'confidential' && this.clientModel.confidential) return;

    const wasConfidential = this.clientModel.confidential;

    if (type === 'public') {
      this.clientModel.confidential = false;
      this.clientModel.requirePkce = true;
      this.clientModel.secret = '';
      this.clientModel.tokenEndpointAuthMethod = 'none';
      this.rotatingClientSecret = false;
      return;
    }

    this.clientModel.confidential = true;
    this.clientModel.requirePkce = false;
    this.clientModel.tokenEndpointAuthMethod = 'client_secret_basic';
    this.rotatingClientSecret = !this.selectedClient() || !wasConfidential;
  }

  subjectPolicyLocked(): boolean {
    return !!this.selectedClient()?.subjectIdentifierIssued;
  }

  onSubjectTypeChanged(type: 'public' | 'pairwise'): void {
    if (type === 'public') this.clientModel.sectorIdentifierUri = '';
  }

  showClientSecretInput(): boolean {
    return (
      this.clientModel.confidential &&
      (this.clientModel.tokenEndpointAuthMethod === 'client_secret_basic' ||
        this.clientModel.tokenEndpointAuthMethod === 'client_secret_post') &&
      (!this.selectedClient() || this.rotatingClientSecret)
    );
  }

  handleClientAuthMethodChange(): void {
    const method = this.clientModel.tokenEndpointAuthMethod;
    if (method === 'private_key_jwt') {
      this.clientModel.secret = '';
      this.rotatingClientSecret = false;
      return;
    }
    const previousMethod = this.selectedClient()?.tokenEndpointAuthMethod;
    if (previousMethod === 'private_key_jwt' && this.selectedClient()) {
      this.rotatingClientSecret = true;
      this.clientModel.secret = '';
    }
  }

  startClientSecretRotation(): void {
    this.rotatingClientSecret = true;
    this.clientModel.secret = '';
  }

  cancelClientSecretRotation(): void {
    this.rotatingClientSecret = false;
    this.clientModel.secret = '';
  }

  generateClientSecret(): void {
    // 256 bits from the browser CSPRNG, without an insecure fallback or modulo bias.
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    this.clientModel.secret = Array.from(bytes, (value) =>
      value.toString(16).padStart(2, '0'),
    ).join('');
    this.secretCopied.set(false);
  }

  async copyClientSecret(): Promise<void> {
    if (!this.clientModel.secret || this.busy()) return;
    try {
      await navigator.clipboard.writeText(this.clientModel.secret);
      this.secretCopied.set(true);
    } catch {
      this.errorClients.set(
        'El navegador no permite copiar el secreto. Introduce uno que puedas conservar de forma segura.',
      );
    }
  }

  saveClient(): void {
    if (!this.appCode || this.busy()) return;
    if (this.clientAudienceIds.length > 1) {
      this.errorClients.set('Cada cliente admite una sola audiencia.');
      return;
    }
    if (this.clientModel.requireMfa && !this.clientModel.mfaMethod) {
      this.errorClients.set('Selecciona un método MFA.');
      return;
    }
    if (
      this.clientModel.scopes.includes('offline_access') &&
      !this.clientModel.grantTypes.includes('refresh_token')
    ) {
      this.errorClients.set('El scope offline_access requiere el grant refresh_token.');
      return;
    }

    if (!this.clientModel.confidential) {
      this.clientModel.requirePkce = true;
      this.clientModel.tokenEndpointAuthMethod = 'none';
      this.clientModel.secret = '';
      this.rotatingClientSecret = false;
    } else if (this.clientModel.tokenEndpointAuthMethod === 'private_key_jwt') {
      this.clientModel.secret = '';
      this.rotatingClientSecret = false;
    } else if (!this.rotatingClientSecret && this.selectedClient()) {
      this.clientModel.secret = '';
    }

    const payload: ClientCreateRequest = {
      ...this.clientModel,
      redirectUris: this.parseList(this.redirectUrisRaw),
      postLogoutRedirectUris: this.parseList(this.postLogoutUrisRaw),
      clientJwks:
        this.clientModel.tokenEndpointAuthMethod === 'private_key_jwt'
          ? this.clientModel.clientJwks.trim()
          : '',
      backchannelLogoutUri: this.clientModel.backchannelLogoutUri?.trim() ?? '',
      backchannelLogoutSessionRequired:
        !!this.clientModel.backchannelLogoutUri?.trim() &&
        !!this.clientModel.backchannelLogoutSessionRequired,
    };
    this.busy.set(true);
    this.errorClients.set(null);
    const { clientId, ...update } = payload;
    if (!update.secret) delete (update as { secret?: string }).secret;
    const obs = this.selectedClient()
      ? this.api.updateClient(clientId, update)
      : this.api.createClient(this.appCode, payload);
    obs.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (client) => {
        const others = this.clients().filter((c) => c.clientId !== client.clientId);
        this.clients.set([client, ...others]);
        this.selectedClient.set(client);
        if (this.clientParam() !== client.clientId) this.setClientParam(client.clientId, true);
        this.clientModel.tokenEndpointAuthMethod =
          client.tokenEndpointAuthMethod ?? (client.confidential ? 'client_secret_basic' : 'none');
        this.clientModel.tokenEndpointAuthSigningAlg =
          client.tokenEndpointAuthSigningAlg ?? 'RS256';
        this.clientModel.clientJwks = client.clientJwks ?? '';
        this.clientModel.secret = '';
        this.rotatingClientSecret = false;

        this.api
          .setClientAudiences(this.appCode, client.clientId, {
            audienceIds: this.clientAudienceIds,
          })
          .pipe(takeUntilDestroyed(this.destroyRef))
          .subscribe({
            next: (audiences) => {
              this.clientAudienceIds = audiences.map((a) => a.id);
              this.rotatingClientSecret = false;
              this.clientModel.secret = '';
              this.busy.set(false);
            },
            error: (err) => {
              this.errorClients.set(
                'El cliente se ha guardado, pero su audiencia no se ha actualizado. Revisa la selección y vuelve a guardar. ' +
                  this.humanize(err),
              );
              this.busy.set(false);
            },
          });
      },
      error: (err) => {
        this.errorClients.set(this.humanize(err));
        this.busy.set(false);
      },
    });
  }

  deleteClient(): void {
    if (!this.isSuperadmin()) {
      this.errorClients.set('No tienes permisos para eliminar clientes.');
      return;
    }
    const selected = this.selectedClient();
    if (!selected) return;
    if (!confirm(`Eliminar cliente ${selected.clientId}?`)) return;
    this.busy.set(true);
    this.errorClients.set(null);
    this.api
      .deleteClient(selected.clientId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.clients.set(this.clients().filter((c) => c.clientId !== selected.clientId));
          this.resetClientForm();
          this.busy.set(false);
          this.backToList();
        },
        error: (err) => {
          this.errorClients.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  isScopeChecked(value: string): boolean {
    return this.clientModel.scopes.includes(value);
  }

  toggleScope(value: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    if (checked) {
      if (!this.clientModel.scopes.includes(value)) {
        this.clientModel.scopes.push(value);
      }
    } else {
      this.clientModel.scopes = this.clientModel.scopes.filter(
        (s) => s !== value && value !== 'openid',
      );
    }
  }

  isGrantChecked(value: string): boolean {
    return this.clientModel.grantTypes.includes(value);
  }

  toggleGrant(value: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    if (checked) {
      if (!this.clientModel.grantTypes.includes(value)) {
        this.clientModel.grantTypes.push(value);
      }
    } else {
      this.clientModel.grantTypes = this.clientModel.grantTypes.filter((g) => g !== value);
    }
  }

  loadClientAudiences(clientId: string): void {
    if (!this.appCode) return;
    this.busy.set(true);
    this.api
      .clientAudiences(this.appCode, clientId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (audiences) => {
          this.clientAudienceIds = audiences.map((a) => a.id);
          this.busy.set(false);
        },
        error: (err) => {
          this.errorClients.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  isClientAudienceChecked(audienceId: number): boolean {
    return this.clientAudienceIds.includes(audienceId);
  }

  toggleClientAudience(audienceId: number, event: Event): void {
    this.clientAudienceIds = (event.target as HTMLInputElement).checked ? [audienceId] : [];
  }

  handleClientMfaToggle(): void {
    if (!this.clientModel.requireMfa) {
      this.clientModel.mfaMethod = '';
      return;
    }

    if (!this.clientModel.mfaMethod) {
      this.clientModel.mfaMethod = 'COORDINATE_CARD';
    }
  }

  private parseList(raw: string): string[] {
    return [
      ...new Set(
        raw
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean),
      ),
    ];
  }

  private normalizeMfaMethod(method?: string | null): string {
    if (!method || method === 'NONE') return '';
    return method;
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
