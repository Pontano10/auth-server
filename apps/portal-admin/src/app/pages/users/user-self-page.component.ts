import { MfaMethodsComponent } from '../shared/mfa-methods.component';
import { FactorRecoveryComponent } from '../shared/factor-recovery.component';
import { TotpComponent } from '../shared/totp.component';
import { FormsModule } from '@angular/forms';
import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import { Component, computed, inject, signal } from '@angular/core';
import { PermissionsService } from '../../core/permissions.service';
import { ActivatedRoute, Router } from '@angular/router';
import { map } from 'rxjs';

import { forkJoin } from 'rxjs';
import { AuthService } from '../../auth/auth.service';
import {
  AdminApiService,
  AppRolesResponse,
  ConsentResponse,
  EmailVerificationStatus,
  ReturnTarget,
  UserProfileResponse,
} from '../../services/admin-api.service';
import { UserSessionsComponent } from '../shared/user-sessions.component';
import { PersonalDataComponent } from '../shared/personal-data.component';
import { PrivacyActionsComponent } from '../shared/privacy-actions.component';
import { PasskeyManagementComponent } from '../shared/passkey-management.component';
import { AccountReviewComponent } from '../shared/account-review.component';
import { humanizeError, recoveryError } from '../../utils/humanize-error';
import { AppDatePipe } from '../../core/app-date.pipe';
import { MeService } from '../../core/me.service';

type SelfTab =
  'summary' | 'personal' | 'email' | 'security' | 'passkeys' | 'sessions' | 'consents' | 'privacy';

@Component({
  standalone: true,
  selector: 'app-user-self-page',
  imports: [
    MfaMethodsComponent,
    UserSessionsComponent,
    FormsModule,
    FactorRecoveryComponent,
    TotpComponent,
    AppDatePipe,
    PersonalDataComponent,
    PrivacyActionsComponent,
    PasskeyManagementComponent,
    AccountReviewComponent,
  ],
  template: `
    <section class="wrapper">
      <header class="page-head">
        <h1>Mi perfil</h1>
        <p class="muted">
          Tus datos, la seguridad de tu cuenta y los accesos que has dado a otras aplicaciones.
        </p>
      </header>

      @if (returnTarget(); as rt) {
        <aside
          class="card return-banner"
          data-testid="return-banner"
          aria-labelledby="return-banner-title"
          [style.--return-accent]="rt.branding.color || null"
        >
          @if (rt.branding.logo) {
            <img class="return-logo" [src]="rt.branding.logo" alt="" width="40" height="40" />
          }
          <div class="return-text">
            <p id="return-banner-title" class="name">Vienes de {{ returnName() }}</p>
            <p class="muted small">Cuando termines, vuelve a la aplicación para seguir.</p>
          </div>
          <a class="btn primary" data-testid="return-link" [href]="rt.url">
            Volver a {{ returnName() }}
          </a>
        </aside>
      }

      <div class="card identity">
        <div class="avatar" aria-hidden="true">
          @if (me.photo(); as src) {
            <img [src]="src" alt="" />
          } @else {
            {{ me.initials() }}
          }
        </div>
        <div class="who">
          <p class="name">{{ profile()?.username || auth.username() || 'Usuario' }}</p>
          @if (profile()?.email; as email) {
            <p class="muted">{{ email }}</p>
          }
          <div class="chips">
            @if (profile()) {
              <span
                class="badge"
                [class.ok]="profile()?.enabled"
                [class.danger]="!profile()?.enabled"
              >
                {{ profile()?.enabled ? 'Cuenta activa' : 'Cuenta bloqueada' }}
              </span>
              <span
                class="badge"
                [class.ok]="verification()?.verified"
                [class.warn]="!verification()?.verified"
              >
                {{ verification()?.verified ? 'Email verificado' : 'Email sin verificar' }}
              </span>
              <span class="badge" [class.ok]="profile()?.requireMfa">
                {{ profile()?.requireMfa ? 'Segundo factor activado' : 'Sin segundo factor' }}
              </span>
            }
          </div>
          @if (isStaff() && auth.userId()) {
            <p class="muted small id-line">
              ID de usuario: <code>{{ auth.userId() }}</code>
            </p>
          }
        </div>
        <button
          class="btn secondary"
          type="button"
          (click)="loadAll()"
          [disabled]="busy() || !auth.userId()"
        >
          Recargar
        </button>
      </div>
      @if (error()) {
        <p class="muted" role="alert" aria-atomic="true">{{ error() }}</p>
      }

      <nav class="subtabs" aria-label="Secciones del perfil">
        @for (t of tabs; track t.id) {
          <button
            type="button"
            class="subtab"
            [class.active]="tab() === t.id"
            [attr.aria-current]="tab() === t.id ? 'page' : null"
            (click)="selectTab(t.id)"
          >
            {{ t.label }}
          </button>
        }
      </nav>

      @if (tab() === 'summary' && profile(); as p) {
        <app-account-review
          [userId]="p.userId"
          [hasEmail]="!!p.email"
          [emailVerified]="!!verification()?.verified"
          [requireMfa]="p.requireMfa"
          [consents]="consents().length"
          (goto)="selectTab($event)"
        />
        <div class="cards">
          <div class="card">
            <h3>Tu cuenta</h3>
            <dl class="facts">
              <dt>Nombre de usuario</dt>
              <dd>{{ p.username }}</dd>
              <dt>Correo</dt>
              <dd>{{ p.email || 'Sin correo' }}</dd>
              <dt>Estado</dt>
              <dd>{{ p.enabled ? 'Activa' : 'Bloqueada' }}</dd>
            </dl>
            <button class="btn secondary" type="button" (click)="selectTab('email')">
              Gestionar correo
            </button>
          </div>
          <div class="card">
            <h3>Cómo entras</h3>
            <dl class="facts">
              <dt>Segundo factor</dt>
              <dd>
                {{
                  p.requireMfa ? 'Activado' + (p.mfaMethod ? ' (' + p.mfaMethod + ')' : '') : 'No'
                }}
              </dd>
              <dt>Passkeys</dt>
              <dd>Entrar sin contraseña con tu huella, tu cara o una llave</dd>
            </dl>
            <div class="row gap wrap">
              <button class="btn secondary" type="button" (click)="selectTab('security')">
                Seguridad
              </button>
              <button class="btn secondary" type="button" (click)="selectTab('passkeys')">
                Gestionar passkeys
              </button>
            </div>
          </div>
          <div class="card">
            <h3>Tus accesos</h3>
            <dl class="facts">
              <dt>Aplicaciones con permiso</dt>
              <dd>{{ consents().length }}</dd>
            </dl>
            <div class="row gap wrap">
              <button class="btn secondary" type="button" (click)="selectTab('sessions')">
                Ver sesiones
              </button>
              <button class="btn secondary" type="button" (click)="selectTab('consents')">
                Ver permisos
              </button>
              <a class="btn secondary" [href]="auth.linkedAccountsUrl()">Cuentas vinculadas</a>
            </div>
          </div>
          @if (isStaff() && roles().length) {
            <div class="card">
              <h3>Roles por app</h3>
              <ul class="role-list">
                @for (r of roles(); track r.appCode) {
                  <li>
                    <strong>{{ r.appCode }}</strong>
                    <span>{{ r.roles.join(', ') || 'Sin roles' }}</span>
                  </li>
                }
              </ul>
            </div>
          }
        </div>
      }

      @if (tab() === 'personal' && auth.userId(); as id) {
        <div class="card">
          <h3>Datos personales</h3>
          <app-personal-data [userId]="id" [editable]="true" [initial]="initial()" />
        </div>
      }

      @if (tab() === 'privacy' && auth.userId(); as id) {
        <app-privacy-actions [userId]="id" />
      }

      @if (tab() === 'email' && profile()) {
        <div class="cards">
          <div class="card">
            <h3>Verificación del correo</h3>
            <p class="current-email">{{ profile()?.email || 'Sin correo' }}</p>
            <p aria-live="polite">
              <span
                class="badge"
                [class.ok]="verification()?.verified"
                [class.warn]="!verification()?.verified"
                >{{ verification()?.verified ? 'Correo verificado' : 'Correo sin verificar' }}</span
              >
            </p>
            @if (verification()?.verifiedAt) {
              <p class="muted">Verificado el {{ verification()?.verifiedAt }}</p>
            }
            @if (!verification()?.verified && profile()?.email) {
              <p class="muted">
                Te enviaremos un código de ocho dígitos para comprobar que el correo es tuyo.
              </p>
              <button
                class="btn primary"
                type="button"
                (click)="requestVerification()"
                [disabled]="busy()"
              >
                {{ verification()?.challengeId ? 'Reenviar código' : 'Solicitar código' }}
              </button>
            }
            @if (verification()?.challengeId) {
              <p class="muted">
                El código caduca el {{ verification()?.expiresAt }}. El reenvío invalida el
                anterior.
              </p>
              <form class="form" (ngSubmit)="confirmVerification()">
                <label class="field"
                  ><span>Código de ocho dígitos</span>
                  <input
                    class="input"
                    name="verificationCode"
                    [(ngModel)]="verificationCode"
                    inputmode="numeric"
                    autocomplete="one-time-code"
                    pattern="[0-9]{8}"
                    maxlength="8"
                    required
                /></label>
                <div>
                  <button
                    class="btn primary"
                    type="submit"
                    [disabled]="busy() || !validVerificationCode()"
                  >
                    Confirmar correo
                  </button>
                </div>
              </form>
            }
          </div>

          <div class="card">
            <h3>Cambiar de correo</h3>
            <form class="form" (ngSubmit)="changeEmail()">
              <label class="field"
                ><span>Nuevo correo</span>
                <input
                  class="input"
                  name="newEmail"
                  type="email"
                  [(ngModel)]="newEmail"
                  maxlength="254"
                  required
              /></label>
              <p class="muted">
                Al cambiar la dirección se pierde la verificación y se cierran todas tus sesiones.
              </p>
              <div>
                <button
                  class="btn danger"
                  type="submit"
                  [disabled]="busy() || !newEmail.trim() || newEmail.trim() === profile()?.email"
                >
                  Cambiar correo y cerrar sesiones
                </button>
              </div>
            </form>
          </div>

          <div class="card note-card">
            <h3>Antes de empezar</h3>
            <p class="muted">
              Pedir un código o cambiar la dirección requiere haber iniciado sesión hace menos de
              cinco minutos. Si el correo es uno de tus factores de entrada, cambiarlo exige además
              un segundo factor reciente.
            </p>
            <button
              class="btn secondary"
              type="button"
              (click)="auth.login(true)"
              [disabled]="busy()"
            >
              Volver a autenticarme
            </button>
          </div>
        </div>
      }

      @if (tab() === 'security' && auth.userId(); as id) {
        <app-mfa-methods
          [userId]="id"
          [emailVerified]="!!verification()?.verified"
          (goto)="selectTab($event)"
        />
        <div id="totp-setup" tabindex="-1">
          <app-totp [userId]="id" />
        </div>
        <app-factor-recovery [userId]="id" />
      }

      @if (tab() === 'passkeys') {
        <app-passkey-management />
      }

      @if (tab() === 'sessions' && auth.userId(); as userId) {
        @if (auth.sessionLimits(); as limits) {
          <div class="card">
            <h3>Tu sesión en este portal</h3>
            <p class="muted">
              Se aplica siempre el tiempo más corto entre el perfil de sesión del portal y el tope
              del servidor.
            </p>
            <dl class="facts">
              <dt>Se cierra sin actividad tras</dt>
              <dd>
                {{ duration(limits.idleSeconds) }}
                <span class="muted">({{ limitSource(limits.idleSource) }})</span>
              </dd>
              <dt>Duración máxima</dt>
              <dd>
                {{ duration(limits.absoluteSeconds) }}
                <span class="muted">({{ limitSource(limits.absoluteSource) }})</span>
              </dd>
              <dt>Tope del servidor</dt>
              <dd>
                {{ duration(limits.environmentIdleSeconds) }} sin actividad,
                {{ duration(limits.environmentAbsoluteSeconds) }} como máximo
              </dd>
              @if (auth.sessionExpiresAt(); as expires) {
                <dt>Esta sesión termina</dt>
                <dd>{{ expires | appDate: 'dd/MM/yyyy HH:mm' }}</dd>
              }
            </dl>
          </div>
        }
        <div class="card"><app-user-sessions [userId]="userId" [simple]="!isStaff()" /></div>
      }

      @if (tab() === 'consents') {
        <div class="card">
          <h3>Permisos dados a aplicaciones</h3>
          <p class="muted">
            Las aplicaciones a las que has autorizado a usar tu cuenta y lo que pueden ver.
          </p>
          @if (!consents().length) {
            <p class="muted">No has dado permiso a ninguna aplicación.</p>
          }
          <div class="table-scroll">
            @if (consents().length) {
              <table class="data-table">
                <thead>
                  <tr>
                    <th scope="col">Aplicación</th>
                    <th scope="col">Puede acceder a</th>
                    <th scope="col">Desde</th>
                    <th scope="col"><span class="sr-only">Acciones</span></th>
                  </tr>
                </thead>
                <tbody>
                  @for (c of consents(); track c.clientId) {
                    <tr>
                      <td>
                        <strong>{{ c.clientId }}</strong>
                      </td>
                      <td class="muted">{{ c.scopes.join(', ') || 'N/A' }}</td>
                      <td class="muted nowrap">{{ c.createdAt | appDate: 'dd/MM/yyyy HH:mm' }}</td>
                      <td class="end">
                        <button
                          class="btn danger sm"
                          type="button"
                          (click)="revokeConsent(c.clientId)"
                          [disabled]="busy()"
                        >
                          Revocar
                        </button>
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            }
          </div>
        </div>
      }
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
        color: var(--text);
      }
      .return-banner {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 12px 16px;
        margin-bottom: 16px;
        border-inline-start: 4px solid var(--return-accent, var(--accent));
      }
      .return-banner .return-text {
        flex: 1 1 16rem;
        min-inline-size: 0;
      }
      .return-banner p {
        margin: 0;
      }
      .return-logo {
        border-radius: 8px;
        object-fit: contain;
      }
      .wrapper {
        max-width: 1100px;
        margin: 0 auto;
      }
      header {
        margin-bottom: 20px;
      }
      .eyebrow {
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--accent);
        font-weight: 700;
        font-size: 0.85rem;
        margin: 0 0 8px 0;
      }
      h1 {
        margin: 0 0 10px 0;
      }
      .muted {
        color: var(--muted);
        margin: 0;
      }
      select,
      input {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 8px 10px;
        color: var(--text);
      }
      .row {
        display: flex;
        align-items: center;
      }
      .row.gap {
        gap: 12px;
      }
      code {
        background: var(--surface-2);
        padding: 2px 6px;
        border-radius: 6px;
        color: var(--accent);
      }
      .pill-bar {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
        gap: 10px;
        margin: 20px 0;
      }
      .pill {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 12px;
        background: var(--surface-2);
      }
      .pill.danger {
        border-color: var(--danger);
        background: var(--danger-soft);
      }
      .pill .label {
        display: block;
        color: var(--muted);
        font-size: 0.85rem;
      }
      .identity {
        display: flex;
        align-items: center;
        gap: 16px;
        flex-wrap: wrap;
      }
      .avatar {
        width: 56px;
        height: 56px;
        border-radius: 50%;
        background: var(--accent-soft);
        color: var(--accent);
        font-weight: 700;
        font-size: 1.5rem;
        display: grid;
        place-items: center;
        overflow: hidden;
      }
      .avatar img {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }
      .who {
        flex: 1;
        min-width: 200px;
      }
      .name {
        margin: 0;
        font-size: 1.15rem;
        font-weight: 700;
      }
      .chips {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        margin-top: 8px;
      }
      .id-line {
        margin-top: 8px;
      }
      .cards {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(min(300px, 100%), 1fr));
        gap: 14px;
        align-items: start;
      }
      .cards .card {
        margin-bottom: 0;
      }
      .cards h3,
      .card h3 {
        margin: 0 0 10px;
      }
      .facts {
        display: grid;
        grid-template-columns: max-content 1fr;
        gap: 6px 16px;
        margin: 0 0 14px;
      }
      .facts dt {
        color: var(--muted);
      }
      .facts dd {
        margin: 0;
      }
      .current-email {
        font-size: 1.05rem;
        font-weight: 600;
        margin: 0 0 8px;
      }
      .form {
        display: flex;
        flex-direction: column;
        gap: 12px;
        margin-top: 12px;
      }
      .field {
        display: flex;
        flex-direction: column;
        gap: 4px;
      }
      .row.wrap {
        flex-wrap: wrap;
      }
      .small {
        font-size: 0.85rem;
      }
      .nowrap {
        white-space: nowrap;
      }
      .end {
        text-align: right;
      }
      .card {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 18px;
        background: var(--surface);
        box-shadow: var(--shadow);
        margin-bottom: 14px;
      }
      .endpoint-list {
        list-style: none;
        margin: 14px 0 0 0;
        padding: 0;
        display: flex;
        flex-direction: column;
        gap: 12px;
      }
      .endpoint-list li {
        display: grid;
        grid-template-columns: 90px 1fr;
        gap: 12px;
        align-items: start;
      }
      .method {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        font-weight: 700;
        font-size: 0.85rem;
        padding: 6px 10px;
        border-radius: var(--radius);
        color: var(--bg);
        background: var(--muted);
      }
      .method.get {
        background: var(--ok);
      }
      .method.post {
        background: var(--accent);
      }
      .method.delete {
        background: var(--danger);
      }
      .note {
        margin: 4px 0 0 0;
        color: var(--muted);
        font-size: 0.95rem;
      }
      .role-list {
        list-style: none;
        padding: 0;
        display: flex;
        flex-direction: column;
        gap: 8px;
      }
      .role-list li {
        display: flex;
        justify-content: space-between;
        border: 1px solid var(--border);
        padding: 10px;
        border-radius: var(--radius);
      }
      .session-list {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
        gap: 12px;
      }
      .session {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 12px;
        background: var(--surface);
      }
      .eyebrow.small {
        font-size: 0.8rem;
      }
      .danger {
        background: var(--danger-soft);
        color: var(--danger);
        border: 1px solid var(--danger);
        padding: 8px 10px;
        border-radius: 8px;
        cursor: pointer;
      }
      @media (max-width: 640px) {
        .endpoint-list li {
          grid-template-columns: 1fr;
        }
      }
    `,
  ],
})
export class UserSelfPageComponent {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly route = inject(ActivatedRoute);
  private readonly router = inject(Router);
  readonly tabs = [
    { id: 'summary', label: 'Resumen' },
    { id: 'personal', label: 'Datos personales' },
    { id: 'email', label: 'Correo' },
    { id: 'security', label: 'Seguridad' },
    { id: 'passkeys', label: 'Passkeys' },
    { id: 'sessions', label: 'Sesiones' },
    { id: 'consents', label: 'Consentimientos' },
    { id: 'privacy', label: 'Privacidad' },
  ] as const;
  readonly tab = toSignal(
    this.route.queryParamMap.pipe(
      map((params) => this.tabs.find((t) => t.id === params.get('tab'))?.id ?? 'summary'),
    ),
    { initialValue: 'summary' as SelfTab },
  );
  readonly auth = inject(AuthService);
  private readonly perms = inject(PermissionsService);
  /** Ids, roles and technical details are for administrators; everyone else gets the plain view. */
  /** «45 min», «8 h», «1 h 30 min». */
  duration(seconds: number): string {
    const minutes = Math.max(1, Math.round(seconds / 60));
    const h = Math.floor(minutes / 60);
    const m = minutes % 60;
    return h === 0 ? `${m} min` : m === 0 ? `${h} h` : `${h} h ${m} min`;
  }

  limitSource(source: 'client_profile' | 'environment'): string {
    return source === 'environment'
      ? 'se aplica el tope del servidor'
      : 'se aplica el perfil de sesión del portal';
  }

  readonly isStaff = computed(() => this.perms.isAdmin() || this.perms.isSuperadmin());
  protected readonly me = inject(MeService);
  readonly initial = computed(() => this.me.initials());

  readonly verification = signal<EmailVerificationStatus | null>(null);
  verificationCode = '';
  newEmail = '';
  validVerificationCode(): boolean {
    return /^[0-9]{8}$/.test(this.verificationCode);
  }

  private emailOperation<T>(
    operation: import('rxjs').Observable<T>,
    success: (result: T) => void,
  ): void {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set(null);
    operation.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (value) => {
        this.busy.set(false);
        success(value);
      },
      error: (err) => {
        this.busy.set(false);
        this.error.set(recoveryError(err));
      },
    });
  }
  requestVerification(): void {
    const id = this.auth.userId();
    if (!id) return;
    this.verificationCode = '';
    this.emailOperation(this.api.requestEmailVerification(id), (value) =>
      this.verification.set(value),
    );
  }
  confirmVerification(): void {
    const id = this.auth.userId(),
      challenge = this.verification()?.challengeId;
    if (!id || !challenge || !this.validVerificationCode()) return;
    const code = this.verificationCode;
    this.verificationCode = '';
    this.emailOperation(this.api.confirmEmailVerification(id, challenge, code), () =>
      this.loadAll(),
    );
  }
  changeEmail(): void {
    const id = this.auth.userId();
    if (!id || !this.newEmail.trim()) return;
    this.emailOperation(this.api.changeEmail(id, this.newEmail.trim()), (result) => {
      this.verification.set(null);
      this.verificationCode = '';
      this.newEmail = '';
      if (result.currentSessionRevoked) this.auth.sessionRevoked();
      else this.loadAll();
    });
  }
  /** P2.27: the application that sent the person here, once the server has checked its address. */
  readonly returnTarget = signal<ReturnTarget | null>(null);
  readonly returnName = computed(() => this.returnTarget()?.branding.title || 'la aplicación');
  readonly profile = signal<UserProfileResponse | null>(null);
  readonly roles = signal<AppRolesResponse[]>([]);
  readonly consents = signal<ConsentResponse[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);

  /** Each section has its own address so it can be shared and reached with "back". */
  selectTab(tab: SelfTab): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { tab: tab === 'summary' ? null : tab },
      queryParamsHandling: 'merge',
    });
  }

  constructor() {
    this.loadAll();
    this.loadReturnTarget();
  }

  private loadReturnTarget(): void {
    const params = this.route.snapshot.queryParamMap;
    const clientId = params.get('client_id');
    const returnTo = params.get('return_to');
    const userId = this.auth.userId();
    if (!clientId || !returnTo || !userId) return;
    this.api
      .returnTarget(userId, clientId, returnTo)
      .pipe(takeUntilDestroyed(this.destroyRef))
      // An address the server does not recognise simply shows no button.
      .subscribe({ next: (target) => this.returnTarget.set(target), error: () => undefined });
  }

  loadAll(): void {
    const userId = this.auth.userId();
    if (!userId) {
      this.error.set('No se ha podido obtener el userId del token de sesión.');
      return;
    }
    this.busy.set(true);
    this.error.set(null);

    forkJoin({
      profile: this.api.profile(userId),
      verification: this.api.emailVerification(userId),
      roles: this.api.rolesByUser(userId),
      consents: this.api.consents(userId),
    })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: ({ profile, verification, roles, consents }) => {
          this.verification.set(verification);
          this.verificationCode = '';
          this.newEmail = profile.email || '';
          this.profile.set(profile);
          this.roles.set(roles);
          this.consents.set(consents);
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  revokeConsent(clientId: string): void {
    const userId = this.auth.userId();
    if (!userId) return;
    this.busy.set(true);
    this.api
      .revokeConsent(userId, clientId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.consents.set(this.consents().filter((c) => c.clientId !== clientId));
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }
}
