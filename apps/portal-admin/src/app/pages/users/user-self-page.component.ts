import { FactorRecoveryComponent } from '../shared/factor-recovery.component';
import { TotpComponent } from '../shared/totp.component';
import { FormsModule } from '@angular/forms';
import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import { Component, inject, signal } from '@angular/core';
import { ActivatedRoute, Router } from '@angular/router';
import { map } from 'rxjs';

import { forkJoin } from 'rxjs';
import { AuthService } from '../../auth/auth.service';
import {
  AdminApiService,
  AppRolesResponse,
  ConsentResponse,
  EmailVerificationStatus,
  UserProfileResponse,
} from '../../services/admin-api.service';
import { UserSessionsComponent } from '../shared/user-sessions.component';
import { humanizeError, recoveryError } from '../../utils/humanize-error';

@Component({
  standalone: true,
  selector: 'app-user-self-page',
  imports: [UserSessionsComponent, FormsModule, FactorRecoveryComponent, TotpComponent],
  template: `
    <section class="wrapper">
      <header>
        <p class="eyebrow">Perfil</p>
        <p class="muted">Perfil, roles, sesiones y consentimientos del usuario.</p>
      </header>

      <div class="card">
        <div class="row gap">
          <div>
            <p class="muted">Sesión iniciada como</p>
            <p>
              <strong>{{ auth.username() || auth.userId() || 'Usuario' }}</strong>
            </p>
            @if (auth.userId()) {
              <p class="muted">UserId: {{ auth.userId() }}</p>
            }
          </div>
          <button
            class="btn primary"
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
      </div>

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

      @if (tab() === 'summary' && profile()) {
        <div class="card">
          <h3>Perfil</h3>
          <a class="btn" [href]="auth.passkeyManagementUrl()" target="_blank" rel="noopener"
            >Gestionar passkeys</a
          >
          <p class="eyebrow small">{{ profile()?.userId }}</p>
          <p>
            <strong>{{ profile()?.username }}</strong> - {{ profile()?.email }}
          </p>
          <p class="muted">
            Estado: {{ profile()?.enabled ? 'Activo' : 'Bloqueado' }} | MFA:
            {{ profile()?.requireMfa ? 'Si' : 'No' }} {{ profile()?.mfaMethod || '' }}
          </p>
        </div>
      }

      @if (tab() === 'email' && profile()) {
        <div class="card">
          <h3>Verificación del correo</h3>
          <p aria-live="polite">
            {{ verification()?.verified ? 'Correo verificado' : 'Correo sin verificar' }}
          </p>
          @if (verification()?.verifiedAt) {
            <p>Verificado el {{ verification()?.verifiedAt }}</p>
          }
          <p class="muted">
            Solicitar un código o cambiar la dirección requiere volver a autenticarse si han pasado
            cinco minutos. Si el correo es un factor de autenticación, cambiarlo requiere también
            MFA reciente.
          </p>
          <button class="btn" type="button" (click)="auth.login(true)" [disabled]="busy()">
            Volver a autenticarme
          </button>
          @if (!verification()?.verified && profile()?.email) {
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
            <p>
              El código caduca el {{ verification()?.expiresAt }}. El reenvío invalida el anterior.
            </p>
            <form (ngSubmit)="confirmVerification()">
              <label
                >Código de ocho dígitos
                <input
                  name="verificationCode"
                  [(ngModel)]="verificationCode"
                  inputmode="numeric"
                  autocomplete="one-time-code"
                  pattern="[0-9]{8}"
                  maxlength="8"
                  required
              /></label>
              <button
                class="btn primary"
                type="submit"
                [disabled]="busy() || !validVerificationCode()"
              >
                Confirmar correo
              </button>
            </form>
          }
          <form (ngSubmit)="changeEmail()">
            <label
              >Nuevo correo
              <input name="newEmail" type="email" [(ngModel)]="newEmail" maxlength="254" required
            /></label>
            <p class="muted">
              Cambiar la dirección elimina su verificación y cierra todas sus sesiones.
            </p>
            <button
              class="btn danger"
              type="submit"
              [disabled]="busy() || !newEmail.trim() || newEmail.trim() === profile()?.email"
            >
              Cambiar correo y cerrar sesiones
            </button>
          </form>
        </div>
      }

      @if (tab() === 'security' && auth.userId(); as id) {
        <app-totp [userId]="id" />
        <app-factor-recovery [userId]="id" />
      }

      @if (tab() === 'summary' && roles().length) {
        <div class="card">
          <h3>Roles por app</h3>
          <ul class="role-list">
            @for (r of roles(); track r) {
              <li>
                <strong>{{ r.appCode }}</strong>
                <span>{{ r.roles.join(', ') || 'Sin roles' }}</span>
              </li>
            }
          </ul>
        </div>
      }

      @if (tab() === 'sessions' && auth.userId(); as userId) {
        <div class="card"><app-user-sessions [userId]="userId" /></div>
      }

      @if (tab() === 'consents') {
        <div class="card">
          <h3>Consentimientos</h3>
          @if (!consents().length) {
            <p class="muted">No has dado consentimiento a ninguna aplicación.</p>
          }
          <div class="session-list">
            @for (c of consents(); track c) {
              <article class="session">
                <p class="eyebrow small">{{ c.clientId }}</p>
                <p class="muted">Scopes: {{ c.scopes.join(', ') || 'N/A' }}</p>
                <p class="muted">Creado: {{ c.createdAt }}</p>
                <button
                  class="btn danger"
                  type="button"
                  (click)="revokeConsent(c.clientId)"
                  [disabled]="busy()"
                >
                  Revocar consentimiento
                </button>
              </article>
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
    { id: 'email', label: 'Correo' },
    { id: 'security', label: 'Seguridad' },
    { id: 'sessions', label: 'Sesiones' },
    { id: 'consents', label: 'Consentimientos' },
  ] as const;
  readonly tab = toSignal(
    this.route.queryParamMap.pipe(
      map((params) => this.tabs.find((t) => t.id === params.get('tab'))?.id ?? 'summary'),
    ),
    { initialValue: 'summary' as 'summary' | 'email' | 'security' | 'sessions' | 'consents' },
  );
  readonly auth = inject(AuthService);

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
  readonly profile = signal<UserProfileResponse | null>(null);
  readonly roles = signal<AppRolesResponse[]>([]);
  readonly consents = signal<ConsentResponse[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);

  /** Each section has its own address so it can be shared and reached with "back". */
  selectTab(tab: 'summary' | 'email' | 'security' | 'sessions' | 'consents'): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { tab: tab === 'summary' ? null : tab },
      queryParamsHandling: 'merge',
    });
  }

  constructor() {
    this.loadAll();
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
