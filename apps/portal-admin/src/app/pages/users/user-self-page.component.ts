import { FactorRecoveryComponent } from '../shared/factor-recovery.component';
import { FormsModule } from '@angular/forms';
import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Component, inject, signal } from '@angular/core';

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
  imports: [UserSessionsComponent, FormsModule, FactorRecoveryComponent],
  template: `
    <section class="wrapper">
      <header>
        <p class="eyebrow">Perfil</p>
        <p class="muted">Perfil, roles, sesiones y consentimientos del usuario.</p>
      </header>

      <div class="card">
        <div class="row gap">
          <div>
            <p class="muted">Sesion iniciada como</p>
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

      @if (profile()) {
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

      @if (profile()) {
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

      @if (auth.userId(); as id) {
        <app-factor-recovery [userId]="id" />
      }

      @if (roles().length) {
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

      @if (auth.userId(); as userId) {
        <div class="card"><app-user-sessions [userId]="userId" /></div>
      }

      @if (consents().length) {
        <div class="card">
          <h3>Consentimientos</h3>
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
        color: #e6edf7;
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
        color: #7dc0ff;
        font-weight: 700;
        font-size: 0.85rem;
        margin: 0 0 8px 0;
      }
      h1 {
        margin: 0 0 10px 0;
      }
      .muted {
        color: #aeb6c5;
        margin: 0;
      }
      select,
      input {
        background: rgba(255, 255, 255, 0.04);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 8px;
        padding: 8px 10px;
        color: #e6edf7;
      }
      .row {
        display: flex;
        align-items: center;
      }
      .row.gap {
        gap: 12px;
      }
      code {
        background: rgba(255, 255, 255, 0.06);
        padding: 2px 6px;
        border-radius: 6px;
        color: #90d0ff;
      }
      .pill-bar {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
        gap: 10px;
        margin: 20px 0;
      }
      .pill {
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 12px;
        padding: 12px;
        background: rgba(255, 255, 255, 0.03);
      }
      .pill.danger {
        border-color: rgba(255, 117, 117, 0.2);
        background: rgba(255, 117, 117, 0.06);
      }
      .pill .label {
        display: block;
        color: #8aa3c4;
        font-size: 0.85rem;
      }
      .card {
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 12px;
        padding: 18px;
        background: rgba(255, 255, 255, 0.02);
        box-shadow: 0 10px 30px rgba(0, 0, 0, 0.28);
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
        border-radius: 10px;
        color: #0b1020;
        background: #cbd5e1;
      }
      .method.get {
        background: #bbf7d0;
        color: #14532d;
      }
      .method.post {
        background: #bfdbfe;
        color: #1e3a8a;
      }
      .method.delete {
        background: #fecdd3;
        color: #7f1d1d;
      }
      .note {
        margin: 4px 0 0 0;
        color: #9fb1c6;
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
        border: 1px solid rgba(255, 255, 255, 0.08);
        padding: 10px;
        border-radius: 10px;
      }
      .session-list {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
        gap: 12px;
      }
      .session {
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 10px;
        padding: 12px;
        background: rgba(255, 255, 255, 0.02);
      }
      .eyebrow.small {
        font-size: 0.8rem;
      }
      .danger {
        background: rgba(255, 117, 117, 0.12);
        color: #fca5a5;
        border: 1px solid rgba(255, 117, 117, 0.4);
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

  constructor() {
    this.loadAll();
  }

  loadAll(): void {
    const userId = this.auth.userId();
    if (!userId) {
      this.error.set('No se ha podido obtener el userId del token de sesion.');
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
