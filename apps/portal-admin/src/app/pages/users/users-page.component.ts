import { FactorRecoveryComponent } from '../shared/factor-recovery.component';
import { AuthService } from '../../auth/auth.service';
import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { humanizeError } from '../../utils/humanize-error';

import { Component, ViewChild, computed, inject, signal } from '@angular/core';
import { UserSessionsComponent } from '../shared/user-sessions.component';
import { LoginHistoryComponent } from '../shared/login-history.component';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { forkJoin, Subscription } from 'rxjs';
import { CoordinateCardComponent } from '../shared/coordinate-card.component';
import {
  PasswordChangeComponent,
  PasswordChangePayload,
} from '../shared/password-change.component';
import {
  AdminApiService,
  AdminUserCreateRequest,
  AdminUserDetailsResponse,
  AdminUserUpdateRequest,
  AppResponse,
  RoleResponse,
  UserProfileResponse,
} from '../../services/admin-api.service';

@Component({
  standalone: true,
  selector: 'app-users-page',
  imports: [
    FormsModule,
    CoordinateCardComponent,
    PasswordChangeComponent,
    UserSessionsComponent,
    FactorRecoveryComponent,
    RouterLink,
    LoginHistoryComponent,
  ],
  template: `
    <section class="wrapper">
      <header class="header">
        <div>
          <p class="eyebrow">Usuarios</p>
          <h1>Gestión global</h1>
          <p class="muted">
            Administra usuarios de identidad, roles por app y estado de bloqueos por aplicación.
          </p>
        </div>
        <div class="row gap">
          <input
            class="input"
            [(ngModel)]="filter"
            name="filter"
            placeholder="Buscar por username o email"
            (keyup.enter)="applyFilter()"
            aria-label="Buscar usuarios"
          />
          <button class="btn secondary" type="button" (click)="applyFilter()" [disabled]="busy()">
            Buscar
          </button>
          <button class="btn secondary" type="button" (click)="reload()" [disabled]="busy()">
            Recargar
          </button>
        </div>
      </header>

      <div class="grid">
        <div class="card-surface section-box">
          <div class="row space">
            <h3>Usuarios</h3>
            <div class="row gap">
              <label class="inline-select no-label">
                <select
                  class="select"
                  [(ngModel)]="pageSize"
                  name="pageSize"
                  (change)="changePageSize()"
                  aria-label="Usuarios por página"
                >
                  <option [ngValue]="10">10</option>
                  <option [ngValue]="20">20</option>
                  <option [ngValue]="50">50</option>
                </select>
              </label>
              <button
                class="btn secondary"
                type="button"
                (click)="prevPage()"
                [disabled]="busy() || page() === 0"
              >
                Anterior
              </button>
              <p class="muted page-meta">Página {{ page() + 1 }} / {{ totalPages() }}</p>
              <button
                class="btn secondary"
                type="button"
                (click)="nextPage()"
                [disabled]="busy() || page() + 1 >= totalPages()"
              >
                Siguiente
              </button>
              <button class="btn primary" type="button" (click)="startCreate()" [disabled]="busy()">
                Nuevo
              </button>
            </div>
          </div>
          @if (error()) {
            <p class="muted">{{ error() }}</p>
          }
          <div class="user-list">
            @for (u of users(); track u.userId) {
              <article
                class="user"
                tabindex="0"
                (click)="!busy() && selectUser(u)"
                (keydown.enter)="!busy() && selectUser(u)"
                (keydown.space)="$event.preventDefault(); !busy() && selectUser(u)"
                [class.selected]="selected()?.profile?.userId === u.userId"
              >
                <p class="eyebrow small">{{ u.userId }}</p>
                <p>
                  <strong>{{ u.username }}</strong>
                </p>
                <p class="muted">{{ u.email || 'Sin email' }}</p>
                <p class="muted">
                  Estado: {{ u.enabled ? 'Activo' : 'Bloqueado' }} · MFA:
                  {{ u.requireMfa ? 'Si' : 'No' }}
                </p>
              </article>
            }
            @if (!users().length && !busy()) {
              <p>No hay usuarios.</p>
            }
          </div>
        </div>

        <section class="stack">
          @if (editingCreate()) {
            <form class="card-surface form" (ngSubmit)="createUser()" #createForm="ngForm">
              <fieldset class="form-fields" [disabled]="busy()">
                <div class="row space">
                  <h3>Crear usuario</h3>
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="cancelCreate()"
                    [disabled]="busy()"
                  >
                    Cerrar
                  </button>
                </div>
                <div class="grid-two">
                  <label class="field">
                    <span>UserId (opcional)</span>
                    <input class="input" name="createUserId" [(ngModel)]="createModel.userId" />
                  </label>
                  <label class="field">
                    <span>Username</span>
                    <input
                      class="input"
                      name="createUsername"
                      [(ngModel)]="createModel.username"
                      required
                    />
                  </label>
                  <label class="field">
                    <span>Email</span>
                    <input
                      class="input"
                      name="createEmail"
                      [(ngModel)]="createModel.email"
                      type="email"
                      autocomplete="email"
                    />
                  </label>
                  <label class="field">
                    <span>Temp password</span>
                    <input
                      class="input"
                      name="createTempPassword"
                      type="password"
                      autocomplete="new-password"
                      [(ngModel)]="createModel.tempPassword"
                      minlength="8"
                    />
                  </label>
                </div>
                <div class="toggle-row wrap">
                  <label class="row gap small toggle-label">
                    <span>Requiere MFA</span>
                    <span class="toggle">
                      <input
                        type="checkbox"
                        [(ngModel)]="createModel.requireMfa"
                        name="createRequireMfa"
                        (change)="handleCreateMfaToggle()"
                      />
                      <span class="toggle-slider"></span>
                    </span>
                  </label>
                  <label class="inline-select no-label">
                    <select
                      class="select"
                      name="createMfaMethod"
                      [(ngModel)]="createModel.mfaMethod"
                      [disabled]="!createModel.requireMfa"
                      aria-label="Método MFA del nuevo usuario"
                    >
                      <option value="">Ninguno</option>
                      <option value="COORDINATE_CARD">Tarjeta de coordenadas</option>
                      <option value="WEBAUTHN">Passkey (WebAuthn)</option>
                      <option value="EMAIL_CODE">Código por email</option>
                    </select>
                  </label>
                </div>
                <div class="row gap">
                  <button
                    class="btn primary"
                    type="submit"
                    [disabled]="createForm.invalid || busy()"
                  >
                    Crear
                  </button>
                </div>
              </fieldset>
            </form>
          }

          @if (selected(); as d) {
            <section class="card-surface section-box">
              <div class="row space">
                <h3>Usuario</h3>
                <button
                  class="btn secondary"
                  type="button"
                  (click)="clearSelection()"
                  [disabled]="busy()"
                >
                  Cerrar
                </button>
              </div>
              <p class="eyebrow small">{{ d.profile.userId }}</p>
              <p>
                {{ d.profile.emailVerified ? 'Correo verificado' : 'Correo sin verificar' }}
                {{ d.profile.emailVerifiedAt || '' }}
              </p>
              <p>
                Cambiar el correo elimina su verificación y cierra todas las sesiones del usuario.
              </p>
              <button
                class="btn secondary"
                type="button"
                (click)="auth.login(true)"
                [disabled]="busy()"
              >
                Volver a autenticarme para cambiar correo
              </button>

              <form class="form" (ngSubmit)="saveSelected()" #editForm="ngForm">
                <fieldset class="form-fields" [disabled]="busy()">
                  <div class="grid-two">
                    <label class="field">
                      <span>Username</span>
                      <input
                        class="input"
                        name="editUsername"
                        [(ngModel)]="editModel.username"
                        required
                      />
                    </label>
                    <label class="field">
                      <span>Email</span>
                      <input
                        class="input"
                        name="editEmail"
                        [(ngModel)]="editModel.email"
                        type="email"
                        autocomplete="email"
                      />
                    </label>
                  </div>
                  <p>Los factores existentes se reponen desde Recuperación de factores.</p>
                  <div class="toggle-row wrap">
                    <label class="row gap small toggle-label">
                      <span>Requiere MFA</span>
                      <span class="toggle">
                        <input
                          type="checkbox"
                          [(ngModel)]="editModel.requireMfa"
                          name="editRequireMfa"
                          [disabled]="true"
                          (change)="handleEditMfaToggle()"
                        />
                        <span class="toggle-slider"></span>
                      </span>
                    </label>
                    <label class="inline-select no-label">
                      <select
                        class="select"
                        name="editMfaMethod"
                        [(ngModel)]="editModel.mfaMethod"
                        [disabled]="true"
                        aria-label="Método MFA del usuario"
                      >
                        <option value="">Ninguno</option>
                        <option value="COORDINATE_CARD">Tarjeta de coordenadas</option>
                        <option value="EMAIL_CODE">Código por email</option>
                        <option value="WEBAUTHN">Passkey (WebAuthn)</option>
                      </select>
                    </label>
                  </div>
                  <div class="row gap">
                    <button
                      class="btn primary"
                      type="submit"
                      [disabled]="editForm.invalid || busy()"
                    >
                      Guardar
                    </button>
                    <button
                      class="btn danger"
                      type="button"
                      (click)="toggleBlockSelected()"
                      [disabled]="busy()"
                    >
                      {{ d.profile.enabled ? 'Bloquear' : 'Desbloquear' }}
                    </button>
                  </div>
                </fieldset>
              </form>

              <app-password-change
                [busy]="busy()"
                [disabled]="!selected()"
                [showPolicySelect]="true"
                [policyOptions]="apps()"
                (submitChange)="changePasswordSelected($event)"
              />

              <app-factor-recovery [userId]="d.profile.userId" [admin]="true" />
              <app-coordinate-card
                [userId]="d.profile.userId"
                [userLabel]="d.profile.username"
                [busy]="busy()"
                (busyChange)="busy.set($event)"
              />

              <div class="card-surface inner-card">
                <div class="row space">
                  <h4>Roles por app</h4>
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="refreshSelected()"
                    [disabled]="busy()"
                  >
                    Refrescar
                  </button>
                </div>
                <ul class="kv-list">
                  @for (r of d.rolesByApp; track r.appCode) {
                    <li>
                      <a
                        class="entity-link"
                        [routerLink]="['/app/apps', r.appCode]"
                        [queryParams]="{ tab: 'users' }"
                        >{{ r.appCode }}</a
                      >
                      <span>{{ r.roles.join(', ') || 'N/A' }}</span>
                    </li>
                  }
                  @if (!d.rolesByApp.length) {
                    <p class="muted">Sin roles.</p>
                  }
                </ul>

                <div class="row gap top-gap">
                  <label class="inline-select no-label">
                    <select
                      class="select"
                      [(ngModel)]="rolesAppCode"
                      name="rolesApp"
                      (change)="loadRolesForApp()"
                    >
                      <option value="">-- Editar roles en app --</option>
                      @for (app of apps(); track app.code) {
                        <option [value]="app.code">{{ app.code }}</option>
                      }
                    </select>
                  </label>
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="saveRolesForApp()"
                    [disabled]="busy() || !rolesAppCode"
                  >
                    Guardar roles
                  </button>
                </div>
                @if (rolesAppCode) {
                  <div class="pill-box top-gap">
                    @for (role of rolesForApp(); track role.name) {
                      <label class="row gap small">
                        <input
                          type="checkbox"
                          [checked]="selectedRolesForApp.includes(role.name)"
                          (change)="toggleRoleForApp(role.name, $event)"
                        />
                        <span>{{ role.name }}</span>
                      </label>
                    }
                    @if (!rolesForApp().length) {
                      <p class="muted">Sin roles definidos para esta app.</p>
                    }
                  </div>
                }
              </div>

              <div class="card-surface inner-card">
                <h4>Estado por app (bloqueos por aplicación)</h4>
                <ul class="kv-list">
                  @for (st of d.appStates; track st.appCode) {
                    <li>
                      <a class="entity-link" [routerLink]="['/app/apps', st.appCode]">{{
                        st.appCode
                      }}</a>
                      <span>
                        pwd={{ st.pwdAttempts }} mfa={{ st.mfaAttempts }}
                        @if (st.lockPwdUntil) {
                          <span>· lockPwdUntil={{ st.lockPwdUntil }}</span>
                        }
                        @if (st.lockMfaUntil) {
                          <span>· lockMfaUntil={{ st.lockMfaUntil }}</span>
                        }
                      </span>
                    </li>
                  }
                  @if (!d.appStates.length) {
                    <p class="muted">Sin estado por app.</p>
                  }
                </ul>
              </div>

              <div class="card-surface inner-card">
                <app-user-sessions [userId]="d.profile.userId" [linkApps]="true" />
              </div>
              <div class="card-surface inner-card">
                <app-login-history [userId]="d.profile.userId" />
              </div>
            </section>
          }

          @if (!selected() && !editingCreate()) {
            <section class="card-surface section-box">
              <h3>Detalle</h3>
              <p class="muted">Selecciona un usuario para ver y editar.</p>
            </section>
          }
        </section>
      </div>
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
        color: var(--text);
      }
      .wrapper {
        max-width: 1120px;
        margin: 0 auto;
        padding: 12px 0 32px;
      }
      .header {
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        gap: 12px;
        margin-bottom: 16px;
      }
      .eyebrow {
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--accent);
        font-weight: 700;
        font-size: 0.85rem;
        margin: 0 0 8px 0;
      }
      .eyebrow.small {
        font-size: 0.75rem;
      }
      .muted {
        color: var(--muted);
        margin: 0;
      }
      .grid {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 14px;
        align-items: start;
      }
      .stack {
        display: flex;
        flex-direction: column;
        gap: 14px;
      }
      .row {
        display: flex;
        align-items: center;
      }
      .row.gap {
        gap: 10px;
      }
      .row.space {
        justify-content: space-between;
        gap: 10px;
      }
      .top-gap {
        margin-top: 10px;
      }
      .section-box {
        padding: 16px;
        border-radius: var(--radius);
      }
      .user-list {
        display: flex;
        flex-direction: column;
        gap: 10px;
        margin-top: 12px;
      }
      .user {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 12px;
        background: var(--surface);
        cursor: pointer;
      }
      .user.selected {
        border-color: var(--accent);
        box-shadow: 0 0 0 2px var(--accent-soft);
      }
      .grid-two {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
        gap: 12px;
      }
      .toggle-row {
        display: flex;
        gap: 14px;
        flex-wrap: wrap;
        align-items: flex-start;
        margin: 6px 0 10px 0;
      }
      .toggle-label span:first-child {
        min-width: 120px;
      }
      .inline-select {
        min-width: 220px;
        margin-top: -2px;
      }
      .pill-box {
        display: flex;
        flex-direction: column;
        gap: 6px;
        border: 1px dashed var(--border);
        border-radius: var(--radius);
        padding: 10px;
      }
      .inner-card {
        margin-top: 12px;
        padding: 12px;
        border-radius: var(--radius);
        background: var(--surface);
      }
      .kv-list {
        list-style: none;
        padding: 0;
        margin: 10px 0 0 0;
        display: flex;
        flex-direction: column;
        gap: 8px;
      }
      .kv-list li {
        display: grid;
        grid-template-columns: 160px 1fr;
        gap: 12px;
        align-items: start;
      }
      .entity-link {
        color: var(--accent);
        text-decoration: none;
        font-family: var(--mono);
        font-size: 0.85rem;
      }
      .entity-link:hover {
        text-decoration: underline;
      }
      .page-meta {
        margin: 0 6px;
        white-space: nowrap;
      }
      .token-groups {
        display: flex;
        flex-direction: column;
        gap: 12px;
        margin-top: 10px;
      }
      .token-group {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 10px;
        background: var(--surface);
      }
      .token-list {
        display: flex;
        flex-direction: column;
        gap: 8px;
        margin-top: 8px;
      }
      .token-row {
        display: grid;
        grid-template-columns: 1fr 1fr auto;
        gap: 10px;
        align-items: center;
      }
      .token-row code {
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      @media (max-width: 980px) {
        .grid {
          grid-template-columns: 1fr;
        }
        .header {
          flex-direction: column;
          align-items: stretch;
        }
      }
    `,
  ],
})
export class UsersPageComponent {
  private selectionRequest?: Subscription;
  private rolesRequest?: Subscription;
  private usersRequest?: Subscription;
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  readonly auth = inject(AuthService);

  readonly users = signal<UserProfileResponse[]>([]);
  readonly apps = signal<AppResponse[]>([]);
  readonly rolesForApp = signal<RoleResponse[]>([]);
  readonly error = signal<string | null>(null);
  readonly busy = signal(false);
  readonly selected = signal<AdminUserDetailsResponse | null>(null);
  @ViewChild(PasswordChangeComponent) private passwordChange?: PasswordChangeComponent;

  readonly page = signal(0);
  readonly size = signal(20);
  readonly total = signal(0);

  readonly editingCreate = signal(false);

  filter = '';
  pageSize = 20;

  createModel: AdminUserCreateRequest = {
    userId: '',
    username: '',
    email: '',
    requireMfa: false,
    mfaMethod: '',
    tempPassword: '',
  };

  editModel: AdminUserUpdateRequest = {
    username: '',
    email: '',
    requireMfa: false,
    mfaMethod: '',
  };

  rolesAppCode = '';
  selectedRolesForApp: string[] = [];

  readonly totalPages = computed(() => Math.max(1, Math.ceil(this.total() / this.size())));

  constructor() {
    this.reload();
    // The selected user lives in the address (?user=) so it can be linked to and survives "back".
    this.route.queryParamMap.pipe(takeUntilDestroyed(this.destroyRef)).subscribe((params) => {
      const userId = params.get('user');
      if (userId && userId !== this.selectedUserId) {
        this.selectUser({ userId } as UserProfileResponse);
      } else if (!userId && this.selectedUserId) {
        this.clearSelection();
      }
    });
  }

  reload(): void {
    this.loadUsersPage(this.page());
    this.loadApps();
  }

  applyFilter(): void {
    this.page.set(0);
    this.loadUsersPage(0);
  }

  changePageSize(): void {
    this.size.set(this.pageSize);
    this.page.set(0);
    this.loadUsersPage(0);
  }

  prevPage(): void {
    if (this.page() <= 0) return;
    const next = this.page() - 1;
    this.page.set(next);
    this.loadUsersPage(next);
  }

  nextPage(): void {
    if (this.page() + 1 >= this.totalPages()) return;
    const next = this.page() + 1;
    this.page.set(next);
    this.loadUsersPage(next);
  }

  loadUsersPage(page: number): void {
    this.usersRequest?.unsubscribe();
    this.busy.set(true);
    this.error.set(null);
    this.usersRequest = this.api
      .listUsersPage(this.filter.trim(), page, this.size())
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => {
          this.users.set(res.items);
          this.total.set(res.total);
          this.page.set(res.page);
          this.size.set(res.size);
          this.pageSize = res.size;
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  loadApps(): void {
    this.api
      .listApps()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (apps) => this.apps.set(apps),
        error: () => undefined,
      });
  }

  private selectedUserId: string | null = null;

  private syncUrl(userId: string | null): void {
    this.selectedUserId = userId;
    if (this.route.snapshot?.queryParamMap.get('user') === userId) return;
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { user: userId },
      queryParamsHandling: 'merge',
    });
  }

  selectUser(u: UserProfileResponse): void {
    this.syncUrl(u.userId);
    this.selected.set(null);
    this.selectionRequest?.unsubscribe();
    this.rolesRequest?.unsubscribe();
    this.busy.set(true);
    this.error.set(null);
    this.editingCreate.set(false);
    this.selectionRequest = forkJoin({
      detail: this.api.getUserAdmin(u.userId),
    })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: ({ detail }) => {
          this.selected.set(detail);
          this.editModel = {
            username: detail.profile.username,
            email: detail.profile.email ?? '',
            requireMfa: detail.profile.requireMfa,
            mfaMethod: detail.profile.mfaMethod ?? '',
          };
          this.passwordChange?.reset();
          this.rolesAppCode = '';
          this.selectedRolesForApp = [];
          this.rolesForApp.set([]);
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  refreshSelected(): void {
    const current = this.selected();
    if (!current) return;
    this.selectUser(current.profile);
  }

  clearSelection(): void {
    this.syncUrl(null);
    this.selectionRequest?.unsubscribe();
    this.rolesRequest?.unsubscribe();
    this.selected.set(null);
    this.rolesAppCode = '';
    this.selectedRolesForApp = [];
    this.rolesForApp.set([]);
  }

  startCreate(): void {
    this.clearSelection();
    this.editingCreate.set(true);
    this.createModel = {
      userId: '',
      username: '',
      email: '',
      requireMfa: false,
      mfaMethod: '',
      tempPassword: '',
    };
  }

  cancelCreate(): void {
    this.editingCreate.set(false);
  }

  handleCreateMfaToggle(): void {
    if (!this.createModel.requireMfa) {
      this.createModel.mfaMethod = '';
    }
  }

  createUser(): void {
    const username = this.createModel.username.trim();
    if (!username) return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .createUser({
        userId: this.createModel.userId?.trim() || undefined,
        username,
        email: this.createModel.email?.trim() || undefined,
        requireMfa: this.createModel.requireMfa ?? false,
        mfaMethod: this.createModel.mfaMethod?.trim() || undefined,
        tempPassword: this.createModel.tempPassword || undefined,
      })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (created) => {
          this.editingCreate.set(false);
          this.page.set(0);
          this.loadUsersPage(0);
          this.selectUser(created);
        },
        error: (err) => {
          this.error.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  handleEditMfaToggle(): void {
    if (!this.editModel.requireMfa) {
      this.editModel.mfaMethod = '';
    }
  }

  saveSelected(): void {
    const current = this.selected();
    if (!current) return;
    const username = this.editModel.username?.trim();
    if (!username) return;

    this.busy.set(true);
    this.error.set(null);
    this.api
      .updateUserAdmin(current.profile.userId, {
        username,
        email: this.editModel.email?.trim() || '',
      })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (profile) => {
          this.users.set(this.users().map((u) => (u.userId === profile.userId ? profile : u)));
          this.selected.set({ ...current, profile });
          if (profile.userId === this.auth.userId() && profile.email !== current.profile.email)
            this.auth.sessionRevoked();
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  toggleBlockSelected(): void {
    const current = this.selected();
    if (!current) return;
    this.busy.set(true);
    this.error.set(null);
    const req$ = current.profile.enabled
      ? this.api.blockUserGlobal(current.profile.userId)
      : this.api.unblockUserGlobal(current.profile.userId);
    req$.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: () => {
        const profile: UserProfileResponse = {
          ...current.profile,
          enabled: !current.profile.enabled,
        };
        this.users.set(this.users().map((u) => (u.userId === profile.userId ? profile : u)));
        this.selected.set({ ...current, profile });
        this.busy.set(false);
      },
      error: (err) => {
        this.error.set(this.humanize(err));
        this.busy.set(false);
      },
    });
  }

  changePasswordSelected(payload: PasswordChangePayload): void {
    const current = this.selected();
    const pwd = payload.password;
    const appCode = payload.policyAppCode?.trim();
    if (!current || !pwd) return;
    if (!appCode) {
      this.error.set('Selecciona una app para aplicar la policy.');
      return;
    }
    this.busy.set(true);
    this.error.set(null);
    this.api
      .changePassword(appCode, current.profile.userId, pwd, payload.temporary)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.passwordChange?.reset();
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  loadRolesForApp(): void {
    this.rolesRequest?.unsubscribe();
    this.rolesForApp.set([]);
    const current = this.selected();
    const appCode = this.rolesAppCode;
    if (!current || !appCode) {
      this.rolesForApp.set([]);
      this.selectedRolesForApp = [];
      return;
    }
    const currentRoles = current.rolesByApp.find((r) => r.appCode === appCode)?.roles ?? [];
    this.selectedRolesForApp = [...currentRoles];
    this.rolesRequest = this.api
      .listRoles(appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (roles) => this.rolesForApp.set(roles),
        error: (err) => this.error.set(this.humanize(err)),
      });
  }

  toggleRoleForApp(role: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    if (checked) {
      if (!this.selectedRolesForApp.includes(role)) {
        this.selectedRolesForApp.push(role);
      }
      return;
    }
    this.selectedRolesForApp = this.selectedRolesForApp.filter((r) => r !== role);
  }

  saveRolesForApp(): void {
    const current = this.selected();
    const appCode = this.rolesAppCode;
    if (!current || !appCode) return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .setUserRoles(appCode, current.profile.userId, { roles: this.selectedRolesForApp })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.refreshSelected();
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
