import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { humanizeError } from '../../../utils/humanize-error';

import {
  Component,
  Input,
  OnChanges,
  SimpleChanges,
  ViewChild,
  computed,
  inject,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { PermissionsService } from '../../../core/permissions.service';
import {
  AdminApiService,
  ProvisionUserDetailsResponse,
  ProvisionUserRequest,
  RoleResponse,
  UserProfileResponse,
  UserSummaryResponse,
} from '../../../services/admin-api.service';
import { CoordinateCardComponent } from '../../shared/coordinate-card.component';
import {
  PasswordChangeComponent,
  PasswordChangePayload,
} from '../../shared/password-change.component';

@Component({
  standalone: true,
  selector: 'app-detail-users',
  imports: [FormsModule, RouterLink, CoordinateCardComponent, PasswordChangeComponent],
  template: `
    <section class="stack">
      @if (isSuperadmin()) {
        <div class="card-surface section-box">
          <div class="row space">
            <h3>Admins de gestión</h3>
            <button
              class="btn secondary"
              type="button"
              (click)="loadAppAdminUsers()"
              [disabled]="busy()"
            >
              Recargar
            </button>
          </div>
          <p class="muted small">
            Solo estos usuarios con rol <strong>admin</strong> verán esta app en portal-admin y
            podrán gestionarla.
          </p>
          @if (errorAppAdmins()) {
            <p class="muted">{{ errorAppAdmins() }}</p>
          }

          @if (appAdminUsers().length) {
            <div class="pill-box admin-box">
              @for (u of appAdminUsers(); track u.userId) {
                <span class="role-chip admin-chip">
                  {{ u.username }}
                  <button
                    class="chip-x"
                    type="button"
                    title="Quitar"
                    (click)="removeAppAdmin(u.userId); $event.stopPropagation()"
                  >
                    ×
                  </button>
                </span>
              }
            </div>
          } @else {
            <p class="muted small">No hay admins asignados a esta app.</p>
          }

          <div class="row gap admin-search">
            <input
              class="input"
              name="adminSearch"
              [(ngModel)]="adminSearch"
              placeholder="Buscar admin por username/email/userId"
              aria-label="Buscar administradores"
            />
            <button
              class="btn secondary"
              type="button"
              (click)="searchAdminCandidates()"
              [disabled]="busy() || !adminSearch.trim()"
            >
              Buscar
            </button>
          </div>

          @if (adminCandidates().length) {
            <div class="admin-candidates">
              @for (u of adminCandidates(); track u.userId) {
                <div class="candidate">
                  <div class="minw0">
                    <strong>{{ u.username }}</strong>
                    <p class="muted small">{{ u.userId }}</p>
                  </div>
                  <button
                    class="btn primary"
                    type="button"
                    (click)="addAppAdmin(u.userId)"
                    [disabled]="busy() || isAppAdminUser(u.userId)"
                  >
                    {{ isAppAdminUser(u.userId) ? 'Asignado' : 'Añadir' }}
                  </button>
                </div>
              }
            </div>
          }
        </div>
      }

      <div class="card-surface section-box">
        <div class="row space">
          <h3>Usuarios</h3>
          <button
            class="btn secondary"
            type="button"
            (click)="loadUsersPage(page())"
            [disabled]="busy()"
          >
            Recargar
          </button>
        </div>
        <div class="row gap wrap">
          <input
            class="input"
            name="filter"
            [(ngModel)]="filter"
            placeholder="Buscar por username/email/userId"
            (keyup.enter)="applyFilter()"
            aria-label="Buscar usuarios"
          />
          <label class="inline-select no-label">
            <select
              class="select"
              name="roleFilter"
              [(ngModel)]="roleFilter"
              aria-label="Filtrar por rol"
            >
              <option value="">Todos los roles</option>
              @for (r of roles(); track r.id) {
                <option [value]="r.name">{{ r.name }}</option>
              }
            </select>
          </label>
          <button class="btn secondary" type="button" (click)="applyFilter()" [disabled]="busy()">
            Buscar
          </button>
        </div>
        <div class="row gap wrap">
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
            [disabled]="busy() || page() <= 0"
          >
            Anterior
          </button>
          <p class="muted">Página {{ page() + 1 }} / {{ totalPages() }}</p>
          <button
            class="btn secondary"
            type="button"
            (click)="nextPage()"
            [disabled]="busy() || page() + 1 >= totalPages()"
          >
            Siguiente
          </button>
        </div>
        @if (errorUsers()) {
          <p class="muted">{{ errorUsers() }}</p>
        }
        <div class="user-list">
          @for (u of users(); track u.userId) {
            <article
              class="user"
              tabindex="0"
              (click)="selectUser(u)"
              (keydown.enter)="selectUser(u)"
              (keydown.space)="$event.preventDefault(); selectUser(u)"
              [class.selected]="selectedUser()?.userId === u.userId"
            >
              <p class="eyebrow small">{{ u.userId }}</p>
              <p>
                <strong>{{ u.username }}</strong>
              </p>
              <p class="muted">{{ u.email }}</p>
              <p class="muted">Roles: {{ u.roles.join(', ') || 'N/A' }}</p>
              <p class="muted">Estado: {{ u.enabled ? 'Activo' : 'Bloqueado' }}</p>
            </article>
          }
        </div>
        @if (!users().length && !busy()) {
          <p class="muted">No hay usuarios.</p>
        }
      </div>

      @if (isSuperadmin()) {
        <form class="card-surface form" (ngSubmit)="saveUser()" #userForm="ngForm">
          <fieldset class="form-fields" [disabled]="busy()">
            <div class="row space">
              <h3>{{ selectedUser() ? 'Editar usuario' : 'Crear usuario' }}</h3>
              <div class="row gap">
                <button
                  class="btn secondary"
                  type="button"
                  (click)="toggleBlockSelected()"
                  [disabled]="busy() || !selectedUser()"
                >
                  {{ selectedUserEnabled() ? 'Bloquear' : 'Desbloquear' }}
                </button>
                <button class="btn secondary" type="button" (click)="resetUserForm()">Nuevo</button>
                @if (isSuperadmin() && selectedUser(); as user) {
                  <a
                    class="btn secondary"
                    [routerLink]="['/app/users']"
                    [queryParams]="{ user: user.userId }"
                    >Ficha global</a
                  >
                }
              </div>
            </div>
            <div class="grid-two">
              <label class="field">
                <span>UserId (para actualizar)</span>
                <input class="input" name="sub" [(ngModel)]="userModel.sub" />
              </label>
              <label class="field">
                <span>Username</span>
                <input class="input" name="username" [(ngModel)]="userModel.username" />
              </label>
              <label class="field">
                <span>Email</span>
                <input
                  class="input"
                  name="email"
                  [(ngModel)]="userModel.email"
                  type="email"
                  autocomplete="email"
                />
              </label>
              <label class="field">
                <span>Temp password</span>
                <input
                  class="input"
                  name="tempPassword"
                  type="password"
                  autocomplete="new-password"
                  [(ngModel)]="userModel.tempPassword"
                />
              </label>
            </div>
            <div class="toggle-row wrap">
              <label class="row gap small toggle-label">
                <span>Requiere MFA</span>
                <span class="toggle">
                  <input
                    type="checkbox"
                    [(ngModel)]="userModel.requireMfa"
                    name="requireMfa"
                    [disabled]="!!userModel.sub"
                    (change)="handleUserMfaToggle()"
                  />
                  <span class="toggle-slider"></span>
                </span>
              </label>
              <label class="inline-select no-label">
                <select
                  class="select"
                  name="userMfaMethod"
                  [(ngModel)]="userModel.mfaMethod"
                  [disabled]="!userModel.requireMfa || !!userModel.sub"
                  [required]="!!userModel.requireMfa"
                >
                  <option value="">Ninguno</option>
                  <option value="COORDINATE_CARD">Tarjeta de coordenadas</option>
                  <option value="WEBAUTHN">Passkey (WebAuthn)</option>
                  <option value="EMAIL_CODE">Código por email</option>
                </select>
              </label>
            </div>
            <div class="field">
              <span>Roles</span>
              <div class="pill-box">
                @for (r of roles(); track r.id) {
                  <label class="row gap small">
                    <input
                      type="checkbox"
                      [checked]="userRoles.includes(r.name)"
                      (change)="toggleUserRole(r.name, $event)"
                    />
                    <span>{{ r.name }}</span>
                  </label>
                }
              </div>
            </div>
            <app-password-change
              [busy]="busy()"
              [disabled]="!selectedUser()"
              [policyAppCode]="appCode"
              (submitChange)="changePassword($event)"
            />
            @if (selectedUser(); as user) {
              <app-coordinate-card
                [userId]="user.userId"
                [userLabel]="user.username"
                [busy]="busy()"
                (busyChange)="busy.set($event)"
              />
            }
            <div class="row gap">
              <button class="btn primary" type="submit" [disabled]="userForm.invalid || busy()">
                Guardar usuario
              </button>
              <button class="btn secondary" type="button" (click)="resetUserForm()">Limpiar</button>
            </div>
            @if (errorUsers()) {
              <p class="muted">{{ errorUsers() }}</p>
            }
          </fieldset>
        </form>
      } @else if (selectedUser(); as user) {
        <section class="card-surface">
          <h3>Roles de {{ user.username }}</h3>
          <p class="muted">
            Los cambios de identidad, contraseña, MFA y bloqueo requieren superadmin.
          </p>
          @for (r of roles(); track r.id) {
            <label class="row gap">
              <input
                type="checkbox"
                [checked]="userRoles.includes(r.name)"
                (change)="toggleUserRole(r.name, $event)"
              />
              <span>{{ r.name }}</span>
            </label>
          }
          <button class="btn primary" type="button" (click)="saveUserRoles()" [disabled]="busy()">
            Guardar roles
          </button>
        </section>
      }
    </section>
  `,
  styleUrls: ['../app-detail-shared.css'],
})
export class AppDetailUsersComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);

  @Input({ required: true }) appCode = '';

  readonly busy = signal(false);
  readonly users = signal<UserSummaryResponse[]>([]);
  readonly selectedUser = signal<ProvisionUserDetailsResponse | null>(null);
  readonly errorUsers = signal<string | null>(null);
  readonly page = signal(0);
  readonly size = signal(20);
  readonly total = signal(0);
  readonly appAdminUsers = signal<UserProfileResponse[]>([]);
  readonly adminCandidates = signal<UserProfileResponse[]>([]);
  readonly errorAppAdmins = signal<string | null>(null);
  readonly roles = signal<RoleResponse[]>([]);
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());
  readonly totalPages = computed(() => Math.max(1, Math.ceil(this.total() / this.size())));
  @ViewChild(PasswordChangeComponent) private passwordChange?: PasswordChangeComponent;

  adminSearch = '';
  filter = '';
  roleFilter = '';
  pageSize = 20;
  userModel: ProvisionUserRequest = {
    sub: '',
    username: '',
    email: '',
    requireMfa: false,
    mfaMethod: '',
    tempPassword: '',
    roles: [],
  };
  userRoles: string[] = [];

  ngOnChanges(changes: SimpleChanges): void {
    const change = changes['appCode'];
    if (!change || change.currentValue === change.previousValue) return;
    if (!this.appCode) return;
    this.resetUserForm();
    this.adminSearch = '';
    this.adminCandidates.set([]);
    this.filter = '';
    this.roleFilter = '';
    this.page.set(0);
    this.size.set(this.pageSize);
    this.total.set(0);
    this.loadUsersPage(0);
    this.loadRoles();
    if (this.isSuperadmin()) {
      this.loadAppAdminUsers();
    }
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
    if (!this.appCode) return;
    this.busy.set(true);
    this.errorUsers.set(null);
    const q = this.filter.trim();
    const role = this.roleFilter.trim();
    this.api
      .listUsersPageByApp(this.appCode, q, role ? role : null, page, this.size())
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
          this.errorUsers.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  loadRoles(): void {
    if (!this.appCode) return;
    this.api
      .listRoles(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => this.roles.set(list),
        error: (err) => this.errorUsers.set(this.humanize(err)),
      });
  }

  loadAppAdminUsers(): void {
    if (!this.appCode || !this.isSuperadmin()) return;
    this.busy.set(true);
    this.errorAppAdmins.set(null);
    this.api
      .listAppAdminUsers(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => {
          this.appAdminUsers.set(list);
          this.busy.set(false);
        },
        error: (err) => {
          this.errorAppAdmins.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  searchAdminCandidates(): void {
    const q = this.adminSearch.trim();
    if (!q) return;
    this.busy.set(true);
    this.errorAppAdmins.set(null);
    this.api
      .searchAdminUsers(q, 20)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => {
          this.adminCandidates.set(list);
          this.busy.set(false);
        },
        error: (err) => {
          this.errorAppAdmins.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  isAppAdminUser(userId: string): boolean {
    return this.appAdminUsers().some((u) => u.userId === userId);
  }

  addAppAdmin(userId: string): void {
    if (!this.appCode || !this.isSuperadmin()) return;
    if (this.isAppAdminUser(userId)) return;
    const nextIds = [...this.appAdminUsers().map((u) => u.userId), userId];
    this.busy.set(true);
    this.errorAppAdmins.set(null);
    this.api
      .setAppAdminUsers(this.appCode, { userIds: nextIds })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => {
          this.appAdminUsers.set(list);
          this.busy.set(false);
        },
        error: (err) => {
          this.errorAppAdmins.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  removeAppAdmin(userId: string): void {
    if (!this.appCode || !this.isSuperadmin()) return;
    const nextIds = this.appAdminUsers()
      .map((u) => u.userId)
      .filter((id) => id !== userId);
    this.busy.set(true);
    this.errorAppAdmins.set(null);
    this.api
      .setAppAdminUsers(this.appCode, { userIds: nextIds })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => {
          this.appAdminUsers.set(list);
          this.busy.set(false);
        },
        error: (err) => {
          this.errorAppAdmins.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  selectUser(u: UserSummaryResponse): void {
    if (!this.appCode || this.busy()) return;
    this.busy.set(true);
    this.errorUsers.set(null);
    this.api
      .getUser(this.appCode, u.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (detail) => {
          this.selectedUser.set(detail);
          this.userModel = {
            sub: detail.userId,
            username: detail.username,
            email: detail.email,
            requireMfa: detail.requireMfa ?? false,
            mfaMethod: this.normalizeMfaMethod(detail.mfaMethod),
            tempPassword: '',
            roles: [...detail.roles],
          };
          this.userRoles = [...detail.roles];
          this.passwordChange?.reset();
          this.busy.set(false);
        },
        error: (err) => {
          this.errorUsers.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  resetUserForm(): void {
    this.selectedUser.set(null);
    this.userModel = {
      sub: '',
      username: '',
      email: '',
      requireMfa: false,
      mfaMethod: '',
      tempPassword: '',
      roles: [],
    };
    this.userRoles = [];
    this.passwordChange?.reset();
  }

  saveUser(): void {
    if (!this.appCode || !this.isSuperadmin() || this.busy()) return;
    this.busy.set(true);
    this.errorUsers.set(null);
    const payload: ProvisionUserRequest = {
      ...this.userModel,
      roles: this.userRoles,
      requireMfa: this.userModel.sub ? undefined : this.userModel.requireMfa,
      mfaMethod: this.userModel.sub ? undefined : this.userModel.mfaMethod,
    };
    this.api
      .provisionUser(this.appCode, payload)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.loadUsersPage(this.page());
        },
        error: (err) => {
          this.errorUsers.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  toggleBlockSelected(): void {
    if (!this.isSuperadmin() || this.busy()) return;
    const user = this.selectedUser();
    if (!user || !this.appCode) return;
    this.busy.set(true);
    const action = this.selectedUserEnabled()
      ? this.api.blockUser(this.appCode, user.userId)
      : this.api.unblockUser(this.appCode, user.userId);
    action.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: () => {
        this.loadUsersPage(this.page());
        this.busy.set(false);
      },
      error: (err) => {
        this.errorUsers.set(this.humanize(err));
        this.busy.set(false);
      },
    });
  }

  changePassword(payload: PasswordChangePayload): void {
    if (!this.isSuperadmin() || this.busy()) return;
    const user = this.selectedUser();
    const pwd = payload.password;
    if (!user || !pwd || !this.appCode) return;
    this.busy.set(true);
    this.api
      .changePassword(this.appCode, user.userId, pwd, payload.temporary)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.passwordChange?.reset();
          this.busy.set(false);
        },
        error: (err) => {
          this.errorUsers.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  saveUserRoles(): void {
    const user = this.selectedUser();
    if (!user || !this.appCode || this.busy()) return;
    this.busy.set(true);
    this.errorUsers.set(null);
    this.api
      .setUserRoles(this.appCode, user.userId, { roles: [...this.userRoles] })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.loadUsersPage(this.page());
        },
        error: (err) => {
          this.errorUsers.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  selectedUserEnabled(): boolean {
    const user = this.selectedUser();
    if (!user) return false;
    const listUser = this.users().find((u) => u.userId === user.userId);
    return listUser?.enabled ?? false;
  }

  toggleUserRole(role: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    if (checked) {
      if (!this.userRoles.includes(role)) {
        this.userRoles.push(role);
      }
    } else {
      this.userRoles = this.userRoles.filter((r) => r !== role);
    }
  }

  handleUserMfaToggle(): void {
    if (!this.userModel.requireMfa) {
      this.userModel.mfaMethod = '';
      return;
    }

    if (!this.userModel.mfaMethod) {
      this.userModel.mfaMethod = 'COORDINATE_CARD';
    }
  }

  private normalizeMfaMethod(method?: string | null): string {
    if (!method || method === 'NONE') return '';
    return method;
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
