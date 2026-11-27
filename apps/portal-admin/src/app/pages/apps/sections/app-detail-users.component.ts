import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import { map } from 'rxjs';
import { humanizeError } from '../../../utils/humanize-error';

import {
  Component,
  Input,
  OnChanges,
  SimpleChanges,
  ViewChild,
  computed,
  effect,
  inject,
  signal,
  untracked,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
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
            <p class="alert" role="alert">{{ errorAppAdmins() }}</p>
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

      @if (!editing()) {
        <div class="card-surface section-box">
          <div class="row space">
            <h3>Usuarios de la aplicación</h3>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="loadUsersPage(page())"
                [disabled]="busy()"
              >
                Recargar
              </button>
              @if (isSuperadmin()) {
                <button class="btn primary" type="button" (click)="newUser()" [disabled]="busy()">
                  Nuevo usuario
                </button>
              }
            </div>
          </div>
          <div class="row gap wrap">
            <input
              class="input grow"
              type="search"
              name="filter"
              [(ngModel)]="filter"
              placeholder="Buscar por usuario, email o identificador"
              (keyup.enter)="applyFilter()"
              aria-label="Buscar usuarios"
            />
            <select
              class="select"
              name="roleFilter"
              [(ngModel)]="roleFilter"
              (change)="applyFilter()"
              aria-label="Filtrar por rol"
            >
              <option value="">Todos los roles</option>
              @for (r of roles(); track r.id) {
                <option [value]="r.name">{{ r.name }}</option>
              }
            </select>
            <button class="btn secondary" type="button" (click)="applyFilter()" [disabled]="busy()">
              Buscar
            </button>
          </div>
          @if (errorUsers()) {
            <p class="muted" role="alert">{{ errorUsers() }}</p>
          }
          <div class="table-scroll">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Usuario</th>
                  <th scope="col">Email</th>
                  <th scope="col">Roles</th>
                  <th scope="col">Estado</th>
                </tr>
              </thead>
              <tbody>
                @for (u of users(); track u.userId) {
                  <tr
                    class="user"
                    tabindex="0"
                    (click)="openUser(u)"
                    (keydown.enter)="openUser(u)"
                    (keydown.space)="$event.preventDefault(); openUser(u)"
                  >
                    <td>
                      <strong>{{ u.username }}</strong>
                    </td>
                    <td class="muted">{{ u.email }}</td>
                    <td class="muted">{{ u.roles.join(', ') || 'Sin roles' }}</td>
                    <td>
                      <span class="badge" [class.ok]="u.enabled" [class.danger]="!u.enabled">{{
                        u.enabled ? 'Activo' : 'Bloqueado'
                      }}</span>
                    </td>
                  </tr>
                } @empty {
                  @if (!busy()) {
                    <tr>
                      <td colspan="4" class="muted">No hay usuarios que coincidan.</td>
                    </tr>
                  }
                }
              </tbody>
            </table>
          </div>
          <div class="row gap wrap pager">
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
        </div>

        <div class="card-surface section-box">
          <h3>Añadir usuario existente</h3>
          <p class="muted small">
            Si la persona ya tiene cuenta (por ejemplo, en otra aplicación), búscala por su email o
            su nombre de usuario exactos y dale roles aquí. No hace falta crearla de nuevo.
          </p>
          <div class="row gap wrap">
            <input
              class="input grow"
              name="existingIdentifier"
              [(ngModel)]="existingIdentifier"
              placeholder="Email o usuario exactos"
              aria-label="Email o usuario del usuario existente"
              (keyup.enter)="lookupExisting()"
            />
            <button
              class="btn secondary"
              type="button"
              (click)="lookupExisting()"
              [disabled]="busy() || !existingIdentifier.trim()"
            >
              Buscar
            </button>
          </div>
          @if (errorExisting()) {
            <p class="muted" role="alert">{{ errorExisting() }}</p>
          }
          @if (existingUser(); as found) {
            <div class="candidate existing-user">
              <div class="minw0">
                <strong>{{ found.username }}</strong>
                <p class="muted small">{{ found.email }}</p>
                @if (!found.enabled) {
                  <span class="badge danger">Bloqueado</span>
                }
              </div>
              @if (found.roles.length) {
                <div class="row gap">
                  <span class="muted small">Ya está en la aplicación.</span>
                  <button class="btn secondary" type="button" (click)="openUser(found)">
                    Abrir
                  </button>
                </div>
              } @else {
                <div class="stack">
                  <div class="pill-box">
                    @for (r of roles(); track r.id) {
                      <label class="row gap small">
                        <input
                          type="checkbox"
                          [name]="'existing-role-' + r.name"
                          [checked]="existingRoles.includes(r.name)"
                          (change)="toggleExistingRole(r.name, $event)"
                        />
                        <span>{{ r.name }}</span>
                      </label>
                    } @empty {
                      <p class="muted small">Esta aplicación aún no tiene roles.</p>
                    }
                  </div>
                  <button
                    class="btn primary"
                    type="button"
                    (click)="addExisting()"
                    [disabled]="busy() || !existingRoles.length"
                  >
                    Añadir a la aplicación
                  </button>
                </div>
              }
            </div>
          }
        </div>
      } @else {
        <div class="row space">
          <button class="btn secondary" type="button" (click)="backToList()">← Usuarios</button>
          @if (selectedUser(); as user) {
            <div class="row gap">
              @if (isSuperadmin()) {
                <button
                  class="btn secondary"
                  type="button"
                  (click)="toggleBlockSelected()"
                  [disabled]="busy()"
                >
                  {{ selectedUserEnabled() ? 'Bloquear' : 'Desbloquear' }}
                </button>
                <a
                  class="btn secondary"
                  [routerLink]="['/app/users']"
                  [queryParams]="{ user: user.userId }"
                  >Ficha global</a
                >
              }
            </div>
          }
        </div>
        <header class="user-head">
          <h2>{{ selectedUser() ? selectedUser()!.username : 'Nuevo usuario' }}</h2>
          @if (selectedUser(); as user) {
            <p class="muted">{{ user.email }}</p>
          }
        </header>
        @if (errorUsers()) {
          <p class="muted" role="alert">{{ errorUsers() }}</p>
        }
        <nav class="subtabs" aria-label="Secciones del usuario">
          @for (t of visibleUserTabs(); track t.id) {
            <button
              type="button"
              class="subtab"
              [class.active]="userTab() === t.id"
              [attr.aria-current]="userTab() === t.id ? 'page' : null"
              (click)="userTab.set(t.id)"
            >
              {{ t.label }}
            </button>
          }
        </nav>
        <form class="card-surface form" (ngSubmit)="saveUser()" #userForm="ngForm">
          <fieldset class="form-fields" [disabled]="busy()">
            @if (isSuperadmin()) {
              <div class="pane" [hidden]="userTab() !== 'perfil'">
                <div class="grid-two">
                  <label class="field">
                    <span>Nombre de usuario</span>
                    <input
                      class="input"
                      name="username"
                      [(ngModel)]="userModel.username"
                      autocomplete="username"
                      required
                      maxlength="255"
                      [pattern]="
                        userModel.username === selectedUser()?.username ? '.*' : usernamePattern
                      "
                      aria-describedby="appUsernameHelp"
                    />
                    <span class="muted" id="appUsernameHelp"
                      >Para iniciar sesión. Entre 3 y 64 caracteres: letras sin tildes, números,
                      punto, guion y guion bajo.</span
                    >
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
                  @if (!selectedUser()) {
                    <label class="field">
                      <span>Contraseña temporal</span>
                      <input
                        class="input"
                        name="tempPassword"
                        type="password"
                        autocomplete="new-password"
                        [(ngModel)]="userModel.tempPassword"
                      />
                    </label>
                  }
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
                      @if (userModel.sub && userModel.mfaMethod === 'WEBAUTHN') {
                        <option value="WEBAUTHN">Passkey (WebAuthn)</option>
                      }
                      <option value="EMAIL_CODE">Código por email</option>
                    </select>
                  </label>
                </div>
              </div>
            }
            <div class="pane" [hidden]="userTab() !== 'roles'">
              <div class="field">
                <span>Roles en esta aplicación</span>
                <div class="pill-box">
                  @for (r of roles(); track r.id) {
                    <label class="row gap small">
                      <input
                        type="checkbox"
                        [name]="'role-' + r.name"
                        [checked]="userRoles.includes(r.name)"
                        (change)="toggleUserRole(r.name, $event)"
                      />
                      <span>{{ r.name }}</span>
                    </label>
                  } @empty {
                    <p class="muted small">Esta aplicación aún no tiene roles.</p>
                  }
                </div>
              </div>
              @if (!isSuperadmin() && selectedUser()) {
                <p class="muted small">
                  Los cambios de identidad, contraseña, MFA y bloqueo requieren superadmin.
                </p>
                <button
                  class="btn primary"
                  type="button"
                  (click)="saveUserRoles()"
                  [disabled]="busy()"
                >
                  Guardar roles
                </button>
              }
            </div>
            @if (isSuperadmin() && selectedUser(); as user) {
              <div class="pane" [hidden]="userTab() !== 'seguridad'">
                <app-password-change
                  [busy]="busy()"
                  [disabled]="false"
                  [policyAppCode]="appCode"
                  (submitChange)="changePassword($event)"
                />
                <app-coordinate-card
                  [userId]="user.userId"
                  [userLabel]="user.username"
                  [busy]="busy()"
                  (busyChange)="busy.set($event)"
                />
              </div>
            }
            @if (isSuperadmin()) {
              <div class="row gap">
                <button class="btn primary" type="submit" [disabled]="userForm.invalid || busy()">
                  {{ selectedUser() ? 'Guardar usuario' : 'Crear usuario' }}
                </button>
                <button class="btn secondary" type="button" (click)="backToList()">Cancelar</button>
              </div>
            }
          </fieldset>
        </form>
      }
    </section>
  `,
  styleUrls: ['../app-detail-shared.css'],
})
export class AppDetailUsersComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);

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
  readonly existingUser = signal<UserSummaryResponse | null>(null);
  readonly errorExisting = signal<string | null>(null);
  existingIdentifier = '';
  existingRoles: string[] = [];
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());
  readonly totalPages = computed(() => Math.max(1, Math.ceil(this.total() / this.size())));
  @ViewChild(PasswordChangeComponent) private passwordChange?: PasswordChangeComponent;

  /** ?user=<id> opens that user; ?user=new the empty form; none shows the table. */
  readonly userParam = toSignal(this.route.queryParamMap.pipe(map((p) => p.get('user'))), {
    initialValue: null as string | null,
  });
  readonly editing = computed(() => this.userParam() !== null);
  readonly userTab = signal<'perfil' | 'roles' | 'seguridad'>('perfil');
  readonly visibleUserTabs = computed(() => {
    const tabs: { id: 'perfil' | 'roles' | 'seguridad'; label: string }[] = [];
    if (this.isSuperadmin()) tabs.push({ id: 'perfil', label: 'Perfil' });
    tabs.push({ id: 'roles', label: 'Roles' });
    if (this.isSuperadmin() && this.selectedUser())
      tabs.push({ id: 'seguridad', label: 'Seguridad' });
    return tabs;
  });
  private lastParam: string | null | undefined;

  constructor() {
    effect(() => {
      const param = this.userParam();
      untracked(() => {
        const changed = param !== this.lastParam;
        this.lastParam = param;
        if (!changed) return;
        if (param === null) {
          this.resetUserForm();
          return;
        }
        this.userTab.set(this.isSuperadmin() ? 'perfil' : 'roles');
        if (param === 'new') {
          this.resetUserForm();
          return;
        }
        if (this.selectedUser()?.userId !== param && this.appCode)
          this.selectUser({ userId: param } as UserSummaryResponse);
      });
    });
  }

  openUser(u: UserSummaryResponse): void {
    this.setUserParam(u.userId);
  }

  newUser(): void {
    this.setUserParam('new');
  }

  backToList(): void {
    this.setUserParam(null);
  }

  private setUserParam(user: string | null, replaceUrl = false): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { user },
      queryParamsHandling: 'merge',
      replaceUrl,
    });
  }

  readonly usernamePattern = '[A-Za-z0-9._\\-]{3,64}';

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
    this.resetExisting();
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
    if (!this.appCode) return;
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
      username:
        this.userModel.username === this.selectedUser()?.username
          ? this.userModel.username
          : this.userModel.username.trim(),
      roles: this.userRoles,
      requireMfa: this.userModel.sub ? undefined : this.userModel.requireMfa,
      mfaMethod:
        this.userModel.sub || !this.userModel.requireMfa
          ? undefined
          : this.userModel.mfaMethod || undefined,
    };
    this.api
      .provisionUser(this.appCode, payload)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.loadUsersPage(this.page());
          this.backToList();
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

  lookupExisting(): void {
    const identifier = this.existingIdentifier.trim();
    if (!identifier || !this.appCode || this.busy()) return;
    this.busy.set(true);
    this.errorExisting.set(null);
    this.existingUser.set(null);
    this.existingRoles = [];
    this.api
      .lookupAppUser(this.appCode, identifier)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (user) => {
          this.existingUser.set(user);
          this.busy.set(false);
        },
        error: (err) => {
          this.errorExisting.set(
            err?.status === 404
              ? 'No hay ninguna cuenta con ese email o usuario. Puedes invitarla desde Invitaciones.'
              : this.humanize(err),
          );
          this.busy.set(false);
        },
      });
  }

  toggleExistingRole(role: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    this.existingRoles = checked
      ? [...new Set([...this.existingRoles, role])]
      : this.existingRoles.filter((r) => r !== role);
  }

  addExisting(): void {
    const user = this.existingUser();
    if (!user || !this.appCode || !this.existingRoles.length || this.busy()) return;
    this.busy.set(true);
    this.errorExisting.set(null);
    this.api
      .setUserRoles(this.appCode, user.userId, { roles: [...this.existingRoles] })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.resetExisting();
          this.loadUsersPage(this.page());
        },
        error: (err) => {
          this.errorExisting.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  private resetExisting(): void {
    this.existingIdentifier = '';
    this.existingRoles = [];
    this.existingUser.set(null);
    this.errorExisting.set(null);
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
