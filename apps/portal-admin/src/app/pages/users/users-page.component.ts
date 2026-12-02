import { FactorRecoveryComponent } from '../shared/factor-recovery.component';
import { AuthService } from '../../auth/auth.service';
import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed, toSignal } from '@angular/core/rxjs-interop';
import { humanizeError } from '../../utils/humanize-error';

import { InvitationsComponent } from './invitations.component';
import { DialogComponent } from '../shared/dialog.component';
import { UserAttributesComponent } from '../shared/user-attributes.component';
import { PersonalDataComponent } from '../shared/personal-data.component';
import { Component, ViewChild, computed, inject, signal } from '@angular/core';
import { UserSessionsComponent } from '../shared/user-sessions.component';
import { LoginHistoryComponent } from '../shared/login-history.component';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { forkJoin, map, Subscription } from 'rxjs';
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
  UserAppStateResponse,
  UserProfileResponse,
} from '../../services/admin-api.service';
import { AppDatePipe } from '../../core/app-date.pipe';
import { initialsOf } from '../../core/me.service';

export type UserTab = 'perfil' | 'roles' | 'seguridad' | 'sesiones' | 'historial';

const USER_TABS: { id: UserTab; label: string }[] = [
  { id: 'perfil', label: 'Perfil' },
  { id: 'roles', label: 'Roles y accesos' },
  { id: 'seguridad', label: 'Seguridad' },
  { id: 'sesiones', label: 'Sesiones' },
  { id: 'historial', label: 'Historial de accesos' },
];

const MFA_LABELS: Record<string, string> = {
  COORDINATE_CARD: 'Tarjeta de coordenadas',
  WEBAUTHN: 'Passkey',
  TOTP: 'App autenticadora',
  EMAIL_CODE: 'Código por correo',
};

export function toUserTab(value: string | null): UserTab {
  return USER_TABS.find((t) => t.id === value)?.id ?? 'perfil';
}

@Component({
  standalone: true,
  selector: 'app-users-page',
  imports: [
    PersonalDataComponent,
    UserAttributesComponent,
    InvitationsComponent,
    AppDatePipe,
    FormsModule,
    CoordinateCardComponent,
    PasswordChangeComponent,
    UserSessionsComponent,
    FactorRecoveryComponent,
    RouterLink,
    LoginHistoryComponent,
    DialogComponent,
  ],
  template: `
    <section class="wrapper">
      @if (editingCreate()) {
        <header class="head">
          <button class="back" type="button" (click)="cancelCreate()" [disabled]="busy()">
            ← Todos los usuarios
          </button>
          <h1>Nuevo usuario</h1>
          <p class="muted">
            Crea la identidad. Los roles, factores y contraseña se gestionan desde su ficha.
          </p>
        </header>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        <form class="card-surface panel" (ngSubmit)="createUser()" #createForm="ngForm">
          <fieldset class="form-fields" [disabled]="busy()">
            <div class="grid-two">
              <label class="field">
                <span>Nombre de usuario</span>
                <input
                  class="input"
                  name="createUsername"
                  autocomplete="username"
                  minlength="3"
                  maxlength="64"
                  [pattern]="usernamePattern"
                  autocapitalize="none"
                  spellcheck="false"
                  aria-describedby="createUsernameHelp"
                  [(ngModel)]="createModel.username"
                  required
                />
                <span class="muted" id="createUsernameHelp"
                  >Para iniciar sesión. Entre 3 y 64 caracteres: letras sin tildes, números, punto,
                  guion y guion bajo.</span
                >
              </label>
              <label class="field">
                <span>Correo</span>
                <input
                  class="input"
                  name="createEmail"
                  maxlength="254"
                  [(ngModel)]="createModel.email"
                  type="email"
                  autocomplete="email"
                />
              </label>
              <label class="field">
                <span>Contraseña temporal</span>
                <input
                  class="input"
                  name="createTempPassword"
                  maxlength="128"
                  type="password"
                  autocomplete="new-password"
                  [(ngModel)]="createModel.tempPassword"
                />
              </label>
            </div>
            <div class="toggle-row">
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
                  <option value="EMAIL_CODE">Código por email</option>
                </select>
              </label>
            </div>
            <div class="row gap">
              <button class="btn primary" type="submit" [disabled]="createForm.invalid || busy()">
                Crear
              </button>
              <button class="btn secondary" type="button" (click)="cancelCreate()">Cancelar</button>
            </div>
          </fieldset>
        </form>
      } @else if (selectedUserId) {
        <button class="back" type="button" (click)="clearSelection()" [disabled]="busy()">
          ← Todos los usuarios
        </button>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (selected(); as d) {
          <header class="card-surface identity">
            <span class="avatar" aria-hidden="true">{{ initials(d.profile.username) }}</span>
            <div class="identity-main">
              <h1>{{ d.profile.username }}</h1>
              <p class="muted">{{ d.profile.email || 'Sin correo' }}</p>
              <p class="badges">
                <span
                  class="badge"
                  [class.ok]="d.profile.enabled"
                  [class.danger]="!d.profile.enabled"
                  >{{ d.profile.enabled ? 'Activo' : 'Bloqueado' }}</span
                >
                <span class="badge" [class.ok]="d.profile.requireMfa">{{
                  d.profile.requireMfa ? 'MFA requerido' : 'Sin MFA'
                }}</span>
                <span
                  class="badge"
                  [class.ok]="d.profile.emailVerified"
                  [class.warn]="!d.profile.emailVerified"
                  >{{
                    d.profile.emailVerified ? 'Correo verificado' : 'Correo sin verificar'
                  }}</span
                >
                <code class="mono id">{{ d.profile.userId }}</code>
              </p>
            </div>
            <div class="identity-actions">
              <button
                class="btn"
                [class.danger]="d.profile.enabled"
                [class.secondary]="!d.profile.enabled"
                type="button"
                (click)="toggleBlockSelected()"
                [disabled]="busy()"
              >
                {{ d.profile.enabled ? 'Bloquear usuario' : 'Desbloquear usuario' }}
              </button>
            </div>
          </header>

          <nav class="tabs" aria-label="Secciones del usuario">
            @for (t of tabs; track t.id) {
              <button
                type="button"
                class="tab"
                [class.active]="tab() === t.id"
                [attr.aria-current]="tab() === t.id ? 'page' : null"
                (click)="selectTab(t.id)"
              >
                {{ t.label }}
              </button>
            }
          </nav>

          @switch (tab()) {
            @case ('perfil') {
              <form class="card-surface panel" (ngSubmit)="saveSelected()" #editForm="ngForm">
                <h2>Datos de la cuenta</h2>
                <fieldset class="form-fields" [disabled]="busy()">
                  <div class="grid-two">
                    <label class="field">
                      <span>Nombre de usuario</span>
                      <input
                        class="input"
                        name="editUsername"
                        [(ngModel)]="editModel.username"
                        maxlength="255"
                        [pattern]="
                          editModel.username === d.profile.username ? '.*' : usernamePattern
                        "
                        required
                      />
                    </label>
                    <label class="field">
                      <span>Correo</span>
                      <input
                        class="input"
                        name="editEmail"
                        maxlength="254"
                        [(ngModel)]="editModel.email"
                        type="email"
                        autocomplete="email"
                      />
                    </label>
                  </div>
                  <p class="muted">
                    Cambiar el correo elimina su verificación y cierra todas las sesiones del
                    usuario.
                    @if (d.profile.emailVerified && d.profile.emailVerifiedAt) {
                      Verificado el {{ d.profile.emailVerifiedAt | appDate: 'dd/MM/yyyy HH:mm' }}.
                    }
                  </p>
                  <div class="row gap">
                    <button
                      class="btn primary"
                      type="submit"
                      [disabled]="editForm.invalid || busy()"
                    >
                      Guardar
                    </button>
                    <button
                      class="btn secondary"
                      type="button"
                      (click)="auth.login(true)"
                      [disabled]="busy()"
                    >
                      Volver a autenticarme para cambiar correo
                    </button>
                  </div>
                </fieldset>
              </form>
              <div class="card-surface panel">
                <h2>Datos personales</h2>
                <p class="muted">
                  Opcionales. Los puede cambiar la propia persona o un superadministrador, también
                  la foto.
                </p>
                <app-personal-data
                  [userId]="d.profile.userId"
                  [editable]="true"
                  [initial]="initialsOf(d.profile.username)"
                />
              </div>
              <div class="card-surface panel">
                <h2>Atributos de las aplicaciones</h2>
                <p class="muted">
                  Los fijan los administradores de cada aplicación; la persona no puede cambiarlos.
                </p>
                <app-user-attributes [userId]="d.profile.userId" />
              </div>
            }
            @case ('roles') {
              <div class="card-surface panel">
                <div class="row space">
                  <h2>Roles por aplicación</h2>
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="refreshSelected()"
                    [disabled]="busy()"
                  >
                    Refrescar
                  </button>
                </div>
                <div class="table-scroll">
                  <table class="data-table">
                    <thead>
                      <tr>
                        <th>Aplicación</th>
                        <th>Roles</th>
                      </tr>
                    </thead>
                    <tbody>
                      @for (r of d.rolesByApp; track r.appCode) {
                        <tr>
                          <td>
                            <a
                              class="entity mono"
                              [routerLink]="['/app/apps', r.appCode]"
                              [queryParams]="{ tab: 'users' }"
                              >{{ r.appCode }}</a
                            >
                          </td>
                          <td>{{ r.roles.join(', ') || 'Sin roles' }}</td>
                        </tr>
                      } @empty {
                        <tr>
                          <td colspan="2" class="muted">Sin roles en ninguna aplicación.</td>
                        </tr>
                      }
                    </tbody>
                  </table>
                </div>
                <h3>Editar roles</h3>
                <div class="row gap">
                  <label class="inline-select no-label">
                    <select
                      class="select"
                      [(ngModel)]="rolesAppCode"
                      name="rolesApp"
                      (change)="loadRolesForApp()"
                      aria-label="Aplicación cuyos roles editar"
                    >
                      <option value="">-- Elige una aplicación --</option>
                      @for (app of apps(); track app.code) {
                        <option [value]="app.code">{{ app.code }}</option>
                      }
                    </select>
                  </label>
                  <button
                    class="btn primary"
                    type="button"
                    (click)="saveRolesForApp()"
                    [disabled]="busy() || !rolesAppCode"
                  >
                    Guardar roles
                  </button>
                </div>
                @if (rolesAppCode) {
                  <div class="pill-box">
                    @for (role of rolesForApp(); track role.name) {
                      <label class="row gap small">
                        <input
                          type="checkbox"
                          [checked]="selectedRolesForApp.includes(role.name)"
                          (change)="toggleRoleForApp(role.name, $event)"
                        />
                        <span>{{ role.name }}</span>
                      </label>
                    } @empty {
                      <p class="muted">Sin roles definidos para esta aplicación.</p>
                    }
                  </div>
                }
              </div>
            }
            @case ('seguridad') {
              <section class="sec-overview" aria-label="Estado de seguridad">
                <div
                  class="sec-tile"
                  [class.ok]="d.profile.enabled"
                  [class.danger]="!d.profile.enabled"
                >
                  <span class="sec-label">Cuenta</span>
                  <strong>{{ d.profile.enabled ? 'Activa' : 'Bloqueada' }}</strong>
                  <span class="sec-note">{{
                    d.profile.enabled
                      ? 'Puede iniciar sesión.'
                      : 'No puede entrar hasta que la desbloquees.'
                  }}</span>
                </div>
                <div
                  class="sec-tile"
                  [class.ok]="d.profile.requireMfa"
                  [class.warn]="!d.profile.requireMfa"
                >
                  <span class="sec-label">Verificación en dos pasos</span>
                  <strong>{{
                    d.profile.requireMfa ? mfaLabel(d.profile.mfaMethod) : 'No obligatoria'
                  }}</strong>
                  <span class="sec-note">{{
                    d.profile.requireMfa
                      ? 'Obligatoria para esta cuenta.'
                      : 'Solo si la pide la aplicación.'
                  }}</span>
                </div>
                <div
                  class="sec-tile"
                  [class.ok]="d.profile.emailVerified"
                  [class.warn]="!d.profile.emailVerified"
                >
                  <span class="sec-label">Correo</span>
                  <strong>{{
                    !d.profile.email
                      ? 'Sin correo'
                      : d.profile.emailVerified
                        ? 'Verificado'
                        : 'Sin verificar'
                  }}</strong>
                  <span class="sec-note">{{
                    d.profile.emailVerified
                      ? 'Sirve para recuperar la contraseña.'
                      : 'No sirve aún para recuperar el acceso.'
                  }}</span>
                </div>
                <div
                  class="sec-tile"
                  [class.ok]="lockedApps(d) === 0"
                  [class.danger]="lockedApps(d) > 0"
                >
                  <span class="sec-label">Bloqueos por intentos</span>
                  <strong>{{
                    lockedApps(d) === 0
                      ? 'Sin bloqueos'
                      : 'En ' +
                        lockedApps(d) +
                        (lockedApps(d) === 1 ? ' aplicación' : ' aplicaciones')
                  }}</strong>
                  <span class="sec-note">Detalle más abajo.</span>
                </div>
              </section>

              <div class="sec-grid">
                <section class="card-surface panel" aria-labelledby="sec-password">
                  <h2 id="sec-password">Contraseña</h2>
                  <p class="muted">
                    Pon una contraseña nueva. Si la marcas como temporal, tendrá que cambiarla al
                    entrar. La política que se comprueba es la global o la de la aplicación que
                    elijas.
                  </p>
                  <app-password-change
                    [busy]="busy()"
                    [disabled]="!selected()"
                    [showPolicySelect]="true"
                    [policyOptions]="apps()"
                    (submitChange)="changePasswordSelected($event)"
                  />
                </section>
                <section class="card-surface panel" aria-label="Recuperación de factores">
                  <app-factor-recovery [userId]="d.profile.userId" [admin]="true" />
                </section>
                <section class="card-surface panel wide" aria-label="Tarjeta de coordenadas">
                  <app-coordinate-card
                    [userId]="d.profile.userId"
                    [userLabel]="d.profile.username"
                    [busy]="busy()"
                    (busyChange)="busy.set($event)"
                  />
                </section>
                <section class="card-surface panel wide" aria-labelledby="sec-locks">
                  <h2 id="sec-locks">Bloqueos por aplicación</h2>
                  <p class="muted">
                    Intentos fallidos de contraseña y de verificación en cada aplicación. El bloqueo
                    se levanta solo al vencer.
                  </p>
                  <div class="table-scroll">
                    <table class="data-table">
                      <thead>
                        <tr>
                          <th>Aplicación</th>
                          <th>Fallos de contraseña</th>
                          <th>Fallos de MFA</th>
                          <th>Estado</th>
                        </tr>
                      </thead>
                      <tbody>
                        @for (st of d.appStates; track st.appCode) {
                          <tr>
                            <td>
                              <a class="entity mono" [routerLink]="['/app/apps', st.appCode]">{{
                                st.appCode
                              }}</a>
                            </td>
                            <td>{{ st.pwdAttempts }}</td>
                            <td>{{ st.mfaAttempts }}</td>
                            <td>
                              @if (lockedUntil(st); as until) {
                                <span class="badge danger"
                                  >Bloqueado hasta {{ until | appDate: 'dd/MM HH:mm' }}</span
                                >
                              } @else {
                                <span class="badge ok">Sin bloqueo</span>
                              }
                            </td>
                          </tr>
                        } @empty {
                          <tr>
                            <td colspan="4" class="muted">Sin estado por aplicación.</td>
                          </tr>
                        }
                      </tbody>
                    </table>
                  </div>
                </section>
                <section
                  class="card-surface panel wide sec-activity"
                  aria-labelledby="sec-activity"
                >
                  <div>
                    <h2 id="sec-activity">Actividad</h2>
                    <p class="muted">Dónde tiene la sesión abierta y cuándo ha entrado.</p>
                  </div>
                  <div class="row gap">
                    <button class="btn secondary" type="button" (click)="selectTab('sesiones')">
                      Ver sesiones abiertas
                    </button>
                    <button class="btn secondary" type="button" (click)="selectTab('historial')">
                      Ver historial de accesos
                    </button>
                  </div>
                </section>
              </div>
            }
            @case ('sesiones') {
              <div class="card-surface panel">
                <app-user-sessions [userId]="d.profile.userId" [linkApps]="true" />
              </div>
            }
            @case ('historial') {
              <div class="card-surface panel">
                <app-login-history [userId]="d.profile.userId" />
              </div>
            }
          }
        } @else if (!error()) {
          <p class="muted" aria-busy="true">Cargando usuario…</p>
        }
      } @else {
        <header class="head">
          <div>
            <p class="eyebrow">Identidad</p>
            <h1>Usuarios</h1>
            <p class="muted">
              Busca una cuenta y ábrela para gestionar su perfil, roles, seguridad y sesiones.
            </p>
          </div>
          <div class="row gap">
            <button class="btn secondary" type="button" (click)="inviting.set(true)">
              Invitar por correo
            </button>
            <button class="btn primary" type="button" (click)="startCreate()" [disabled]="busy()">
              Nuevo
            </button>
          </div>
        </header>
        <div class="toolbar">
          <input
            class="input search"
            [(ngModel)]="filter"
            name="filter"
            placeholder="Buscar por nombre de usuario o correo"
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
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        <div class="card-surface table-card">
          <div class="table-scroll">
            <table class="data-table users-table">
              <thead>
                <tr>
                  <th>Usuario</th>
                  <th>Correo</th>
                  <th>Estado</th>
                  <th>MFA</th>
                  <th>Identificador</th>
                </tr>
              </thead>
              <tbody>
                @for (u of users(); track u.userId) {
                  <tr class="row-link" (click)="!busy() && selectUser(u)">
                    <td>
                      <a
                        class="entity strong"
                        [routerLink]="[]"
                        [queryParams]="{ user: u.userId, tab: null }"
                        queryParamsHandling="merge"
                        (click)="$event.stopPropagation()"
                        >{{ u.username }}</a
                      >
                    </td>
                    <td>{{ u.email || '—' }}</td>
                    <td>
                      <span class="badge" [class.ok]="u.enabled" [class.danger]="!u.enabled">{{
                        u.enabled ? 'Activo' : 'Bloqueado'
                      }}</span>
                    </td>
                    <td>{{ u.requireMfa ? mfaLabel(u.mfaMethod) : 'No' }}</td>
                    <td>
                      <code class="mono id">{{ u.userId }}</code>
                    </td>
                  </tr>
                } @empty {
                  @if (!busy()) {
                    <tr>
                      <td colspan="5" class="muted">No hay usuarios que coincidan.</td>
                    </tr>
                  }
                }
              </tbody>
            </table>
          </div>
          <div class="pager">
            <p class="muted">{{ rangeText() }}</p>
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
            </div>
          </div>
        </div>
        <app-dialog
          wide
          [open]="inviting()"
          (closed)="inviting.set(false)"
          title="Invitar por correo"
        >
          <app-invitations [embedded]="true" />
        </app-dialog>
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
        max-width: 1200px;
        margin: 0 auto;
        padding: 12px 0 32px;
        display: flex;
        flex-direction: column;
        gap: 16px;
      }
      .head {
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        gap: 12px;
      }
      h1 {
        margin: 0;
        font-size: 1.5rem;
      }
      h2 {
        margin: 0 0 12px;
        font-size: 1.05rem;
      }
      h3 {
        margin: 18px 0 8px;
        font-size: 0.95rem;
      }
      .eyebrow {
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--accent);
        font-weight: 700;
        font-size: 0.8rem;
        margin: 0 0 6px;
      }
      .muted {
        color: var(--muted);
        margin: 0;
      }
      .alert {
        margin: 0;
        padding: 10px 12px;
        border-radius: var(--radius);
        background: var(--danger-soft);
        color: var(--danger);
      }
      .back {
        align-self: flex-start;
        background: none;
        border: 0;
        padding: 4px 0;
        color: var(--accent);
        cursor: pointer;
        font: inherit;
      }
      .back:hover {
        text-decoration: underline;
      }
      .toolbar {
        display: flex;
        gap: 10px;
        flex-wrap: wrap;
      }
      .search {
        flex: 1 1 280px;
        max-width: 420px;
      }
      .row {
        display: flex;
        align-items: center;
      }
      .row.gap {
        gap: 10px;
        flex-wrap: wrap;
      }
      .row.space {
        justify-content: space-between;
        gap: 10px;
      }
      .table-card {
        padding: 0;
        overflow: hidden;
      }
      .users-table th,
      .users-table td {
        padding: 10px 14px;
        vertical-align: middle;
      }
      .row-link {
        cursor: pointer;
      }
      .row-link:hover {
        background: var(--accent-soft);
      }
      a.strong {
        font-weight: 600;
      }
      .id {
        color: var(--muted);
        font-size: 0.78rem;
        word-break: break-all;
      }
      .pager {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        flex-wrap: wrap;
        padding: 10px 14px;
        border-top: 1px solid var(--border);
      }
      .page-meta {
        white-space: nowrap;
      }
      .identity {
        display: flex;
        align-items: center;
        gap: 16px;
        padding: 18px 20px;
        flex-wrap: wrap;
      }
      .identity-main {
        flex: 1 1 320px;
        min-width: 0;
      }
      .avatar {
        width: 56px;
        height: 56px;
        border-radius: 50%;
        background: var(--accent);
        color: var(--accent-fg);
        display: grid;
        place-items: center;
        font-size: 1.3rem;
        font-weight: 600;
        flex: none;
      }
      .badges {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 8px;
        margin: 8px 0 0;
      }
      .tabs {
        display: flex;
        gap: 4px;
        border-bottom: 1px solid var(--border);
        overflow-x: auto;
      }
      .tab {
        background: none;
        border: 0;
        border-bottom: 3px solid transparent;
        padding: 10px 16px;
        color: var(--muted);
        cursor: pointer;
        font: inherit;
        white-space: nowrap;
      }
      .tab:hover {
        color: var(--text);
      }
      .tab.active {
        color: var(--accent);
        border-bottom-color: var(--accent);
        font-weight: 600;
      }
      .panel {
        padding: 20px;
        border-radius: var(--radius);
      }
      /* Seguridad: the state at a glance, then one card per task. */
      .sec-overview {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 12px;
        margin: 16px 0;
      }
      .sec-tile {
        display: grid;
        gap: 4px;
        padding: 14px 16px;
        border: 1px solid var(--border);
        border-left: 4px solid var(--border-strong);
        border-radius: var(--radius);
        background: var(--surface);
      }
      .sec-tile.ok {
        border-left-color: var(--ok);
      }
      .sec-tile.warn {
        border-left-color: var(--warn, #b7791f);
      }
      .sec-tile.danger {
        border-left-color: var(--danger, #c0392b);
      }
      .sec-label {
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.06em;
        text-transform: uppercase;
        color: var(--muted);
      }
      .sec-note {
        font-size: 0.85rem;
        color: var(--muted);
      }
      .sec-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(min(100%, 380px), 1fr));
        gap: 16px;
        align-items: start;
      }
      .sec-grid > .panel {
        margin: 0;
      }
      .sec-grid > .wide {
        grid-column: 1 / -1;
      }
      .sec-activity {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
      }
      .grid-two {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
        gap: 14px;
      }
      .form-fields {
        border: 0;
        padding: 0;
        margin: 0;
        display: flex;
        flex-direction: column;
        gap: 14px;
      }
      .toggle-row {
        display: flex;
        gap: 14px;
        flex-wrap: wrap;
        align-items: center;
      }
      .toggle-label span:first-child {
        min-width: 120px;
      }
      .inline-select {
        min-width: 220px;
      }
      .pill-box {
        display: flex;
        flex-direction: column;
        gap: 6px;
        border: 1px dashed var(--border);
        border-radius: var(--radius);
        padding: 12px;
        margin-top: 12px;
      }
      @media (max-width: 720px) {
        .head {
          flex-direction: column;
          align-items: stretch;
        }
      }
    `,
  ],
})
export class UsersPageComponent {
  readonly initialsOf = initialsOf;
  readonly inviting = signal(false);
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

  readonly tabs = USER_TABS;
  readonly tab = toSignal(
    this.route.queryParamMap.pipe(map((params) => toUserTab(params.get('tab')))),
    { initialValue: 'perfil' as UserTab },
  );
  readonly rangeText = computed(() => {
    if (!this.total()) return 'Sin resultados';
    const from = this.page() * this.size() + 1;
    return `Mostrando ${from}–${Math.min(this.total(), from + this.users().length - 1)} de ${this.total()}`;
  });

  readonly usernamePattern = '[A-Za-z0-9._\\-]{3,64}';

  filter = '';
  pageSize = 20;

  createModel: AdminUserCreateRequest = {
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

  private readonly selectedId = signal<string | null>(null);

  get selectedUserId(): string | null {
    return this.selectedId();
  }

  private syncUrl(userId: string | null): void {
    this.selectedId.set(userId);
    if (this.route.snapshot?.queryParamMap.get('user') === userId) return;
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: userId ? { user: userId } : { user: null, tab: null },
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

  /** Each section has its own address (?tab=) so it can be shared and reached with "back". */
  selectTab(tab: UserTab): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { tab: tab === 'perfil' ? null : tab },
      queryParamsHandling: 'merge',
    });
  }

  initials(username: string): string {
    return (username.trim().slice(0, 2) || '?').toUpperCase();
  }

  /** Applications where the person is locked out right now (password or second step). */
  lockedApps(d: AdminUserDetailsResponse): number {
    return d.appStates.filter((st) => this.lockedUntil(st) !== null).length;
  }

  /** The later of the two locks while it has not expired, or null. */
  lockedUntil(st: UserAppStateResponse): string | null {
    const now = Date.now();
    const active = [st.lockPwdUntil, st.lockMfaUntil].filter(
      (until): until is string => !!until && Date.parse(until) > now,
    );
    return active.sort((a, b) => Date.parse(b) - Date.parse(a))[0] ?? null;
  }

  mfaLabel(method?: string | null): string {
    return (method && MFA_LABELS[method]) || 'MFA';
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
