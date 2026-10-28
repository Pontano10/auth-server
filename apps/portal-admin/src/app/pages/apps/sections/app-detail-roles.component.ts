import { computed } from '@angular/core';
import { PermissionsService } from '../../../core/permissions.service';
import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { humanizeError } from '../../../utils/humanize-error';

import { Component, Input, OnChanges, SimpleChanges, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { AdminApiService, RoleResponse } from '../../../services/admin-api.service';

@Component({
  standalone: true,
  selector: 'app-detail-roles',
  imports: [FormsModule],
  template: `
    <section class="stack">
      <div class="card-surface section-box">
        <div class="row space">
          <h3>Roles</h3>
          <button class="btn secondary" type="button" (click)="loadRoles()" [disabled]="busy()">
            Recargar
          </button>
        </div>
        @if (errorRoles()) {
          <p class="muted">{{ errorRoles() }}</p>
        }
        <ul class="role-list">
          @if (appCode === 'GLOBAL') {
            <li class="implicit-role">
              <div>
                <strong>user</strong> <span class="badge">implícito</span>
                <p class="muted">
                  Lo tiene todo usuario con acceso, no se asigna. Solo da acceso a «Mi perfil», sin
                  UUID ni roles a la vista, y con sus sesiones y accesos más recientes.
                </p>
              </div>
            </li>
          }
          @for (role of roles(); track role.id) {
            <li>
              <strong>{{ role.name }}</strong>
              <div class="row gap">
                @if (isSuperadmin()) {
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="startRename(role)"
                    [disabled]="busy()"
                  >
                    Editar
                  </button>
                }
                @if (isSuperadmin()) {
                  <button
                    class="btn danger"
                    type="button"
                    (click)="deleteRole(role)"
                    [disabled]="busy()"
                  >
                    Eliminar
                  </button>
                }
              </div>
            </li>
          }
          @if (!roles().length && !busy() && appCode !== 'GLOBAL') {
            <p>Sin roles.</p>
          }
        </ul>
      </div>
      @if (isSuperadmin()) {
        <form class="card-surface form" (ngSubmit)="createRole()" #roleForm="ngForm">
          <fieldset class="form-fields" [disabled]="busy()">
            <h3>{{ editingRole ? 'Editar rol' : 'Crear rol' }}</h3>
            <label class="field">
              <span>Nombre</span>
              <input class="input" name="roleName" [(ngModel)]="newRole" required />
            </label>
            <div class="row gap">
              <button class="btn primary" type="submit" [disabled]="roleForm.invalid || busy()">
                {{ editingRole ? 'Actualizar' : 'Crear' }}
              </button>
              @if (isSuperadmin()) {
                <button class="btn secondary" type="button" (click)="resetRoleForm()">
                  Limpiar
                </button>
              }
            </div>
            @if (errorRoles()) {
              <p class="muted">{{ errorRoles() }}</p>
            }
          </fieldset>
        </form>
      }
    </section>
  `,
  styleUrls: ['../app-detail-shared.css'],
})
export class AppDetailRolesComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());

  @Input({ required: true }) appCode = '';

  readonly busy = signal(false);
  readonly roles = signal<RoleResponse[]>([]);
  readonly errorRoles = signal<string | null>(null);
  newRole = '';
  editingRole: string | null = null;

  ngOnChanges(changes: SimpleChanges): void {
    const change = changes['appCode'];
    if (!change || change.currentValue === change.previousValue) return;
    if (!this.appCode) return;
    this.resetRoleForm();
    this.loadRoles();
  }

  loadRoles(): void {
    if (!this.appCode) return;
    this.api
      .listRoles(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => this.roles.set(list),
        error: (err) => this.errorRoles.set(this.humanize(err)),
      });
  }

  createRole(): void {
    if (!this.isSuperadmin() || this.busy()) return;
    if (!this.appCode) return;
    const name = this.newRole.trim();
    if (!name) return;
    this.busy.set(true);
    this.errorRoles.set(null);

    const finish = () => {
      this.newRole = '';
      this.editingRole = null;
      this.busy.set(false);
    };

    const oldName = this.editingRole;
    const request$ = oldName
      ? this.api.updateRole(this.appCode, oldName, { name })
      : this.api.createRole(this.appCode, { name });

    request$.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (role) => {
        const others = oldName ? this.roles().filter((r) => r.name !== oldName) : this.roles();
        this.roles.set([role, ...others.filter((r) => r.name !== role.name)]);
        finish();
      },
      error: (err) => {
        this.errorRoles.set(this.humanize(err));
        this.busy.set(false);
      },
    });
  }

  deleteRole(role: RoleResponse): void {
    if (!this.isSuperadmin() || this.busy()) return;
    if (!this.appCode) return;
    if (!confirm(`Eliminar rol ${role.name}?`)) return;
    this.busy.set(true);
    this.errorRoles.set(null);
    this.api
      .deleteRole(this.appCode, role.name)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.roles.set(this.roles().filter((r) => r.name !== role.name));
          this.busy.set(false);
        },
        error: (err) => {
          this.errorRoles.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  startRename(role: RoleResponse): void {
    this.editingRole = role.name;
    this.newRole = role.name;
  }

  resetRoleForm(): void {
    this.newRole = '';
    this.editingRole = null;
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
