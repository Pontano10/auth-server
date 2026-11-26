import { Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Observable } from 'rxjs';
import {
  AdminApiService,
  GroupAttributeValue,
  GroupDetail,
  GroupSummary,
} from '../../services/admin-api.service';
import { PermissionsService } from '../../core/permissions.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * Groups of users (companies, teams). Members inherit the roles given to the group, and the
 * group's attributes travel in the token so a client app knows, for example, which database
 * schema serves the group.
 */
@Component({
  standalone: true,
  selector: 'app-groups-page',
  imports: [FormsModule],
  template: `
    <section class="page">
      <header class="page-head">
        <p class="eyebrow">Identidad</p>
        <h1>Grupos</h1>
        <p>
          Un grupo agrupa usuarios (una empresa, un equipo). Sus miembros heredan los roles del
          grupo, y los atributos del grupo viajan en el token para que cada aplicación sepa, por
          ejemplo, a qué esquema de base de datos conectarse.
        </p>
      </header>

      @if (error()) {
        <p class="alert" role="alert">{{ error() }}</p>
      }

      <div class="card-surface panel">
        <h2>Grupos</h2>
        @if (superadmin()) {
          <form class="row-space" (ngSubmit)="create()">
            <input
              class="input"
              name="slug"
              aria-label="Código del grupo"
              placeholder="código (no cambia nunca)"
              maxlength="40"
              [(ngModel)]="newSlug"
            />
            <input
              class="input"
              name="name"
              aria-label="Nombre del grupo"
              placeholder="Nombre"
              maxlength="80"
              [(ngModel)]="newName"
            />
            <button class="btn" type="submit" [disabled]="busy() || !newSlug || !newName">
              Crear grupo
            </button>
          </form>
        }
        @if (!list().length && !busy()) {
          <p class="muted">No hay grupos todavía.</p>
        }
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Código</th>
                <th scope="col">Nombre</th>
                <th scope="col">Miembros</th>
                <th scope="col">Estado</th>
                <th scope="col"><span class="sr-only">Acciones</span></th>
              </tr>
            </thead>
            <tbody>
              @for (g of list(); track g.id) {
                <tr>
                  <td>
                    <code>{{ g.slug }}</code>
                  </td>
                  <td>{{ g.name }}</td>
                  <td>{{ g.members }}</td>
                  <td>{{ g.enabled ? 'Activo' : 'Desactivado' }}</td>
                  <td class="end">
                    <button class="btn secondary sm" type="button" (click)="open(g.id)">
                      Abrir
                    </button>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>

      @if (detail(); as d) {
        <div class="card-surface panel">
          <div class="row-space">
            <h2>
              {{ d.name }} <span class="muted">· {{ d.slug }}</span>
            </h2>
            @if (superadmin()) {
              <span>
                <button class="btn secondary sm" type="button" (click)="toggle(d)">
                  {{ d.enabled ? 'Desactivar' : 'Activar' }}
                </button>
                <button class="btn secondary sm" type="button" (click)="remove(d)">Eliminar</button>
              </span>
            }
          </div>
          @if (!d.enabled) {
            <p class="muted">
              Grupo desactivado: sus miembros no heredan roles ni el grupo aparece en los tokens.
            </p>
          }

          <h3>Aplicación propietaria</h3>
          <p class="muted small" data-testid="group-owner">
            {{
              d.ownerApp
                ? 'La aplicación ' +
                  d.ownerApp +
                  ' puede gestionar este grupo con su cliente de máquina (miembros, sus roles y sus atributos).'
                : 'Ninguna: solo lo gestionan personas administradoras.'
            }}
          </p>
          @if (superadmin()) {
            <form class="row-space" (ngSubmit)="setOwner(d)">
              <input
                class="input"
                name="owner"
                aria-label="Aplicación propietaria (código)"
                placeholder="código de aplicación (vacío = ninguna)"
                [(ngModel)]="ownerApp"
              />
              <button class="btn secondary" type="submit" [disabled]="busy()">
                Guardar propietaria
              </button>
            </form>
          }

          <h3>Miembros</h3>
          <form class="row-space" (ngSubmit)="addMember(d)">
            <input
              class="input"
              name="member"
              aria-label="Usuario a añadir"
              placeholder="nombre de usuario"
              [(ngModel)]="memberName"
            />
            <button class="btn secondary" type="submit" [disabled]="busy() || !memberName">
              Añadir
            </button>
          </form>
          @for (m of d.members; track m.userId) {
            <div class="row-space">
              <span>
                {{ m.username }} <span class="muted">{{ m.email }}</span>
                @if (m.groupAdmin) {
                  <strong> · admin del grupo</strong>
                }
              </span>
              <span>
                @if (superadmin()) {
                  <button
                    class="btn secondary sm"
                    type="button"
                    (click)="setAdmin(d, m.userId, !m.groupAdmin)"
                  >
                    {{ m.groupAdmin ? 'Quitar admin' : 'Hacer admin' }}
                  </button>
                }
                <button class="btn secondary sm" type="button" (click)="removeMember(d, m.userId)">
                  Quitar
                </button>
              </span>
            </div>
          }

          <h3>Roles heredados</h3>
          <p class="muted">
            Todos los miembros reciben estos roles de aplicación. Los roles GLOBAL no se pueden dar
            a un grupo.
          </p>
          <form class="row-space" (ngSubmit)="addRole(d)">
            <input
              class="input"
              name="roleApp"
              aria-label="Código de la aplicación"
              placeholder="aplicación"
              [(ngModel)]="roleApp"
            />
            <input
              class="input"
              name="roleName"
              aria-label="Nombre del rol"
              placeholder="rol"
              [(ngModel)]="roleName"
            />
            <button
              class="btn secondary"
              type="submit"
              [disabled]="busy() || !roleApp || !roleName"
            >
              Añadir rol
            </button>
          </form>
          @for (r of d.roles; track r.appCode + r.name) {
            <div class="row-space">
              <span>{{ r.appCode }} · {{ r.name }}</span>
              <button
                class="btn secondary sm"
                type="button"
                (click)="removeRole(d, r.appCode, r.name)"
              >
                Quitar
              </button>
            </div>
          }

          <h3>Atributos del grupo</h3>
          <p class="muted">
            Viajan en el token, en el claim <code>urn:construk:auth:groups:v1</code>, solo hacia
            clientes con el permiso <code>attributes</code>. No pongas contraseñas ni cadenas de
            conexión: solo identificadores.
          </p>
          @if (!d.attributes.length) {
            <p class="muted">Ninguna de tus aplicaciones define atributos personalizados.</p>
          }
          @for (a of d.attributes; track a.defId) {
            <div class="row-space">
              <label class="field">
                <span>
                  {{ a.label }} <span class="muted">· {{ a.appCode }} · {{ a.key }}</span>
                </span>
                <input
                  class="input"
                  maxlength="256"
                  [attr.aria-label]="a.label"
                  [ngModel]="a.value ?? ''"
                  (ngModelChange)="draft(a, $event)"
                />
              </label>
              <button
                class="btn secondary"
                type="button"
                (click)="saveAttribute(d, a)"
                [disabled]="busy() || !dirty(a)"
              >
                Guardar
              </button>
            </div>
          }
        </div>
      }
    </section>
  `,
})
export class GroupsPageComponent implements OnInit {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);
  private readonly perms = inject(PermissionsService);

  readonly superadmin = computed(() => this.perms.isSuperadmin());
  readonly list = signal<GroupSummary[]>([]);
  readonly detail = signal<GroupDetail | null>(null);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);

  newSlug = '';
  newName = '';
  memberName = '';
  ownerApp = '';
  roleApp = '';
  roleName = '';
  private readonly edits = new Map<number, string>();

  ngOnInit(): void {
    this.reload();
  }

  reload(): void {
    this.run(this.api.groups(), (rows) => this.list.set(rows));
  }

  open(id: number): void {
    this.edits.clear();
    this.run(this.api.group(id), (d) => {
      this.detail.set(d);
      this.ownerApp = d.ownerApp ?? '';
    });
  }

  setOwner(d: GroupDetail): void {
    const code = this.ownerApp.trim();
    this.change(this.api.setGroupOwner(d.id, code ? code : null), true);
  }

  create(): void {
    this.run(
      this.api.createGroup({ slug: this.newSlug.trim(), name: this.newName.trim() }),
      (d) => {
        this.newSlug = '';
        this.newName = '';
        this.detail.set(d);
        this.reload();
      },
    );
  }

  toggle(d: GroupDetail): void {
    this.change(this.api.updateGroup(d.id, { enabled: !d.enabled }), true);
  }

  remove(d: GroupDetail): void {
    if (!confirm(`¿Eliminar el grupo «${d.name}»? Sus miembros dejarán de heredar sus roles.`))
      return;
    this.run(this.api.deleteGroup(d.id), () => {
      this.detail.set(null);
      this.reload();
    });
  }

  addMember(d: GroupDetail): void {
    this.change(this.api.addGroupMember(d.id, this.memberName), true, () => (this.memberName = ''));
  }

  removeMember(d: GroupDetail, userId: string): void {
    this.change(this.api.removeGroupMember(d.id, userId), true);
  }

  setAdmin(d: GroupDetail, userId: string, admin: boolean): void {
    this.change(this.api.setGroupAdmin(d.id, userId, admin), false);
  }

  addRole(d: GroupDetail): void {
    this.change(
      this.api.addGroupRole(d.id, this.roleApp.trim(), this.roleName.trim()),
      false,
      () => {
        this.roleApp = '';
        this.roleName = '';
      },
    );
  }

  removeRole(d: GroupDetail, appCode: string, name: string): void {
    this.change(this.api.removeGroupRole(d.id, appCode, name), false);
  }

  draft(a: GroupAttributeValue, value: string | null): void {
    this.edits.set(a.defId, value ?? '');
  }

  dirty(a: GroupAttributeValue): boolean {
    return this.edits.has(a.defId) && this.edits.get(a.defId) !== (a.value ?? '');
  }

  saveAttribute(d: GroupDetail, a: GroupAttributeValue): void {
    this.change(
      this.api.setGroupAttribute(d.id, a.defId, this.edits.get(a.defId) ?? ''),
      false,
      () => this.edits.delete(a.defId),
    );
  }

  private change(call: Observable<GroupDetail>, reloadList: boolean, after?: () => void): void {
    this.run(call, (d) => {
      this.detail.set(d);
      after?.();
      if (reloadList) this.reload();
    });
  }

  private run<T>(call: Observable<T>, next: (value: T) => void): void {
    this.busy.set(true);
    this.error.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (value) => {
        next(value);
        this.busy.set(false);
      },
      error: (e: unknown) => {
        this.error.set(humanizeError(e));
        this.busy.set(false);
      },
    });
  }
}
