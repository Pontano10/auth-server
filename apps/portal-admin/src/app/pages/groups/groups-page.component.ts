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
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { DialogComponent } from '../shared/dialog.component';
import { ScopeLadderComponent } from '../shared/scope-ladder.component';
import { ScopeSourceComponent } from '../shared/scope-source.component';

/**
 * Groups of users (companies, teams). Members inherit the roles given to the group, and the
 * group's attributes travel in the token so a client app knows, for example, which database
 * schema serves the group.
 */
@Component({
  standalone: true,
  selector: 'app-groups-page',
  imports: [FormsModule, RouterLink, DialogComponent, ScopeLadderComponent, ScopeSourceComponent],
  template: `
    <section class="page">
      @if (detail(); as d) {
        <a class="eyebrow-link" routerLink="/app/groups" (click)="close()">← Grupos</a>
        <header class="page-header">
          <div>
            <h1>
              {{ d.name }} <span class="code-tag">{{ d.slug }}</span>
              <span class="badge" [class.ok]="d.enabled">{{
                d.enabled ? 'Activo' : 'Desactivado'
              }}</span>
            </h1>
            <p class="lead">
              {{ d.members.length }} {{ d.members.length === 1 ? 'miembro' : 'miembros' }} ·
              {{ d.roles.length }} {{ d.roles.length === 1 ? 'rol heredado' : 'roles heredados' }}
            </p>
          </div>
          @if (superadmin()) {
            <div class="actions">
              <button class="btn secondary" type="button" (click)="toggle(d)" [disabled]="busy()">
                {{ d.enabled ? 'Desactivar' : 'Activar' }}
              </button>
              <button class="btn danger" type="button" (click)="remove(d)" [disabled]="busy()">
                Eliminar
              </button>
            </div>
          }
        </header>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (!d.enabled) {
          <p class="notice">
            Grupo desactivado: sus miembros no heredan roles ni el grupo aparece en los tokens.
          </p>
        }

        <div class="detail-grid">
          <div class="card-surface">
            <h2>Miembros</h2>
            <p class="muted">Reciben los roles y atributos de este grupo.</p>
            <form class="inline-form" (ngSubmit)="addMember(d)">
              <label class="field">
                <span class="sr-only">Usuario a añadir</span>
                <input
                  class="input"
                  name="member"
                  aria-label="Usuario a añadir"
                  placeholder="Nombre de usuario"
                  [(ngModel)]="memberName"
                />
              </label>
              <button class="btn secondary" type="submit" [disabled]="busy() || !memberName">
                Añadir
              </button>
            </form>
            @if (!d.members.length) {
              <p class="muted empty">Todavía no hay miembros.</p>
            }
            <ul class="item-list">
              @for (m of d.members; track m.userId) {
                <li>
                  <span class="who">
                    <strong>{{ m.username }}</strong>
                    <span class="muted small">{{ m.email }}</span>
                    @if (m.groupAdmin) {
                      <span class="badge ok">Admin del grupo</span>
                    }
                  </span>
                  <span class="row gap">
                    @if (superadmin()) {
                      <button
                        class="btn secondary sm"
                        type="button"
                        (click)="setAdmin(d, m.userId, !m.groupAdmin)"
                      >
                        {{ m.groupAdmin ? 'Quitar admin' : 'Hacer admin' }}
                      </button>
                    }
                    <button
                      class="btn secondary sm"
                      type="button"
                      (click)="removeMember(d, m.userId)"
                    >
                      Quitar
                    </button>
                  </span>
                </li>
              }
            </ul>
          </div>

          <div class="card-surface">
            <h2>Roles heredados</h2>
            <p class="muted">
              Todos los miembros los reciben, sumados a los suyos. Los roles GLOBAL no se pueden dar
              a un grupo.
            </p>
            <form class="inline-form" (ngSubmit)="addRole(d)">
              <label class="field">
                <span class="sr-only">Código de la aplicación</span>
                <input
                  class="input"
                  name="roleApp"
                  aria-label="Código de la aplicación"
                  placeholder="Aplicación (código)"
                  [(ngModel)]="roleApp"
                />
              </label>
              <label class="field">
                <span class="sr-only">Nombre del rol</span>
                <input
                  class="input"
                  name="roleName"
                  aria-label="Nombre del rol"
                  placeholder="Rol"
                  [(ngModel)]="roleName"
                />
              </label>
              <button
                class="btn secondary"
                type="submit"
                [disabled]="busy() || !roleApp || !roleName"
              >
                Añadir rol
              </button>
            </form>
            @if (!d.roles.length) {
              <p class="muted empty">Sin roles: los miembros solo tienen los suyos.</p>
            }
            <ul class="item-list">
              @for (r of d.roles; track r.appCode + r.name) {
                <li>
                  <span>{{ r.appCode }} · {{ r.name }}</span>
                  <button
                    class="btn secondary sm"
                    type="button"
                    (click)="removeRole(d, r.appCode, r.name)"
                  >
                    Quitar
                  </button>
                </li>
              }
            </ul>
          </div>

          <div class="card-surface span-two">
            <h2>Atributos del grupo</h2>
            <app-scope-ladder
              here="GROUP"
              [levels]="['APP', 'CLIENT', 'GROUP', 'USER']"
              [names]="{ GROUP: d.slug }"
            />
            <p class="muted">
              Viajan en el token, en el claim <code>urn:construk:auth:groups:v1</code>, solo hacia
              clientes con el permiso <code>attributes</code>. No pongas contraseñas ni cadenas de
              conexión: solo identificadores. Vacío = se usa el del cliente o el valor por defecto
              de la aplicación.
            </p>
            @if (!d.attributes.length) {
              <p class="muted empty">
                Ninguna de tus aplicaciones define atributos personalizados.
              </p>
            } @else {
              <table class="data-table attr-table">
                <thead>
                  <tr>
                    <th scope="col">Atributo</th>
                    <th scope="col">Valor en este grupo</th>
                    <th scope="col"><span class="sr-only">Acciones</span></th>
                  </tr>
                </thead>
                <tbody>
                  @for (a of d.attributes; track a.defId) {
                    <tr>
                      <th scope="row">
                        {{ a.label }}
                        <span class="muted small">{{ a.appCode }} · {{ a.key }}</span>
                      </th>
                      <td>
                        <input
                          class="input"
                          maxlength="256"
                          [attr.aria-label]="a.label"
                          placeholder="Heredado"
                          [ngModel]="a.value ?? ''"
                          (ngModelChange)="draft(a, $event)"
                        />
                      </td>
                      <td class="end">
                        @if (a.value) {
                          <app-scope-source here="GROUP" source="GROUP" />
                        } @else {
                          <span class="scope-chip">Hereda del cliente o de la app</span>
                        }
                        <button
                          class="btn secondary sm"
                          type="button"
                          (click)="saveAttribute(d, a)"
                          [disabled]="busy() || !dirty(a)"
                        >
                          Guardar
                        </button>
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            }
          </div>

          <div class="card-surface span-two">
            <h2>Aplicación propietaria</h2>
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
              <form class="inline-form" (ngSubmit)="setOwner(d)">
                <label class="field">
                  <span class="sr-only">Aplicación propietaria (código)</span>
                  <input
                    class="input"
                    name="owner"
                    aria-label="Aplicación propietaria (código)"
                    placeholder="Código de aplicación (vacío = ninguna)"
                    [(ngModel)]="ownerApp"
                  />
                </label>
                <button class="btn secondary" type="submit" [disabled]="busy()">
                  Guardar propietaria
                </button>
              </form>
            }
          </div>
        </div>
      } @else {
        <header class="page-header">
          <div>
            <h1>Grupos</h1>
            <p class="lead">
              Un grupo reúne personas (una empresa, un equipo). Sus miembros suman los roles del
              grupo, y sus atributos viajan en el token para que cada aplicación sepa, por ejemplo,
              a qué esquema de base de datos conectarse.
            </p>
          </div>
          @if (superadmin()) {
            <div class="actions">
              <button class="btn primary" type="button" (click)="creating.set(true)">
                Nuevo grupo
              </button>
            </div>
          }
        </header>

        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }

        <div class="card-surface list-card">
          @if (!list().length && !busy()) {
            <p class="muted empty">No hay grupos todavía.</p>
          } @else {
            <div class="table-scroll">
              <table class="data-table">
                <thead>
                  <tr>
                    <th scope="col">Grupo</th>
                    <th scope="col">Miembros</th>
                    <th scope="col">Estado</th>
                    <th scope="col"><span class="sr-only">Abrir</span></th>
                  </tr>
                </thead>
                <tbody>
                  @for (g of list(); track g.id) {
                    <tr class="click-row" (click)="open(g.id)">
                      <td>
                        <a
                          class="entity"
                          [routerLink]="['/app/groups', g.id]"
                          (click)="$event.preventDefault(); $event.stopPropagation(); open(g.id)"
                          >{{ g.name }}</a
                        >
                        <span class="code-tag">{{ g.slug }}</span>
                      </td>
                      <td>{{ g.members }}</td>
                      <td>
                        <span class="badge" [class.ok]="g.enabled">{{
                          g.enabled ? 'Activo' : 'Desactivado'
                        }}</span>
                      </td>
                      <td class="end chevron" aria-hidden="true">›</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }
        </div>
      }

      @if (superadmin()) {
        <app-dialog
          [open]="creating()"
          (closed)="creating.set(false)"
          title="Nuevo grupo"
          description="Después podrás añadir miembros, roles y atributos."
        >
          <form (ngSubmit)="create()">
            <label class="field">
              <span>Nombre del grupo</span>
              <input
                class="input"
                name="name"
                maxlength="80"
                placeholder="Ej: Acme S.L."
                [(ngModel)]="newName"
              />
            </label>
            <label class="field">
              <span>Código del grupo</span>
              <input
                class="input mono"
                name="slug"
                maxlength="40"
                placeholder="acme"
                aria-describedby="group-slug-help"
                [(ngModel)]="newSlug"
              />
              <small id="group-slug-help" class="muted small"
                >No cambia nunca. Es el que usan las aplicaciones en el scope
                <code>group:&lt;código&gt;</code>.</small
              >
            </label>
            <div class="modal-actions">
              <button class="btn secondary" type="button" (click)="creating.set(false)">
                Cancelar
              </button>
              <button class="btn primary" type="submit" [disabled]="busy() || !newSlug || !newName">
                Crear grupo
              </button>
            </div>
          </form>
        </app-dialog>
      }
    </section>
  `,
  styles: [
    `
      .detail-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
        gap: 16px;
      }
      .detail-grid .span-two {
        grid-column: 1 / -1;
      }
      .list-card {
        padding: 8px 16px;
      }
      .item-list {
        list-style: none;
        margin: 12px 0 0;
        padding: 0;
      }
      .item-list li {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        padding: 8px 0;
        border-top: 1px solid var(--border);
      }
      .who {
        display: flex;
        gap: 8px;
        align-items: baseline;
        flex-wrap: wrap;
      }
      .empty {
        padding: 16px 0 4px;
      }
      .end {
        text-align: right;
        white-space: nowrap;
      }
      .end app-scope-source {
        margin-right: 8px;
      }
      .attr-table th[scope='row'] {
        text-transform: none;
        letter-spacing: 0;
        color: var(--text);
        font-size: 0.9rem;
      }
      .attr-table th[scope='row'] .muted {
        display: block;
        font-weight: 400;
      }
      .attr-table td,
      .attr-table th {
        vertical-align: middle;
      }
      .click-row {
        cursor: pointer;
      }
      .click-row:hover {
        background: var(--accent-soft);
      }
      .chevron {
        color: var(--muted);
        font-size: 1.3rem;
      }
      .code-tag {
        margin-left: 8px;
      }
      .notice {
        border: 1px solid var(--warn);
        background: var(--warn-soft);
        border-radius: var(--radius);
        padding: 10px 14px;
        margin: 0 0 16px;
      }
      @media (max-width: 760px) {
        .detail-grid {
          grid-template-columns: 1fr;
        }
      }
    `,
  ],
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
  readonly creating = signal(false);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute, { optional: true });

  newSlug = '';
  newName = '';
  memberName = '';
  ownerApp = '';
  roleApp = '';
  roleName = '';
  private readonly edits = new Map<number, string>();

  ngOnInit(): void {
    this.reload();
    // /app/groups/:id opens that group as its own page.
    this.route?.paramMap.pipe(takeUntilDestroyed(this.destroyRef)).subscribe((params) => {
      const id = Number(params.get('id'));
      if (id) this.load(id);
      else this.detail.set(null);
    });
  }

  reload(): void {
    this.run(this.api.groups(), (rows) => this.list.set(rows));
  }

  /** Goes to the group's own page. */
  open(id: number): void {
    this.load(id);
    this.router.navigate(['/app/groups', id]).catch(() => undefined);
  }

  close(): void {
    this.detail.set(null);
  }

  private load(id: number): void {
    if (this.detail()?.id === id) return;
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
        this.creating.set(false);
        this.reload();
        this.open(d.id);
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
      this.router.navigate(['/app/groups']).catch(() => undefined);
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
