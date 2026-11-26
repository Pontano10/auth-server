import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { forkJoin, of } from 'rxjs';
import { catchError } from 'rxjs/operators';
import {
  AdminApiService,
  AppResponse,
  AppSecurityPolicyViewResponse,
  AttributeDefinition,
  ClientResponse,
  ClientSecurityPolicyViewResponse,
  GroupDetail,
  GroupSummary,
  SessionSecurityResponse,
  UserAttributeValue,
  UserProfileResponse,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { SCOPE_LABEL, ScopeLevel } from '../shared/scope-source.component';
import {
  EffectiveRow,
  LEVELS,
  attributeRows,
  securityRows,
  sessionRows,
  tokenFormatRow,
} from './effective-config';

type Cell = 'define' | 'override' | 'cap' | 'adds' | 'no';

interface MatrixRow {
  setting: string;
  where: string;
  cells: Record<ScopeLevel, Cell>;
  rule: string;
}

/**
 * Which level sets each setting. Same rules as docs/LIMITES_POR_AMBITO.md, GRUPOS.md and
 * SESSION_SECURITY.md; a change there must be reflected here.
 */
const MATRIX: MatrixRow[] = [
  {
    setting: 'Contraseña: longitud, requisitos e historial',
    where: 'Seguridad › Contraseñas',
    cells: { GLOBAL: 'define', APP: 'no', CLIENT: 'no', GROUP: 'no', USER: 'no' },
    rule: 'Solo global: cada persona tiene una única contraseña.',
  },
  {
    setting: 'Intentos fallidos y minutos de bloqueo',
    where: 'Seguridad › Bloqueos · App › Seguridad · Cliente › Seguridad',
    cells: { GLOBAL: 'cap', APP: 'override', CLIENT: 'override', GROUP: 'no', USER: 'no' },
    rule: 'Cliente > aplicación > global, dentro de los topes globales.',
  },
  {
    setting: 'Caducidad de la contraseña',
    where: 'Las mismas pantallas',
    cells: { GLOBAL: 'cap', APP: 'override', CLIENT: 'override', GROUP: 'no', USER: 'no' },
    rule: 'Cliente > aplicación > global; el tope global de días no se puede superar.',
  },
  {
    setting: 'MFA obligatorio',
    where: 'Global, aplicación, cliente y ficha del usuario',
    cells: { GLOBAL: 'cap', APP: 'override', CLIENT: 'override', GROUP: 'no', USER: 'adds' },
    rule: 'Cliente > aplicación > global. Si el global lo fuerza, nadie lo quita; el usuario puede pedirlo para sí.',
  },
  {
    setting: 'Duración e inactividad de la sesión',
    where: 'Seguridad › Sesión · App › Seguridad · Cliente › Seguridad',
    cells: { GLOBAL: 'define', APP: 'override', CLIENT: 'override', GROUP: 'no', USER: 'no' },
    rule: 'Cliente > aplicación > global; el servidor aplica además su máximo técnico.',
  },
  {
    setting: 'Formato del access token',
    where: 'App › Ajustes · Cliente › Tokens',
    cells: { GLOBAL: 'define', APP: 'override', CLIENT: 'override', GROUP: 'no', USER: 'no' },
    rule: 'Cliente > aplicación > configuración del servidor.',
  },
  {
    setting: 'Atributos personalizados',
    where: 'App › Atributos · Grupo · Cliente · Usuario',
    cells: { GLOBAL: 'no', APP: 'define', CLIENT: 'override', GROUP: 'override', USER: 'override' },
    rule: 'Usuario > grupo activo > cliente > valor por defecto de la aplicación. No hay nivel global.',
  },
  {
    setting: 'Roles',
    where: 'App › Roles · Grupo › Roles · Usuario › Roles',
    cells: { GLOBAL: 'no', APP: 'define', CLIENT: 'no', GROUP: 'adds', USER: 'adds' },
    rule: 'Se suman los del usuario y los de sus grupos. Con el scope group:<slug> solo cuenta ese grupo.',
  },
];

const CELL_TEXT: Record<Cell, string> = {
  define: 'Define',
  override: 'Sobrescribe',
  cap: 'Valor base y topes',
  adds: 'Suma',
  no: '—',
};

/**
 * «Cómo se aplica la configuración»: who decides each setting, and for a concrete app, client,
 * group and user, the value in use and the level it comes from.
 */
@Component({
  standalone: true,
  selector: 'app-configuration-page',
  imports: [FormsModule, RouterLink],
  template: `
    <section class="page config-page">
      <header class="page-header">
        <div>
          <h1>Cómo se aplica la configuración</h1>
          <p class="lead">
            Cada ajuste puede venir de cinco niveles. Gana siempre el más concreto que tenga un
            valor; si lo deja vacío, hereda el de arriba. Los topes globales limitan a todos.
          </p>
        </div>
      </header>

      <ol class="levels" aria-label="Niveles, del más general al más concreto">
        @for (level of levels; track level; let i = $index) {
          <li>
            <span class="step">{{ i + 1 }}</span>
            <strong>{{ label(level) }}</strong>
            <span class="muted small">{{ levelHelp[level] }}</span>
          </li>
        }
      </ol>

      <div class="card-surface">
        <h2>Quién decide cada ajuste</h2>
        <p class="muted">
          «Define» pone el valor base; «Sobrescribe» lo cambia para su ámbito (vacío = heredar);
          «Suma» añade a lo que ya hay; «Valor base y topes» marca el valor por defecto y los
          límites que nadie puede rebasar.
        </p>
        <div class="table-scroll">
          <table class="data-table matrix">
            <caption class="sr-only">
              Qué nivel decide cada ajuste
            </caption>
            <thead>
              <tr>
                <th scope="col">Ajuste</th>
                @for (level of levels; track level) {
                  <th scope="col">{{ label(level) }}</th>
                }
                <th scope="col">Regla</th>
              </tr>
            </thead>
            <tbody>
              @for (row of matrix; track row.setting) {
                <tr>
                  <th scope="row">
                    {{ row.setting }}
                    <span class="muted small where">{{ row.where }}</span>
                  </th>
                  @for (level of levels; track level) {
                    <td>
                      <span class="cell" [class]="'cell ' + row.cells[level]">{{
                        cellText(row.cells[level])
                      }}</span>
                    </td>
                  }
                  <td class="muted small">{{ row.rule }}</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>

      <div class="card-surface">
        <h2>Valor que se aplica ahora</h2>
        <p class="muted">
          Elige una aplicación y, si quieres, un cliente, un grupo y una persona: verás qué valor
          tiene cada nivel, cuál gana y por qué.
        </p>
        <div class="pickers">
          <label class="field">
            <span>Aplicación</span>
            <select
              class="select"
              name="app"
              [ngModel]="appCode()"
              (ngModelChange)="pickApp($event)"
            >
              <option value="">Elige una aplicación</option>
              @for (a of apps(); track a.code) {
                <option [value]="a.code">{{ a.name }} ({{ a.code }})</option>
              }
            </select>
          </label>
          <label class="field">
            <span>Cliente</span>
            <select
              class="select"
              name="client"
              [ngModel]="clientId()"
              (ngModelChange)="clientId.set($event); resolve()"
              [disabled]="!appCode()"
            >
              <option value="">Sin cliente concreto</option>
              @for (c of clients(); track c.clientId) {
                <option [value]="c.clientId">{{ c.clientId }}</option>
              }
            </select>
          </label>
          <label class="field">
            <span>Grupo activo</span>
            <select
              class="select"
              name="group"
              [ngModel]="groupId()"
              (ngModelChange)="groupId.set($event); resolve()"
              [disabled]="!appCode()"
            >
              <option value="">Sin grupo</option>
              @for (g of groups(); track g.id) {
                <option [value]="'' + g.id">{{ g.name }}</option>
              }
            </select>
          </label>
          <form class="field user-pick" (ngSubmit)="findUser()">
            <label for="config-user">Persona</label>
            <div class="row gap">
              <input
                id="config-user"
                class="input"
                name="user"
                placeholder="usuario o correo"
                [(ngModel)]="userQuery"
                [disabled]="!appCode()"
              />
              <button class="btn secondary" type="submit" [disabled]="!appCode() || busy()">
                Buscar
              </button>
            </div>
            @if (user(); as u) {
              <span class="muted small"
                >{{ u.username }} ·
                <button type="button" class="linkish" (click)="clearUser()">quitar</button></span
              >
            }
          </form>
        </div>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (!appCode()) {
          <p class="empty muted">Elige una aplicación para ver sus valores efectivos.</p>
        } @else if (busy() && !rows().length) {
          <p class="muted" role="status">Calculando…</p>
        } @else {
          <div class="table-scroll">
            <table class="data-table effective" aria-describedby="effective-legend">
              <thead>
                <tr>
                  <th scope="col">Ajuste</th>
                  @for (level of levels; track level) {
                    <th scope="col">{{ label(level) }}</th>
                  }
                  <th scope="col">Se aplica</th>
                </tr>
              </thead>
              <tbody>
                @for (row of rows(); track row.key) {
                  <tr>
                    <th scope="row">
                      {{ row.label }}
                      @if (row.section) {
                        <span class="muted small where">{{ row.section }}</span>
                      }
                    </th>
                    @for (level of levels; track level) {
                      <td [class.winner]="row.source === level" [class.na]="!row.levels[level]">
                        @if (row.levels[level]; as cell) {
                          {{ cell }}
                        } @else {
                          <span class="muted" aria-label="No aplica">·</span>
                        }
                      </td>
                    }
                    <td class="result">
                      <strong>{{ row.effective }}</strong>
                      <span
                        class="scope-chip"
                        [class.capped]="row.capped"
                        [class.own]="!row.capped"
                        >{{ row.capped ? 'Tope global' : 'De ' + label(row.source) }}</span
                      >
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
          <p id="effective-legend" class="muted small">
            El valor resaltado es el que gana. «·» significa que ese nivel no lo fija (hereda) o que
            no se ha elegido. Para cambiar un valor, ve a
            <a [routerLink]="['/app/apps', appCode()]" [queryParams]="{ tab: 'security' }"
              >la seguridad de la aplicación</a
            >
            @if (clientId()) {
              o
              <a
                [routerLink]="['/app/apps', appCode()]"
                [queryParams]="{ client: clientId(), section: 'security' }"
                >la del cliente</a
              >
            }
            .
          </p>
        }
      </div>
    </section>
  `,
  styles: [
    `
      .config-page {
        max-width: 1180px;
      }
      .levels {
        list-style: none;
        margin: 0;
        padding: 0;
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
        gap: 10px;
      }
      .levels li {
        display: grid;
        gap: 2px;
        padding: 12px 14px;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        background: var(--surface);
      }
      .step {
        width: 22px;
        height: 22px;
        border-radius: 50%;
        display: grid;
        place-items: center;
        background: var(--accent-soft);
        color: var(--accent);
        font-size: 0.75rem;
        font-weight: 700;
      }
      th[scope='row'] {
        font-weight: 600;
        text-transform: none;
        letter-spacing: 0;
        color: var(--text);
        font-size: 0.9rem;
        min-width: 200px;
      }
      .where {
        display: block;
        font-weight: 400;
      }
      .cell {
        display: inline-block;
        padding: 1px 8px;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 600;
        white-space: nowrap;
      }
      .cell.define {
        background: var(--accent);
        color: var(--accent-fg);
      }
      .cell.override {
        background: var(--accent-soft);
        color: var(--accent);
      }
      .cell.cap {
        background: var(--warn-soft);
        color: var(--warn);
      }
      .cell.adds {
        background: var(--ok-soft);
        color: var(--ok);
      }
      .cell.no {
        color: var(--muted);
      }
      .pickers {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 12px 16px;
        align-items: start;
        margin: 8px 0 16px;
      }
      .user-pick {
        margin: 0;
      }
      .linkish {
        border: 0;
        background: none;
        padding: 0;
        color: var(--accent);
        font: inherit;
        cursor: pointer;
        text-decoration: underline;
      }
      .effective td.winner {
        background: var(--accent-soft);
        color: var(--accent);
        font-weight: 600;
      }
      .effective td.na {
        color: var(--muted);
      }
      .result {
        white-space: nowrap;
      }
      .result strong {
        margin-right: 8px;
      }
      .empty {
        padding: 24px;
        text-align: center;
        border: 1px dashed var(--border);
        border-radius: var(--radius);
      }
    `,
  ],
})
export class ConfigurationPageComponent {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);
  readonly levels = LEVELS;
  readonly matrix = MATRIX;
  readonly levelHelp: Record<ScopeLevel, string> = {
    GLOBAL: 'Valores por defecto y topes de todo el sistema.',
    APP: 'Lo que cambia una aplicación para todos sus clientes.',
    CLIENT: 'Un cliente concreto (web, móvil, backend).',
    GROUP: 'La empresa o equipo activo de la persona.',
    USER: 'Lo que se fija para una persona.',
  };
  readonly apps = signal<AppResponse[]>([]);
  readonly clients = signal<ClientResponse[]>([]);
  readonly groups = signal<GroupSummary[]>([]);
  readonly appCode = signal('');
  readonly clientId = signal('');
  readonly groupId = signal('');
  readonly user = signal<UserProfileResponse | null>(null);
  readonly rows = signal<EffectiveRow[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  userQuery = '';
  private request = 0;
  readonly hasSelection = computed(() => !!this.appCode());

  constructor() {
    this.api
      .listApps()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (apps) => this.apps.set(apps.filter((a) => a.code !== 'GLOBAL')),
        error: (e: unknown) => this.error.set(humanizeError(e)),
      });
    this.api
      .groups()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({ next: (g) => this.groups.set(g), error: () => this.groups.set([]) });
  }

  label(level: ScopeLevel): string {
    return SCOPE_LABEL[level];
  }
  cellText(cell: Cell): string {
    return CELL_TEXT[cell];
  }

  pickApp(code: string): void {
    this.appCode.set(code);
    this.clientId.set('');
    this.clients.set([]);
    this.rows.set([]);
    if (!code) return;
    this.api
      .listClients(code)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({ next: (c) => this.clients.set(c), error: () => this.clients.set([]) });
    this.resolve();
  }

  findUser(): void {
    const q = this.userQuery.trim();
    if (!q) return;
    this.api
      .listUsersPage(q, 0, 5)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: ({ items: found }) => {
          const match = found.find((u) => u.username === q || u.email === q) ?? found[0] ?? null;
          if (!match) {
            this.error.set('No hay ninguna persona con ese usuario o correo.');
            return;
          }
          this.error.set(null);
          this.user.set(match);
          this.resolve();
        },
        error: (e: unknown) => this.error.set(humanizeError(e)),
      });
  }

  clearUser(): void {
    this.user.set(null);
    this.userQuery = '';
    this.resolve();
  }

  /** Loads every level for the current selection and recomputes the table. */
  resolve(): void {
    const app = this.appCode();
    if (!app) return;
    const client = this.clientId();
    const groupId = Number(this.groupId()) || null;
    const user = this.user();
    const ticket = ++this.request;
    this.busy.set(true);
    this.error.set(null);
    const optional = <T>(source: import('rxjs').Observable<T>) =>
      source.pipe(catchError(() => of(null)));
    forkJoin({
      appPolicy: optional(this.api.getAppSecurityPolicy(app)),
      clientPolicy: client
        ? optional(this.api.getClientSecurityPolicy(client))
        : of<ClientSecurityPolicyViewResponse | null>(null),
      sessionGlobal: optional(this.api.getSessionSecurity('global')),
      sessionApp: optional(this.api.getSessionSecurity('app', app)),
      sessionClient: client
        ? optional(this.api.getSessionSecurity('client', client))
        : of<SessionSecurityResponse | null>(null),
      appInfo: optional(this.api.getApp(app)),
      clientInfo: client ? optional(this.api.getClient(client)) : of<ClientResponse | null>(null),
      definitions: optional(this.api.attributeDefinitions(app)),
      clientAttributes: client
        ? optional(this.api.clientAttributes(app, client))
        : of<UserAttributeValue[] | null>(null),
      group: groupId ? optional(this.api.group(groupId)) : of<GroupDetail | null>(null),
      userAttributes: user
        ? optional(this.api.userAttributes(user.userId))
        : of<UserAttributeValue[] | null>(null),
    })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (data) => {
          if (ticket !== this.request) return;
          const rows: EffectiveRow[] = [];
          if (data.appPolicy)
            rows.push(
              ...securityRows(
                data.appPolicy as AppSecurityPolicyViewResponse,
                data.clientPolicy,
                user,
              ),
            );
          rows.push(...sessionRows(data.sessionGlobal, data.sessionApp, data.sessionClient));
          rows.push(tokenFormatRow(data.appInfo, data.clientInfo));
          rows.push(
            ...attributeRows(
              (data.definitions ?? []) as AttributeDefinition[],
              data.clientAttributes ?? [],
              data.group,
              data.userAttributes ?? [],
              app,
            ),
          );
          this.rows.set(rows);
          this.busy.set(false);
        },
        error: (e: unknown) => {
          if (ticket !== this.request) return;
          this.error.set(humanizeError(e));
          this.busy.set(false);
        },
      });
  }
}
