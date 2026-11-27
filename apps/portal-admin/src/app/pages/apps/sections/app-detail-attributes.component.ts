import {
  Component,
  DestroyRef,
  Input,
  OnChanges,
  SimpleChanges,
  inject,
  signal,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { of, switchMap } from 'rxjs';
import {
  AdminApiService,
  AttributeDefinition,
  AttributeType,
  ClientResponse,
  UserAttributeValue,
} from '../../../services/admin-api.service';
import { humanizeError } from '../../../utils/humanize-error';

const TYPE_LABEL: Record<AttributeType, string> = {
  STRING: 'Texto',
  NUMBER: 'Número',
  BOOLEAN: 'Sí / no',
};

@Component({
  standalone: true,
  selector: 'app-detail-attributes',
  imports: [FormsModule],
  template: `
    <section class="stack">
      <div class="card-surface section-box">
        <h3>Atributos personalizados</h3>
        <p class="muted">
          Datos propios de esta aplicación sobre cada usuario (departamento, nº de empleado…). Solo
          los administradores de la aplicación fijan los valores, así que la aplicación puede fiarse
          de ellos. Llegan en el token de acceso (claim
          <code>urn:construk:auth:attributes:v1</code>) únicamente a los clientes que tengan el
          scope <code>attributes</code> permitido y lo pidan.
        </p>
        <p class="muted">
          El valor que llega se elige por niveles, del más concreto al más general:
          <strong>usuario</strong> → <strong>grupo activo</strong> → <strong>cliente</strong> →
          <strong>valor por defecto</strong> de la aplicación. Un nivel vacío hereda del siguiente.
        </p>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        <ul class="role-list">
          @for (def of definitions(); track def.id) {
            <li>
              <div>
                <strong>{{ def.label }}</strong>
                <span class="badge">{{ typeLabel(def.type) }}</span>
                <code>{{ def.key }}</code>
                <small class="muted">
                  @if (def.defaultValue) {
                    Por defecto: {{ def.defaultValue }}
                  } @else {
                    Sin valor por defecto
                  }
                </small>
              </div>
              <div class="row gap">
                <button
                  class="btn secondary"
                  type="button"
                  (click)="startRename(def)"
                  [disabled]="busy()"
                >
                  Editar
                </button>
                <button class="btn danger" type="button" (click)="remove(def)" [disabled]="busy()">
                  Eliminar
                </button>
              </div>
            </li>
          }
          @if (!definitions().length && !busy()) {
            <p>Sin atributos.</p>
          }
        </ul>
      </div>
      <form class="card-surface form" (ngSubmit)="save()" #form="ngForm">
        <fieldset class="form-fields" [disabled]="busy()">
          <h3>{{ editing() ? 'Editar atributo' : 'Nuevo atributo' }}</h3>
          <label class="field">
            <span>Nombre visible</span>
            <input class="input" name="label" [(ngModel)]="label" maxlength="80" required />
          </label>
          <label class="field">
            <span>Valor por defecto</span>
            <input
              class="input"
              name="defaultValue"
              [(ngModel)]="defaultValue"
              maxlength="256"
              placeholder="Vacío: sin valor por defecto"
            />
            <small class="muted"
              >Lo recibe quien no tenga valor propio, de grupo ni de cliente.</small
            >
          </label>
          @if (!editing()) {
            <label class="field">
              <span>Clave en el token</span>
              <input
                class="input"
                name="key"
                [(ngModel)]="key"
                maxlength="40"
                pattern="[a-z][a-z0-9_]*"
                placeholder="department"
                required
              />
              <small class="muted">Minúsculas, números y _. No se podrá cambiar.</small>
            </label>
            <label class="field">
              <span>Tipo</span>
              <select class="select" name="type" [(ngModel)]="type">
                <option value="STRING">Texto</option>
                <option value="NUMBER">Número</option>
                <option value="BOOLEAN">Sí / no</option>
              </select>
            </label>
          }
          <div class="row gap">
            <button class="btn primary" type="submit" [disabled]="form.invalid || busy()">
              {{ editing() ? 'Guardar' : 'Crear' }}
            </button>
            @if (editing()) {
              <button class="btn secondary" type="button" (click)="reset()">Cancelar</button>
            }
          </div>
        </fieldset>
      </form>
      @if (definitions().length && clients().length) {
        <div class="card-surface section-box">
          <h3>Valores por cliente</h3>
          <p class="muted">
            Se aplican a todos los usuarios que entran por ese cliente, salvo que el usuario o su
            grupo activo tengan su propio valor. Vacío: hereda el valor por defecto.
          </p>
          <label class="field">
            <span>Cliente</span>
            <select
              class="select"
              name="client"
              [ngModel]="clientId()"
              (ngModelChange)="selectClient($event)"
            >
              <option value="">Elige un cliente…</option>
              @for (c of clients(); track c.clientId) {
                <option [value]="c.clientId">{{ c.clientId }}</option>
              }
            </select>
          </label>
          @if (clientId()) {
            <ul class="role-list">
              @for (v of clientValues(); track v.defId) {
                <li>
                  <label class="field">
                    <span
                      >{{ v.label }} <code>{{ v.key }}</code></span
                    >
                    <input
                      class="input"
                      [name]="'cv-' + v.defId"
                      [(ngModel)]="drafts[v.defId]"
                      maxlength="256"
                      [placeholder]="placeholderFor(v.defId)"
                    />
                  </label>
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="saveClientValue(v)"
                    [disabled]="busy()"
                  >
                    Guardar
                  </button>
                </li>
              }
            </ul>
          }
        </div>
      }
    </section>
  `,
  styleUrls: ['../app-detail-shared.css'],
})
export class AppDetailAttributesComponent implements OnChanges {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  @Input({ required: true }) appCode = '';

  readonly definitions = signal<AttributeDefinition[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly editing = signal<AttributeDefinition | null>(null);
  readonly clients = signal<ClientResponse[]>([]);
  readonly clientId = signal('');
  readonly clientValues = signal<UserAttributeValue[]>([]);
  drafts: Record<number, string> = {};
  label = '';
  key = '';
  type: AttributeType = 'STRING';
  defaultValue = '';
  readonly typeLabel = (t: AttributeType) => TYPE_LABEL[t];

  ngOnChanges(changes: SimpleChanges): void {
    const change = changes['appCode'];
    if (!change || change.currentValue === change.previousValue || !this.appCode) return;
    this.reset();
    this.load();
  }

  load(): void {
    this.busy.set(true);
    this.api
      .attributeDefinitions(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) => {
          this.definitions.set(rows);
          this.busy.set(false);
        },
        error: (e: unknown) => this.fail(e),
      });
    this.api
      .listClients(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) => this.clients.set(rows ?? []),
        error: () => this.clients.set([]),
      });
    if (this.clientId()) this.selectClient(this.clientId());
  }

  selectClient(clientId: string): void {
    this.clientId.set(clientId);
    this.clientValues.set([]);
    this.drafts = {};
    if (!clientId) return;
    this.api
      .clientAttributes(this.appCode, clientId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) => {
          this.clientValues.set(rows);
          this.drafts = Object.fromEntries(rows.map((r) => [r.defId, r.value ?? '']));
        },
        error: (e: unknown) => this.fail(e),
      });
  }

  placeholderFor(defId: number): string {
    const def = this.definitions().find((d) => d.id === defId);
    return def?.defaultValue ? `Hereda: ${def.defaultValue}` : 'Sin valor';
  }

  saveClientValue(v: UserAttributeValue): void {
    this.busy.set(true);
    this.error.set(null);
    this.api
      .setClientAttribute(this.appCode, this.clientId(), v.defId, this.drafts[v.defId] ?? '')
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (saved) => {
          this.drafts[v.defId] = saved.value ?? '';
          this.busy.set(false);
        },
        error: (e: unknown) => this.fail(e),
      });
  }

  startRename(def: AttributeDefinition): void {
    this.editing.set(def);
    this.label = def.label;
    this.defaultValue = def.defaultValue ?? '';
  }

  reset(): void {
    this.editing.set(null);
    this.label = '';
    this.key = '';
    this.type = 'STRING';
    this.defaultValue = '';
  }

  save(): void {
    const target = this.editing();
    const wantedDefault = this.defaultValue.trim();
    const request = target
      ? this.api.renameAttribute(this.appCode, target.id, this.label)
      : this.api.createAttribute(this.appCode, {
          key: this.key,
          label: this.label,
          type: this.type,
        });
    this.busy.set(true);
    this.error.set(null);
    request
      .pipe(
        switchMap((saved) =>
          wantedDefault !== (target?.defaultValue ?? '')
            ? this.api.setAttributeDefault(this.appCode, saved.id, wantedDefault)
            : of(saved),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe({
        next: () => {
          this.reset();
          this.load();
        },
        error: (e: unknown) => this.fail(e),
      });
  }

  remove(def: AttributeDefinition): void {
    if (
      !window.confirm(
        `¿Eliminar «${def.label}»? Se borran también los valores de todos los usuarios.`,
      )
    )
      return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .deleteAttribute(this.appCode, def.id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({ next: () => this.load(), error: (e: unknown) => this.fail(e) });
  }

  private fail(e: unknown): void {
    this.error.set(humanizeError(e));
    this.busy.set(false);
  }
}
