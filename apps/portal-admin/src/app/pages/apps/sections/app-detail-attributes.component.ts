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
import {
  AdminApiService,
  AttributeDefinition,
  AttributeType,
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
        @if (error()) {
          <p role="alert" class="muted">{{ error() }}</p>
        }
        <ul class="role-list">
          @for (def of definitions(); track def.id) {
            <li>
              <div>
                <strong>{{ def.label }}</strong>
                <span class="badge">{{ typeLabel(def.type) }}</span>
                <code>{{ def.key }}</code>
              </div>
              <div class="row gap">
                <button
                  class="btn secondary"
                  type="button"
                  (click)="startRename(def)"
                  [disabled]="busy()"
                >
                  Renombrar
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
          <h3>{{ editing() ? 'Renombrar atributo' : 'Nuevo atributo' }}</h3>
          <label class="field">
            <span>Nombre visible</span>
            <input class="input" name="label" [(ngModel)]="label" maxlength="80" required />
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
  label = '';
  key = '';
  type: AttributeType = 'STRING';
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
  }

  startRename(def: AttributeDefinition): void {
    this.editing.set(def);
    this.label = def.label;
  }

  reset(): void {
    this.editing.set(null);
    this.label = '';
    this.key = '';
    this.type = 'STRING';
  }

  save(): void {
    const target = this.editing();
    const request = target
      ? this.api.renameAttribute(this.appCode, target.id, this.label)
      : this.api.createAttribute(this.appCode, {
          key: this.key,
          label: this.label,
          type: this.type,
        });
    this.busy.set(true);
    this.error.set(null);
    request.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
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
