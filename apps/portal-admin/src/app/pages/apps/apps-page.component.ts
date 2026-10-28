import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Component, computed, effect, inject, signal, untracked } from '@angular/core';

import { FormsModule } from '@angular/forms';
import {
  AdminApiService,
  AppCreateRequest,
  AppResponse,
  AppUpdateRequest,
} from '../../services/admin-api.service';
import { ActivatedRoute, Router } from '@angular/router';
import { toSignal } from '@angular/core/rxjs-interop';
import { map } from 'rxjs';
import { PermissionsService } from '../../core/permissions.service';
import { humanizeError } from '../../utils/humanize-error';

@Component({
  standalone: true,
  selector: 'app-apps-page',
  imports: [FormsModule],
  template: `
    <section class="wrapper">
      @if (!editing()) {
        <header>
          <p class="eyebrow">Apps</p>
          <h1>Aplicaciones</h1>
          <p class="muted">Las aplicaciones registradas y el acceso a su configuración.</p>
        </header>

        <div class="card">
          <div class="toolbar">
            <input
              class="input grow"
              type="search"
              name="search"
              placeholder="Buscar por código, nombre o descripción"
              aria-label="Buscar aplicaciones"
              [ngModel]="text()"
              (ngModelChange)="text.set($event)"
            />
            <select
              class="select"
              name="format"
              aria-label="Formato del access token"
              [ngModel]="format()"
              (ngModelChange)="format.set($event)"
            >
              <option value="">Cualquier formato</option>
              <option value="INHERIT">Hereda el global</option>
              <option value="OPAQUE">Opaco</option>
              <option value="JWT">JWT firmado</option>
            </select>
            <button class="btn secondary" type="button" (click)="load()" [disabled]="busy()">
              Recargar
            </button>
            @if (canManageApps()) {
              <button class="btn primary" type="button" (click)="newApp()" [disabled]="busy()">
                Nueva aplicación
              </button>
            }
          </div>
          @if (error()) {
            <p class="muted" role="alert">{{ error() }}</p>
          }
          <p class="muted count" role="status">{{ filtered().length }} de {{ apps().length }}</p>
          <div class="table-scroll">
            <table class="data-table apps-table">
              <thead>
                <tr>
                  <th scope="col">Código</th>
                  <th scope="col">Nombre</th>
                  <th scope="col">Descripción</th>
                  <th scope="col">Access token</th>
                  <th scope="col"></th>
                </tr>
              </thead>
              <tbody>
                @for (app of filtered(); track app.code) {
                  <tr
                    class="app-row"
                    tabindex="0"
                    (click)="goToApp(app.code)"
                    (keydown.enter)="goToApp(app.code)"
                    (keydown.space)="$event.preventDefault(); goToApp(app.code)"
                  >
                    <td>
                      <strong>{{ app.code }}</strong>
                    </td>
                    <td>{{ app.name }}</td>
                    <td class="muted">{{ app.description || 'Sin descripción' }}</td>
                    <td class="muted">{{ formatLabel(app.accessTokenFormat) }}</td>
                    <td class="actions-cell">
                      @if (canManageApps()) {
                        <button
                          class="btn secondary"
                          type="button"
                          (click)="editApp(app); $event.stopPropagation()"
                        >
                          Editar
                        </button>
                        <button
                          class="btn danger"
                          type="button"
                          (click)="remove(app.code); $event.stopPropagation()"
                          [disabled]="busy()"
                        >
                          Eliminar
                        </button>
                      }
                    </td>
                  </tr>
                } @empty {
                  @if (!busy()) {
                    <tr>
                      <td colspan="5" class="muted">No hay aplicaciones que coincidan.</td>
                    </tr>
                  }
                }
              </tbody>
            </table>
          </div>
        </div>
      } @else if (canManageApps()) {
        <header>
          <button class="btn secondary" type="button" (click)="backToList()">← Aplicaciones</button>
          <p class="eyebrow top">Aplicación</p>
          <h1>{{ editingCode() ? formModel.name || editingCode() : 'Nueva aplicación' }}</h1>
        </header>
        <form class="card form" (ngSubmit)="save()" #appForm="ngForm">
          <fieldset class="form-fields" [disabled]="busy()">
            <div class="grid-two">
              <label>
                <span>Código</span>
                <input
                  class="input"
                  name="code"
                  [(ngModel)]="formModel.code"
                  required
                  maxlength="64"
                  [readonly]="!!editingCode()"
                />
              </label>
              <label>
                <span>Nombre</span>
                <input
                  class="input"
                  name="name"
                  [(ngModel)]="formModel.name"
                  required
                  maxlength="128"
                />
              </label>
            </div>
            <label>
              <span>Descripción</span>
              <textarea
                class="textarea"
                name="description"
                [(ngModel)]="formModel.description"
                rows="2"
              ></textarea>
            </label>
            <label>
              <span>Formato del access token</span>
              <select class="input" name="appTokenFormat" [(ngModel)]="formModel.accessTokenFormat">
                <option value="INHERIT">Heredar configuración global</option>
                <option value="OPAQUE">Opaco</option>
                <option value="JWT">JWT firmado</option>
              </select>
            </label>
            <p class="muted small">
              Se aplica a las próximas emisiones. Cada cliente puede elegir otro formato.
            </p>
            @if (error()) {
              <p class="muted" role="alert">{{ error() }}</p>
            }
            <div class="row gap">
              <button class="btn primary" type="submit" [disabled]="appForm.invalid || busy()">
                {{ editingCode() ? 'Guardar' : 'Crear' }}
              </button>
              @if (editingCode()) {
                <button class="btn secondary" type="button" (click)="goToApp(editingCode()!)">
                  Abrir configuración
                </button>
              }
            </div>
          </fieldset>
        </form>
      } @else {
        <div class="card muted-note">
          <h3>Apps</h3>
          <p class="muted">No tienes permisos para crear/editar apps (requiere superadmin).</p>
          <button class="btn secondary" type="button" (click)="backToList()">← Aplicaciones</button>
        </div>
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
        max-width: 1100px;
        margin: 0 auto;
      }
      header {
        margin-bottom: 20px;
      }
      .eyebrow {
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--accent);
        font-weight: 700;
        font-size: 0.85rem;
        margin: 0 0 8px 0;
      }
      h1 {
        margin: 0 0 10px 0;
      }
      .muted {
        color: var(--muted);
        margin: 0;
      }
      .row {
        display: flex;
        align-items: center;
      }
      .row.space {
        justify-content: space-between;
      }
      .row.gap {
        gap: 8px;
      }
      .actions {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
        gap: 16px;
        margin-bottom: 16px;
      }
      .form label {
        display: flex;
        flex-direction: column;
        gap: 6px;
        margin-bottom: 10px;
        color: var(--muted);
      }
      .form input,
      .form textarea {
        box-sizing: border-box;
        width: 100%;
        max-width: 100%;
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 8px;
        padding: 8px 10px;
        color: var(--text);
      }
      .form button {
        margin-top: 4px;
        padding: 8px 12px;
        border: none;
        border-radius: var(--radius);
        background: var(--accent);
        color: var(--bg);
        font-weight: 700;
        cursor: pointer;
      }
      .card-header.row {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
      }
      code {
        background: var(--surface-2);
        padding: 2px 6px;
        border-radius: 6px;
        color: var(--accent);
      }
      .pill-bar {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 10px;
        margin: 20px 0;
      }
      .pill {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 12px;
        background: var(--surface-2);
      }
      .pill.danger {
        border-color: var(--danger);
        background: var(--danger-soft);
      }
      .pill .label {
        display: block;
        color: var(--muted);
        font-size: 0.85rem;
      }
      .card {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 18px;
        background: var(--surface);
        box-shadow: var(--shadow);
      }
      .endpoint-list {
        display: flex;
        flex-direction: column;
        gap: 12px;
        margin-top: 14px;
      }
      .app-row {
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 12px;
        display: flex;
        justify-content: space-between;
        gap: 12px;
        cursor: pointer;
        transition:
          border-color 120ms ease,
          box-shadow 120ms ease;
      }
      .toolbar {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        margin-bottom: 8px;
      }
      .grow {
        flex: 1 1 240px;
      }
      .count {
        margin: 4px 0 8px;
      }
      .actions-cell {
        white-space: nowrap;
        text-align: right;
      }
      .actions-cell .btn + .btn {
        margin-left: 6px;
      }
      .eyebrow.top {
        margin-top: 12px;
      }
      .app-row:hover {
        border-color: var(--accent);
        box-shadow: 0 0 0 2px var(--accent-soft);
      }
      .method {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        font-weight: 700;
        font-size: 0.85rem;
        padding: 6px 10px;
        border-radius: var(--radius);
        color: var(--bg);
        background: var(--muted);
      }
      .method.get {
        background: var(--ok);
      }
      .method.post {
        background: var(--accent);
      }
      .method.put {
        background: var(--warn);
      }
      .method.delete {
        background: var(--danger);
      }
      .note {
        margin: 4px 0 0 0;
        color: var(--muted);
        font-size: 0.95rem;
      }
      @media (max-width: 640px) {
        .app-row {
          flex-direction: column;
        }
      }
      .grid-two {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
        gap: 10px;
      }
      .grid-two > * {
        min-width: 0;
      }
      .eyebrow.small {
        font-size: 0.75rem;
      }
      .muted-note h3 {
        margin: 0 0 6px 0;
      }
      .danger {
        background: var(--danger-soft);
        color: var(--danger);
        border: 1px solid var(--danger);
      }
    `,
  ],
})
export class AppsPageComponent {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  private readonly perms = inject(PermissionsService);

  readonly apps = signal<AppResponse[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly canManageApps = computed(() => this.perms.isSuperadmin());

  readonly text = signal('');
  readonly format = signal('');
  readonly filtered = computed(() => {
    const q = this.text().trim().toLowerCase();
    const format = this.format();
    return this.apps().filter(
      (a) =>
        (!format || (a.accessTokenFormat ?? 'INHERIT') === format) &&
        (!q || [a.code, a.name, a.description].some((v) => v?.toLowerCase().includes(q))),
    );
  });
  /** ?edit=new opens the empty form; ?edit=<code> edits that app; none shows the table. */
  private readonly editParam = toSignal(
    this.route.queryParamMap.pipe(map((params) => params.get('edit'))),
    { initialValue: null as string | null },
  );
  readonly editing = computed(() => this.editParam() !== null);
  readonly editingCode = signal<string | null>(null);
  formModel: AppCreateRequest = {
    code: '',
    name: '',
    description: '',
    accessTokenFormat: 'INHERIT',
  };

  constructor() {
    this.load();
    effect(() => {
      const param = this.editParam();
      const apps = this.apps();
      untracked(() => {
        if (param === null) return;
        if (param === 'new') {
          if (this.editingCode() !== null || !this.formModel.code) this.startCreate();
          return;
        }
        const app = apps.find((a) => a.code === param);
        if (app && this.editingCode() !== app.code) this.startEdit(app);
      });
    });
  }

  formatLabel(format?: string | null): string {
    return format === 'JWT' ? 'JWT firmado' : format === 'OPAQUE' ? 'Opaco' : 'Hereda el global';
  }

  newApp(): void {
    this.setEdit('new');
  }

  editApp(app: AppResponse): void {
    this.setEdit(app.code);
  }

  backToList(): void {
    this.setEdit(null);
  }

  private setEdit(edit: string | null): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { edit },
      queryParamsHandling: 'merge',
    });
  }

  goToApp(code: string): void {
    this.router.navigate(['/app/apps', code]);
  }

  load(): void {
    this.busy.set(true);
    this.error.set(null);
    this.api
      .listApps()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (apps) => {
          this.apps.set(apps);
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  startCreate(): void {
    if (!this.canManageApps()) return;
    this.editingCode.set(null);
    this.formModel = { code: '', name: '', description: '', accessTokenFormat: 'INHERIT' };
  }

  startEdit(app: AppResponse): void {
    if (!this.canManageApps()) return;
    this.editingCode.set(app.code);
    this.formModel = {
      code: app.code,
      name: app.name,
      description: app.description ?? '',
      accessTokenFormat: app.accessTokenFormat ?? 'INHERIT',
    };
  }

  save(): void {
    if (!this.canManageApps()) return;
    const editingCode = this.editingCode();
    this.busy.set(true);
    this.error.set(null);

    if (!editingCode) {
      this.api
        .createApp(this.formModel)
        .pipe(takeUntilDestroyed(this.destroyRef))
        .subscribe({
          next: (app) => {
            this.apps.set([app, ...this.apps().filter((a) => a.code !== app.code)]);
            this.startCreate();
            this.busy.set(false);
            this.backToList();
          },
          error: (err) => {
            this.error.set(humanizeError(err));
            this.busy.set(false);
          },
        });
      return;
    }

    const payload: AppUpdateRequest = {
      name: this.formModel.name,
      description: this.formModel.description,
      accessTokenFormat: this.formModel.accessTokenFormat,
    };

    this.api
      .updateApp(editingCode, payload)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (app) => {
          this.apps.set(this.apps().map((a) => (a.code === app.code ? app : a)));
          this.formModel = {
            code: app.code,
            name: app.name,
            description: app.description ?? '',
            accessTokenFormat: app.accessTokenFormat ?? 'INHERIT',
          };
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  remove(code: string): void {
    if (!this.canManageApps()) return;
    if (!confirm(`Eliminar app ${code}?`)) {
      return;
    }
    this.busy.set(true);
    this.error.set(null);
    this.api
      .deleteApp(code)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.apps.set(this.apps().filter((a) => a.code !== code));
          if (this.editingCode() === code) {
            this.startCreate();
          }
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }
}
