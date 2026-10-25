import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Component, computed, inject, signal } from '@angular/core';

import { FormsModule } from '@angular/forms';
import {
  AdminApiService,
  AppCreateRequest,
  AppResponse,
  AppUpdateRequest,
} from '../../services/admin-api.service';
import { Router } from '@angular/router';
import { PermissionsService } from '../../core/permissions.service';
import { humanizeError } from '../../utils/humanize-error';

@Component({
  standalone: true,
  selector: 'app-apps-page',
  imports: [FormsModule],
  template: `
    <section class="wrapper">
      <header>
        <p class="eyebrow">Apps</p>
        <h1>Gestion de aplicaciones</h1>
        <p class="muted">Gestiona las aplicaciones registradas y accede a su configuracion.</p>
      </header>

      <div class="actions">
        @if (canManageApps()) {
          <form class="card form" (ngSubmit)="save()" #appForm="ngForm">
            <fieldset class="form-fields" [disabled]="busy()">
              <div class="row space">
                <h3>{{ editingCode() ? 'Editar app' : 'Crear app' }}</h3>
                <button
                  class="btn secondary"
                  type="button"
                  (click)="startCreate()"
                  [disabled]="busy()"
                >
                  Nuevo
                </button>
              </div>
              <div class="grid-two">
                <label>
                  <span>Codigo</span>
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
                <span>Descripcion</span>
                <textarea
                  class="textarea"
                  name="description"
                  [(ngModel)]="formModel.description"
                  rows="2"
                ></textarea>
              </label>
              <label>
                <span>Formato del access token</span>
                <select
                  class="input"
                  name="appTokenFormat"
                  [(ngModel)]="formModel.accessTokenFormat"
                >
                  <option value="INHERIT">Heredar configuración global</option>
                  <option value="OPAQUE">Opaco</option>
                  <option value="JWT">JWT firmado</option>
                </select>
              </label>
              <p class="muted small">
                Se aplica a las próximas emisiones. Cada cliente puede elegir otro formato.
              </p>
              <button class="btn primary" type="submit" [disabled]="appForm.invalid || busy()">
                {{ editingCode() ? 'Guardar' : 'Crear' }}
              </button>
            </fieldset>
          </form>
        } @else {
          <div class="card muted-note">
            <h3>Apps</h3>
            <p class="muted">No tienes permisos para crear/editar apps (requiere superadmin).</p>
          </div>
        }
      </div>

      <div class="card">
        <div class="card-header row">
          <h3>Apps registradas</h3>
          <button class="btn secondary" type="button" (click)="load()" [disabled]="busy()">
            Recargar
          </button>
        </div>
        @if (error()) {
          <p class="muted">{{ error() }}</p>
        }
        <div class="endpoint-list">
          @for (app of apps(); track app.code) {
            <div
              class="app-row"
              tabindex="0"
              (click)="goToApp(app.code)"
              (keydown.enter)="goToApp(app.code)"
              (keydown.space)="$event.preventDefault(); goToApp(app.code)"
            >
              <div>
                <p class="eyebrow small">{{ app.code }}</p>
                <strong>{{ app.name }}</strong>
                <p class="muted">{{ app.description || 'Sin descripcion' }}</p>
              </div>
              @if (canManageApps()) {
                <div class="row gap">
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="startEdit(app); $event.stopPropagation()"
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
                </div>
              }
            </div>
          }
          @if (!apps().length && !busy()) {
            <p>No hay apps registradas.</p>
          }
        </div>
      </div>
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
        color: var(--ok);
      }
      .method.post {
        background: var(--accent);
        color: var(--accent);
      }
      .method.put {
        background: var(--warn);
        color: var(--warn);
      }
      .method.delete {
        background: var(--danger);
        color: var(--danger);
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
  private readonly perms = inject(PermissionsService);

  readonly apps = signal<AppResponse[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly canManageApps = computed(() => this.perms.isSuperadmin());

  readonly editingCode = signal<string | null>(null);
  formModel: AppCreateRequest = {
    code: '',
    name: '',
    description: '',
    accessTokenFormat: 'INHERIT',
  };

  constructor() {
    this.load();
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
