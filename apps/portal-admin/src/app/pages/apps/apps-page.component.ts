import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Component, computed, inject, signal } from '@angular/core';

import { FormsModule } from '@angular/forms';
import { AdminApiService, AppCreateRequest, AppResponse } from '../../services/admin-api.service';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { PermissionsService } from '../../core/permissions.service';
import { humanizeError } from '../../utils/humanize-error';
import { ConfigTransferComponent } from './config-transfer.component';
import { DialogComponent } from '../shared/dialog.component';

@Component({
  standalone: true,
  selector: 'app-apps-page',
  imports: [FormsModule, RouterLink, ConfigTransferComponent, DialogComponent],
  template: `
    <section class="wrapper">
      <header class="page-header">
        <div>
          <h1>Aplicaciones</h1>
          <p class="lead">
            Cada aplicación agrupa sus clientes, roles, atributos y su propia seguridad. Ábrela para
            configurarla.
          </p>
        </div>
        @if (canManageApps()) {
          <div class="actions">
            <button class="btn secondary" type="button" (click)="transferOpen.set(true)">
              Exportar o importar
            </button>
            <button class="btn primary" type="button" (click)="newApp()" [disabled]="busy()">
              Nueva aplicación
            </button>
          </div>
        }
      </header>

      <div class="card-surface list-card">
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
            class="select narrow"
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
          <button
            class="btn secondary"
            type="button"
            (click)="load()"
            [disabled]="busy()"
            aria-label="Recargar"
            title="Recargar"
          >
            ↻
          </button>
        </div>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        <p class="muted small count" role="status">
          {{ filtered().length }} de {{ apps().length }} aplicaciones
        </p>
        <div class="table-scroll">
          <table class="data-table apps-table">
            <thead>
              <tr>
                <th scope="col">Aplicación</th>
                <th scope="col">Descripción</th>
                <th scope="col">Access token</th>
                <th scope="col"><span class="sr-only">Abrir</span></th>
              </tr>
            </thead>
            <tbody>
              @for (app of filtered(); track app.code) {
                <tr class="app-row" (click)="goToApp(app.code)">
                  <td>
                    <a
                      class="app-link"
                      [routerLink]="['/app/apps', app.code]"
                      (click)="$event.stopPropagation()"
                      ><strong>{{ app.name }}</strong></a
                    >
                    <span class="code-tag">{{ app.code }}</span>
                  </td>
                  <td class="muted">{{ app.description || '—' }}</td>
                  <td>
                    @if (!app.accessTokenFormat || app.accessTokenFormat === 'INHERIT') {
                      <span class="scope-chip">Heredado de Global</span>
                    } @else {
                      {{ formatLabel(app.accessTokenFormat) }}
                    }
                  </td>
                  <td class="chevron" aria-hidden="true">›</td>
                </tr>
              } @empty {
                @if (busy()) {
                  <tr>
                    <td colspan="4" class="muted empty" role="status">Cargando aplicaciones…</td>
                  </tr>
                } @else {
                  <tr>
                    <td colspan="4" class="muted empty">No hay aplicaciones que coincidan.</td>
                  </tr>
                }
              }
            </tbody>
          </table>
        </div>
      </div>

      @if (canManageApps()) {
        <app-dialog
          [open]="creating()"
          (closed)="creating.set(false)"
          title="Nueva aplicación"
          description="Después podrás añadirle clientes, roles y atributos."
        >
          <form (ngSubmit)="save()" #appForm="ngForm">
            <fieldset class="form-fields" [disabled]="busy()">
              <label class="field">
                <span>Nombre</span>
                <input
                  class="input"
                  name="name"
                  [(ngModel)]="formModel.name"
                  required
                  maxlength="128"
                />
              </label>
              <label class="field">
                <span>Código</span>
                <input
                  class="input"
                  name="code"
                  [(ngModel)]="formModel.code"
                  required
                  maxlength="64"
                  placeholder="Ej: STARGOLD"
                  aria-describedby="app-code-help"
                />
                <small id="app-code-help" class="muted small"
                  >Identificador fijo: no se puede cambiar después.</small
                >
              </label>
              <label class="field">
                <span>Descripción</span>
                <textarea
                  class="textarea"
                  name="description"
                  [(ngModel)]="formModel.description"
                  rows="2"
                ></textarea>
              </label>
              <label class="field">
                <span>Formato del access token</span>
                <select
                  class="select"
                  name="appTokenFormat"
                  [(ngModel)]="formModel.accessTokenFormat"
                >
                  <option value="INHERIT">Heredar la configuración global</option>
                  <option value="OPAQUE">Opaco</option>
                  <option value="JWT">JWT firmado</option>
                </select>
              </label>
              @if (error()) {
                <p class="alert" role="alert">{{ error() }}</p>
              }
              <div class="modal-actions">
                <button class="btn secondary" type="button" (click)="creating.set(false)">
                  Cancelar
                </button>
                <button class="btn primary" type="submit" [disabled]="appForm.invalid || busy()">
                  Crear
                </button>
              </div>
            </fieldset>
          </form>
        </app-dialog>

        <app-dialog
          wide
          [open]="transferOpen()"
          (closed)="transferOpen.set(false)"
          title="Exportar o importar la configuración"
        >
          <app-config-transfer (applied)="load()" />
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
        max-width: 1100px;
        margin: 0 auto;
      }
      .list-card {
        padding: 16px;
      }
      .toolbar {
        margin-bottom: 8px;
      }
      .grow {
        flex: 1 1 260px;
        width: auto;
      }
      .narrow {
        flex: 0 1 220px;
        width: auto;
      }
      .count {
        margin: 4px 0 8px;
      }
      .app-row {
        cursor: pointer;
        transition: background-color 120ms ease;
      }
      .app-row:hover,
      .app-row:focus-within {
        background: var(--accent-soft);
      }
      .app-row td {
        vertical-align: middle;
        padding-block: 12px;
      }
      .app-row strong {
        margin-right: 8px;
      }
      .app-link {
        color: inherit;
        text-decoration: none;
      }
      .app-link:hover {
        text-decoration: underline;
      }
      .chevron {
        text-align: right;
        color: var(--muted);
        font-size: 1.3rem;
      }
      .empty {
        text-align: center;
        padding: 24px;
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
  readonly creating = signal(false);
  readonly transferOpen = signal(false);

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
  formModel: AppCreateRequest = {
    code: '',
    name: '',
    description: '',
    accessTokenFormat: 'INHERIT',
  };

  constructor() {
    this.load();
    // Old links: ?edit=new opens the dialog; ?edit=<code> goes to that app's settings.
    const edit = this.route.snapshot.queryParamMap.get('edit');
    if (edit === 'new') this.newApp();
    else if (edit)
      void this.router.navigate(['/app/apps', edit], { queryParams: { tab: 'settings' } });
  }

  formatLabel(format?: string | null): string {
    return format === 'JWT' ? 'JWT firmado' : format === 'OPAQUE' ? 'Opaco' : 'Hereda el global';
  }

  newApp(): void {
    if (!this.canManageApps()) return;
    this.formModel = { code: '', name: '', description: '', accessTokenFormat: 'INHERIT' };
    this.error.set(null);
    this.creating.set(true);
  }

  goToApp(code: string): void {
    void this.router.navigate(['/app/apps', code]);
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

  save(): void {
    if (!this.canManageApps()) return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .createApp(this.formModel)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (app) => {
          this.busy.set(false);
          this.creating.set(false);
          void this.router.navigate(['/app/apps', app.code]);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }
}
