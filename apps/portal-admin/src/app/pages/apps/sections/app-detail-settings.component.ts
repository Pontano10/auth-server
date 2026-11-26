import { Component, DestroyRef, inject, input, output, signal, effect } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import {
  AccessTokenFormat,
  AdminApiService,
  AppResponse,
} from '../../../services/admin-api.service';
import { humanizeError } from '../../../utils/humanize-error';
import { DialogComponent } from '../../shared/dialog.component';
import { ScopeSourceComponent } from '../../shared/scope-source.component';

/**
 * «Ajustes» of an application: its name, description and token format, plus the danger zone.
 * Before, this was a second form on the apps list that replaced the table.
 */
@Component({
  standalone: true,
  selector: 'app-detail-settings',
  imports: [FormsModule, DialogComponent, ScopeSourceComponent],
  template: `
    <section class="stack">
      <form class="card-surface" (ngSubmit)="save()" #f="ngForm">
        <h3>Datos de la aplicación</h3>
        <p class="muted">El código identifica la aplicación en los tokens y no se puede cambiar.</p>
        <fieldset class="form-fields" [disabled]="busy()">
          <div class="grid-two">
            <label class="field">
              <span>Nombre</span>
              <input class="input" name="name" [(ngModel)]="name" required maxlength="128" />
            </label>
            <label class="field">
              <span>Código</span>
              <input class="input mono" name="code" [value]="app().code" readonly />
            </label>
            <label class="field span-two">
              <span>Descripción</span>
              <textarea
                class="textarea"
                name="description"
                rows="2"
                [(ngModel)]="description"
              ></textarea>
            </label>
            <div class="field span-two">
              <label for="app-token-format">Formato del access token</label>
              <div class="row gap wrap">
                <select
                  id="app-token-format"
                  class="select format"
                  name="appTokenFormat"
                  [(ngModel)]="format"
                >
                  <option value="INHERIT">Heredar la configuración global</option>
                  <option value="OPAQUE">Opaco</option>
                  <option value="JWT">JWT firmado</option>
                </select>
                <app-scope-source here="APP" [source]="format === 'INHERIT' ? 'GLOBAL' : 'APP'" />
              </div>
              <small class="muted small"
                >Se aplica a las próximas emisiones. Cada cliente puede elegir otro formato y el
                suyo gana.</small
              >
            </div>
          </div>
          @if (error()) {
            <p class="alert" role="alert">{{ error() }}</p>
          }
          @if (saved()) {
            <p class="muted" role="status">Cambios guardados.</p>
          }
          <div class="row gap">
            <button class="btn primary" type="submit" [disabled]="f.invalid || busy()">
              Guardar
            </button>
          </div>
        </fieldset>
      </form>

      <div class="card-surface danger-zone">
        <div class="row space">
          <div>
            <h3>Eliminar la aplicación</h3>
            <p class="muted">
              Borra la aplicación con sus clientes, roles y audiencias. Las cuentas de las personas
              no se borran.
            </p>
          </div>
          <button class="btn danger" type="button" (click)="confirming.set(true)">
            Eliminar aplicación
          </button>
        </div>
      </div>

      <app-dialog
        [open]="confirming()"
        (closed)="confirming.set(false)"
        [title]="'¿Eliminar ' + app().name + '?'"
        description="No se puede deshacer. Los clientes de la aplicación dejarán de poder iniciar sesión."
      >
        <label class="field">
          <span>Escribe el código {{ app().code }} para confirmar</span>
          <input
            class="input mono"
            name="confirmCode"
            [(ngModel)]="confirmCode"
            autocomplete="off"
          />
        </label>
        <div class="modal-actions">
          <button class="btn secondary" type="button" (click)="confirming.set(false)">
            Cancelar
          </button>
          <button
            class="btn danger"
            type="button"
            [disabled]="confirmCode !== app().code || busy()"
            (click)="remove()"
          >
            Eliminar
          </button>
        </div>
      </app-dialog>
    </section>
  `,
  styles: [
    `
      .format {
        flex: 0 1 320px;
        width: auto;
      }
      .danger-zone {
        border-color: var(--danger-soft);
      }
    `,
  ],
})
export class AppDetailSettingsComponent {
  private readonly api = inject(AdminApiService);
  private readonly router = inject(Router);
  private readonly destroyRef = inject(DestroyRef);
  readonly app = input.required<AppResponse>();
  readonly changed = output<AppResponse>();
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly saved = signal(false);
  readonly confirming = signal(false);
  name = '';
  description = '';
  format: AccessTokenFormat = 'INHERIT';
  confirmCode = '';

  constructor() {
    effect(() => {
      const app = this.app();
      this.name = app.name;
      this.description = app.description ?? '';
      this.format = app.accessTokenFormat ?? 'INHERIT';
    });
  }

  save(): void {
    this.busy.set(true);
    this.error.set(null);
    this.saved.set(false);
    this.api
      .updateApp(this.app().code, {
        name: this.name,
        description: this.description,
        accessTokenFormat: this.format,
      })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (app) => {
          this.busy.set(false);
          this.saved.set(true);
          this.changed.emit(app);
        },
        error: (e: unknown) => {
          this.busy.set(false);
          this.error.set(humanizeError(e));
        },
      });
  }

  remove(): void {
    if (this.confirmCode !== this.app().code) return;
    this.busy.set(true);
    this.api
      .deleteApp(this.app().code)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.confirming.set(false);
          void this.router.navigateByUrl('/app/apps');
        },
        error: (e: unknown) => {
          this.busy.set(false);
          this.confirming.set(false);
          this.error.set(humanizeError(e));
        },
      });
  }
}
