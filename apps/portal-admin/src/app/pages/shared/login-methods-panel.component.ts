import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { Observable } from 'rxjs';
import {
  AdminApiService,
  LoginMethodCatalogEntry,
  LoginMethodsSetting,
  LoginMethodsView,
  MfaScope,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/** A tri-state choice in the form: inherit, on or off. */
type Choice = 'inherit' | 'on' | 'off';

const HELP: Record<string, string> = {
  PASSWORD: 'El formulario de usuario y contraseña.',
  PASSKEY:
    'Huella, cara o llave de seguridad, sin contraseña. Desde otro dispositivo, el navegador muestra un QR.',
  EMAIL_CODE:
    'Un código de un solo uso enviado al correo verificado. Factor débil: nunca para administradores.',
  IDP: 'Cuenta de un proveedor externo vinculada antes por la persona. Nunca para administradores.',
};

/**
 * Which sign-in methods the login page offers in one scope (global, application or client) and
 * which one it shows first. Each value inherits from the level above unless this scope sets it;
 * the effective column says what applies and where it comes from.
 */
@Component({
  standalone: true,
  selector: 'app-login-methods-panel',
  imports: [FormsModule, RouterLink],
  template: `
    <section class="stack">
      <div class="card-surface section-box">
        <h3>Métodos de inicio de sesión</h3>
        <p class="muted small" id="login-methods-help">
          {{ intro() }} Los proveedores externos se dan de alta en
          <a routerLink="/app/identity-providers">Proveedores</a>; aquí se decide dónde se ofrecen.
        </p>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (notice()) {
          <p class="muted small" role="status">{{ notice() }}</p>
        }
        @if (view(); as v) {
          <form class="stack" (ngSubmit)="save(v)" aria-describedby="login-methods-help">
            <div class="table-scroll">
              <table class="data-table">
                <caption class="muted small">
                  Métodos que ofrece la pantalla de inicio de sesión.
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Método</th>
                    <th scope="col">Aquí</th>
                    <th scope="col">En uso</th>
                  </tr>
                </thead>
                <tbody>
                  @for (m of v.catalog; track m.id) {
                    <tr>
                      <th scope="row">
                        <span [id]="'lm-' + slug(m.id)">{{ m.name }}</span>
                        <span class="muted small hint">{{ help(m) }}</span>
                      </th>
                      <td>
                        @if (m.available || own(v, m.id) === false) {
                          <select
                            class="select"
                            [name]="'lm' + slug(m.id)"
                            [attr.aria-labelledby]="'lm-' + slug(m.id)"
                            [ngModel]="choices[m.id]"
                            (ngModelChange)="choices[m.id] = $event"
                            [disabled]="busy()"
                          >
                            @if (scope !== 'global') {
                              <option value="inherit">
                                Heredar ({{ v.inherited.methods[m.id] ? 'activado' : 'no' }})
                              </option>
                            }
                            @if (m.available) {
                              <option value="on">Activar</option>
                            }
                            <option value="off">No ofrecer</option>
                          </select>
                        } @else {
                          <span class="muted small">{{ unavailable(m) }}</span>
                        }
                      </td>
                      <td>
                        <strong>{{ v.effective.methods[m.id] ? 'Activado' : 'No' }}</strong>
                        @if (v.effective.defaultMethod === m.id) {
                          <span class="badge ok">Por defecto</span>
                        }
                        <span
                          class="scope-chip"
                          [class.own]="isHere(v.effective.methodSources[m.id])"
                          >{{ source(v.effective.methodSources[m.id]) }}</span
                        >
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>

            <label class="field">
              <span>Método por defecto (se muestra primero)</span>
              <select
                class="select"
                name="lmDefault"
                [(ngModel)]="defaultChoice"
                [disabled]="busy()"
                aria-describedby="lm-default-help"
              >
                @if (scope !== 'global') {
                  <option value="inherit">
                    Heredar ({{ nameOf(v, v.inherited.defaultMethod) }})
                  </option>
                } @else {
                  <option value="inherit">El primero activado</option>
                }
                @for (m of v.catalog; track m.id) {
                  @if (m.available) {
                    <option [value]="m.id">{{ m.name }}</option>
                  }
                }
              </select>
              <small id="lm-default-help" class="muted"
                >En uso: <strong>{{ nameOf(v, v.effective.defaultMethod) }}</strong> ·
                {{ source(v.effective.defaultSource) }}. Tiene que estar activado.</small
              >
            </label>

            <p class="muted small" role="status">
              La pantalla de inicio de sesión muestra: <strong>{{ preview(v) }}</strong
              >.
            </p>
            <div class="row gap">
              <button class="btn primary" type="submit" [disabled]="busy()">Guardar métodos</button>
              @if (scope !== 'global' && hasOwn(v)) {
                <button class="btn" type="button" [disabled]="busy()" (click)="inheritAll()">
                  Volver a heredar todo
                </button>
              }
            </div>
          </form>
        } @else if (!error()) {
          <p class="muted small" role="status">Cargando…</p>
        }
      </div>
    </section>
  `,
  styles: [
    `
      .hint {
        display: block;
        font-weight: 400;
      }
      caption {
        text-align: left;
        padding-bottom: 6px;
      }
      td strong {
        margin-right: 8px;
      }
      .badge {
        margin-right: 8px;
      }
    `,
  ],
})
export class LoginMethodsPanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) scope: MfaScope = 'global';
  /** Application code or client id; empty for the global scope. */
  @Input() code = '';

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly notice = signal<string | null>(null);
  readonly view = signal<LoginMethodsView | null>(null);
  readonly here = computed(() => this.scope.toUpperCase());

  choices: Record<string, Choice> = {};
  defaultChoice = 'inherit';

  intro(): string {
    switch (this.scope) {
      case 'global':
        return 'Valores para todas las aplicaciones; cada aplicación y cada cliente pueden cambiarlos.';
      case 'app':
        return 'Esta aplicación hereda los valores globales salvo los que cambies aquí; cada cliente puede cambiarlos después.';
      default:
        return 'Este cliente hereda los valores de su aplicación salvo los que cambies aquí.';
    }
  }

  ngOnChanges(): void {
    this.view.set(null);
    this.error.set(null);
    this.notice.set(null);
    if (this.scope === 'global' || this.code)
      this.run(this.api.getLoginMethods(this.scope, this.code || undefined));
  }

  slug(id: string): string {
    return id.replace(/[^A-Za-z0-9_-]/g, '-');
  }

  help(m: LoginMethodCatalogEntry): string {
    return HELP[m.kind] ?? '';
  }

  unavailable(m: LoginMethodCatalogEntry): string {
    return m.kind === 'PASSKEY' ? 'Apagada en el servidor' : 'Proveedor desactivado';
  }

  own(v: LoginMethodsView, id: string): boolean | undefined {
    return v.own.methods?.[id];
  }

  isHere(source: string | undefined): boolean {
    return source === this.here();
  }

  source(source: string | undefined): string {
    switch (source) {
      case this.here():
        return 'Definido aquí';
      case 'GLOBAL':
        return 'Heredado de Global';
      case 'APP':
        return 'Heredado de Aplicación';
      case 'UNAVAILABLE':
        return 'No disponible';
      default:
        return 'Valor por defecto';
    }
  }

  nameOf(v: LoginMethodsView, id: string | null): string {
    if (!id) return 'ninguno';
    return v.catalog.find((m) => m.id === id)?.name ?? id;
  }

  preview(v: LoginMethodsView): string {
    const d = v.effective.defaultMethod;
    const rest = v.effective.allowed.filter((id) => id !== d).map((id) => this.nameOf(v, id));
    if (!d) return 'ningún método';
    return rest.length ? `${this.nameOf(v, d)} y, debajo, ${rest.join(', ')}` : this.nameOf(v, d);
  }

  hasOwn(v: LoginMethodsView): boolean {
    return (
      v.own.defaultMethod !== null ||
      Object.values(v.own.methods ?? {}).some((x) => x !== null && x !== undefined)
    );
  }

  save(v: LoginMethodsView): void {
    const setting = this.setting(v);
    const removes = Object.entries(setting.methods).some(
      ([id, on]) => on === false && v.effective.methods[id],
    );
    const ask =
      '¿Dejar de ofrecer algún método? Quien entraba así tendrá que usar otro de los activados.';
    if (removes && !window.confirm(ask)) return;
    this.run(
      this.api.setLoginMethods(this.scope, this.code || undefined, setting),
      'Métodos de inicio de sesión guardados.',
    );
  }

  inheritAll(): void {
    if (this.scope === 'global' || !this.code) return;
    this.busy.set(true);
    this.error.set(null);
    this.api
      .clearLoginMethods(this.scope, this.code)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () =>
          this.run(this.api.getLoginMethods(this.scope, this.code), 'Vuelve a heredar todo.'),
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  private setting(v: LoginMethodsView): LoginMethodsSetting {
    const methods: Record<string, boolean> = {};
    for (const m of v.catalog) {
      const c = this.choices[m.id];
      // A method the server cannot offer keeps whatever was saved; nothing new is written.
      if (!m.available && v.own.methods?.[m.id] == null) continue;
      if (c === 'on') methods[m.id] = true;
      else if (c === 'off') methods[m.id] = false;
    }
    return {
      methods,
      defaultMethod: this.defaultChoice === 'inherit' ? null : this.defaultChoice,
    };
  }

  private fill(v: LoginMethodsView): void {
    const tri = (x: boolean | null | undefined): Choice =>
      x === null || x === undefined ? 'inherit' : x ? 'on' : 'off';
    const global = this.scope === 'global';
    this.choices = {};
    for (const m of v.catalog) {
      const own = v.own.methods?.[m.id];
      this.choices[m.id] =
        global && own == null ? (v.effective.methods[m.id] ? 'on' : 'off') : tri(own);
    }
    this.defaultChoice = v.own.defaultMethod ?? 'inherit';
  }

  private run(call: Observable<LoginMethodsView>, done?: string): void {
    this.busy.set(true);
    this.error.set(null);
    this.notice.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (res) => {
        this.view.set(res);
        this.fill(res);
        if (done) this.notice.set(done);
        this.busy.set(false);
      },
      error: (err) => {
        this.error.set(humanizeError(err));
        this.busy.set(false);
      },
    });
  }
}
