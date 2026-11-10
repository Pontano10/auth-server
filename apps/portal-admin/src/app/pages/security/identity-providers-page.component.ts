import { Component, DestroyRef, OnInit, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Observable } from 'rxjs';
import { AdminApiService, IdentityProviderView } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * External OpenID Connect providers offered on the login page. A provider only signs in people
 * who already linked it from their own profile; it never creates accounts and never counts as a
 * second factor.
 */
@Component({
  standalone: true,
  selector: 'app-identity-providers-page',
  imports: [FormsModule],
  template: `
    <section class="page">
      <header class="page-head">
        <p class="eyebrow">Seguridad</p>
        <h1>Proveedores de identidad</h1>
        <p>
          Permite entrar con una cuenta de otro proveedor OpenID Connect (por ejemplo, el de tu
          empresa). Solo entra quien ya vinculó esa cuenta desde su perfil: no se crean usuarios ni
          se cuenta como segundo factor, y los administradores no pueden usarlo.
        </p>
      </header>

      @if (error()) {
        <p class="alert" role="alert">{{ error() }}</p>
      }

      <div class="card-surface panel">
        <h2>Proveedores</h2>
        @if (!list().length && !busy()) {
          <p class="muted">No hay proveedores configurados.</p>
        }
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Código</th>
                <th scope="col">Nombre</th>
                <th scope="col">Emisor</th>
                <th scope="col">Estado</th>
                <th scope="col"><span class="sr-only">Acciones</span></th>
              </tr>
            </thead>
            <tbody>
              @for (p of list(); track p.slug) {
                <tr>
                  <td>
                    <code>{{ p.slug }}</code>
                  </td>
                  <td>{{ p.name }}</td>
                  <td>{{ p.issuer }}</td>
                  <td>{{ p.enabled ? 'Activo' : 'Desactivado' }}</td>
                  <td class="end">
                    <button class="btn secondary sm" type="button" (click)="edit(p)">Editar</button>
                    <button class="btn secondary sm" type="button" (click)="remove(p)">
                      Eliminar
                    </button>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>

      <div class="card-surface panel">
        <h2>{{ editing() ? 'Editar proveedor' : 'Nuevo proveedor' }}</h2>
        <form class="stack" (ngSubmit)="save()">
          <label class="field">
            <span>Código (minúsculas, números y guiones; no cambia nunca)</span>
            <input
              class="input"
              name="slug"
              maxlength="40"
              [disabled]="editing()"
              [(ngModel)]="form.slug"
            />
          </label>
          <label class="field">
            <span>Nombre que verá el usuario</span>
            <input class="input" name="name" maxlength="80" [(ngModel)]="form.name" />
          </label>
          <label class="field">
            <span>Emisor (https)</span>
            <input class="input" name="issuer" maxlength="255" [(ngModel)]="form.issuer" />
          </label>
          <label class="field">
            <span>Identificador de cliente</span>
            <input class="input" name="clientId" maxlength="255" [(ngModel)]="form.clientId" />
          </label>
          <label class="field">
            <span>
              Secreto de cliente
              @if (editing()) {
                <span class="muted">(déjalo vacío para conservar el actual)</span>
              }
            </span>
            <input
              class="input"
              name="clientSecret"
              type="password"
              autocomplete="new-password"
              [(ngModel)]="form.clientSecret"
            />
          </label>
          <label class="field">
            <span>Permisos pedidos (scopes)</span>
            <input class="input" name="scopes" maxlength="255" [(ngModel)]="form.scopes" />
          </label>
          <label class="field">
            <span>Aplicaciones donde se ofrece (códigos separados por comas)</span>
            <input class="input" name="appCodes" [(ngModel)]="form.appCodes" />
          </label>
          <label class="check">
            <input type="checkbox" name="trustedEmail" [(ngModel)]="form.trustedEmail" />
            <span>
              Fiarse del correo verificado de este proveedor: une la cuenta con la que ya existe con
              ese correo (nunca con administradores)
            </span>
          </label>
          <label class="check">
            <input type="checkbox" name="trustedMfa" [(ngModel)]="form.trustedMfa" />
            <span>
              Fiarse del segundo factor de este proveedor: si su respuesta indica que la persona usó
              MFA y la aplicación no exige un método concreto, no se vuelve a pedir
            </span>
          </label>
          <label class="field">
            <span>
              Dominios que crean la cuenta en el primer acceso (separados por comas; exige fiarse
              del correo)
            </span>
            <input class="input" name="autoDomains" [(ngModel)]="form.autoDomains" />
          </label>
          <label class="check">
            <input type="checkbox" name="enabled" [(ngModel)]="form.enabled" />
            <span>Activo</span>
          </label>
          @if (callback()) {
            <p class="muted">
              Registra esta dirección de retorno en el proveedor: <code>{{ callback() }}</code>
            </p>
          }
          @if (logoutUri()) {
            <p class="muted">
              Si el proveedor admite cierre de sesión por canal trasero (back-channel logout),
              registra esta dirección: <code>{{ logoutUri() }}</code>
            </p>
          }
          <div class="row gap">
            <button class="btn primary" type="submit" [disabled]="busy() || !valid()">
              Guardar
            </button>
            @if (editing()) {
              <button class="btn secondary" type="button" (click)="reset()">Cancelar</button>
            }
          </div>
        </form>
      </div>
    </section>
  `,
})
export class IdentityProvidersPageComponent implements OnInit {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  readonly list = signal<IdentityProviderView[]>([]);
  readonly editing = signal(false);
  readonly callback = signal('');
  readonly logoutUri = signal('');
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);

  form = IdentityProvidersPageComponent.blank();

  private static blank() {
    return {
      slug: '',
      name: '',
      issuer: '',
      clientId: '',
      clientSecret: '',
      scopes: 'openid',
      appCodes: '',
      enabled: true,
      trustedEmail: false,
      trustedMfa: false,
      autoDomains: '',
    };
  }

  ngOnInit(): void {
    this.reload();
  }

  reload(): void {
    this.run(this.api.identityProviders(), (rows) => this.list.set(rows));
  }

  valid(): boolean {
    const f = this.form;
    return (
      !!f.slug.trim() &&
      !!f.name.trim() &&
      !!f.issuer.trim() &&
      !!f.clientId.trim() &&
      (this.editing() || !!f.clientSecret)
    );
  }

  edit(p: IdentityProviderView): void {
    this.editing.set(true);
    this.callback.set(p.callbackUri);
    this.logoutUri.set(p.backchannelLogoutUri);
    this.form = {
      slug: p.slug,
      name: p.name,
      issuer: p.issuer,
      clientId: p.clientId,
      clientSecret: '',
      scopes: p.scopes,
      appCodes: p.appCodes.join(', '),
      enabled: p.enabled,
      trustedEmail: p.trustedEmail,
      trustedMfa: p.trustedMfa,
      autoDomains: p.autoDomains,
    };
  }

  reset(): void {
    this.editing.set(false);
    this.callback.set('');
    this.logoutUri.set('');
    this.form = IdentityProvidersPageComponent.blank();
  }

  save(): void {
    const f = this.form;
    this.run(
      this.api.saveIdentityProvider(f.slug.trim(), {
        name: f.name.trim(),
        issuer: f.issuer.trim(),
        clientId: f.clientId.trim(),
        clientSecret: f.clientSecret || undefined,
        scopes: f.scopes.trim(),
        enabled: f.enabled,
        trustedEmail: f.trustedEmail,
        trustedMfa: f.trustedMfa,
        autoDomains: f.autoDomains.trim(),
        appCodes: f.appCodes
          .split(',')
          .map((c) => c.trim())
          .filter(Boolean),
      }),
      (saved) => {
        this.reset();
        this.callback.set(saved.callbackUri);
        this.logoutUri.set(saved.backchannelLogoutUri);
        this.reload();
      },
    );
  }

  remove(p: IdentityProviderView): void {
    if (!confirm(`¿Eliminar el proveedor «${p.name}»? Se desvincularán las cuentas que lo usan.`))
      return;
    this.run(this.api.deleteIdentityProvider(p.slug), () => {
      this.reset();
      this.reload();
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
