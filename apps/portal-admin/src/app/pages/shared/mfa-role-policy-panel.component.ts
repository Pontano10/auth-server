import { Component, DestroyRef, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Observable } from 'rxjs';
import { AdminApiService, MfaRolePolicy } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { MFA_LEVEL_LABEL } from './mfa-policy';

const ROLE_LABEL: Record<MfaRolePolicy['role'], { name: string; help: string }> = {
  superadmin: { name: 'Superadministradores', help: 'Administran todo el sistema.' },
  admin: { name: 'Administradores', help: 'Administran usuarios y aplicaciones.' },
  'app-admin': { name: 'Administradores de aplicación', help: 'Administran una aplicación.' },
};

interface Row {
  role: MfaRolePolicy['role'];
  require: 'inherit' | 'on';
  minLevel: string;
  factors: string;
}

/**
 * Stricter MFA for accounts that hold a risky role. A role only adds demands: it asks for MFA
 * where the application does not, raises the minimum level and the number of factors, and applies
 * to every sign-in of such an account, whatever the application.
 */
@Component({
  standalone: true,
  selector: 'app-mfa-role-policy-panel',
  imports: [FormsModule],
  template: `
    <section class="card-surface section-box">
      <h3>Exigencias por rol</h3>
      <p class="muted small" id="mfa-role-help">
        Un rol solo endurece: pide MFA aunque la aplicación no lo pida, sube el nivel mínimo y el
        número de factores. Se aplica a cada inicio de sesión de una cuenta con ese rol, en
        cualquier aplicación.
      </p>
      @if (error()) {
        <p class="alert" role="alert">{{ error() }}</p>
      }
      @if (notice()) {
        <p class="muted small" role="status">{{ notice() }}</p>
      }
      <div class="table-scroll">
        <table class="data-table" aria-describedby="mfa-role-help">
          <thead>
            <tr>
              <th scope="col">Rol</th>
              <th scope="col">Exigir MFA</th>
              <th scope="col">Nivel mínimo</th>
              <th scope="col">Factores</th>
              <th scope="col"><span class="sr-only">Acciones</span></th>
            </tr>
          </thead>
          <tbody>
            @for (r of rows(); track r.role) {
              <tr>
                <th scope="row">
                  <span [id]="'mfa-role-' + r.role">{{ label(r.role).name }}</span>
                  <span class="muted small hint">{{ label(r.role).help }}</span>
                </th>
                <td>
                  <select
                    class="select"
                    [name]="'roleRequire' + r.role"
                    [attr.aria-label]="'Exigir MFA a ' + label(r.role).name"
                    [(ngModel)]="r.require"
                    [disabled]="busy()"
                  >
                    <option value="inherit">No añade</option>
                    <option value="on">Siempre</option>
                  </select>
                </td>
                <td>
                  <select
                    class="select"
                    [name]="'roleLevel' + r.role"
                    [attr.aria-label]="'Nivel mínimo para ' + label(r.role).name"
                    [(ngModel)]="r.minLevel"
                    [disabled]="busy()"
                  >
                    <option value="inherit">No añade</option>
                    @for (l of levels; track l) {
                      <option [value]="'' + l">{{ levelLabel(l) }}</option>
                    }
                  </select>
                </td>
                <td>
                  <select
                    class="select"
                    [name]="'roleFactors' + r.role"
                    [attr.aria-label]="'Factores para ' + label(r.role).name"
                    [(ngModel)]="r.factors"
                    [disabled]="busy()"
                  >
                    <option value="inherit">No añade</option>
                    @for (n of levels; track n) {
                      <option [value]="'' + n">{{ n }}</option>
                    }
                  </select>
                </td>
                <td>
                  <button
                    class="btn"
                    type="button"
                    [attr.aria-describedby]="'mfa-role-' + r.role"
                    [disabled]="busy()"
                    (click)="save(r)"
                  >
                    Guardar
                  </button>
                </td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    </section>
  `,
  styles: [
    `
      .hint {
        display: block;
        font-weight: 400;
      }
    `,
  ],
})
export class MfaRolePolicyPanelComponent {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly notice = signal<string | null>(null);
  readonly rows = signal<Row[]>([]);
  readonly levels = [1, 2, 3];

  constructor() {
    this.run(this.api.getMfaRolePolicies());
  }

  label(role: MfaRolePolicy['role']) {
    return ROLE_LABEL[role] ?? { name: role, help: '' };
  }

  levelLabel(level: number): string {
    return MFA_LEVEL_LABEL[level] ?? String(level);
  }

  save(r: Row): void {
    const setting = {
      requireMfa: r.require === 'on' ? true : null,
      methods: {},
      minLevel: r.minLevel === 'inherit' ? null : Number(r.minLevel),
      factors: r.factors === 'inherit' ? null : Number(r.factors),
    };
    const ask =
      `¿Endurecer el MFA de ${this.label(r.role).name}? Quien tenga ese rol y no tenga un ` +
      'método aceptado configurado no podrá entrar hasta configurarlo. Comprueba antes que tu ' +
      'propia cuenta lo cumple.';
    if ((setting.requireMfa || setting.minLevel || setting.factors) && !window.confirm(ask)) return;
    this.run(this.api.setMfaRolePolicy(r.role, setting), 'Exigencias del rol guardadas.');
  }

  private run(call: Observable<MfaRolePolicy[]>, done?: string): void {
    this.busy.set(true);
    this.error.set(null);
    this.notice.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (res) => {
        this.rows.set(
          res.map((p) => ({
            role: p.role,
            require: p.own.requireMfa ? 'on' : 'inherit',
            minLevel: p.own.minLevel == null ? 'inherit' : String(p.own.minLevel),
            factors: p.own.factors == null ? 'inherit' : String(p.own.factors),
          })),
        );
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
