import { Component, DestroyRef, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Observable } from 'rxjs';
import {
  AdminApiService,
  MfaPolicyImpact,
  MfaPolicySetting,
  MfaRolePolicy,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { MFA_LEVEL_LABEL } from './mfa-policy';
import { MfaImpactComponent, impactFromError, impactIsClear } from './mfa-impact.component';

const ROLE_LABEL: Record<MfaRolePolicy['role'], { name: string; help: string }> = {
  superadmin: { name: 'Superadministradores', help: 'Administran todo el sistema.' },
  admin: { name: 'Administradores', help: 'Administran usuarios y aplicaciones.' },
  'app-admin': { name: 'Administradores de aplicación', help: 'Administran una aplicación.' },
};

interface Pending {
  role: MfaRolePolicy['role'];
  setting: MfaPolicySetting;
  impact: MfaPolicyImpact;
}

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
  imports: [FormsModule, MfaImpactComponent],
  template: `
    <section class="card-surface section-box">
      <h3>Exigencias por rol</h3>
      <p class="muted small" id="mfa-role-help">
        Un rol solo endurece: pide MFA aunque la aplicación no lo pida, sube el nivel mínimo y el
        número de factores. Se aplica a cada inicio de sesión de una cuenta con ese rol, en
        cualquier aplicación. Antes de guardar se comprueba quién con ese rol se quedaría sin un
        método aceptado, incluida tu propia cuenta.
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
      @if (pending(); as p) {
        <app-mfa-impact
          [impact]="p.impact"
          [subject]="label(p.role).name"
          [busy]="busy()"
          (accepted)="commit(p.role, p.setting, p.impact.affected, p.impact.fingerprint)"
          (dismissed)="pending.set(null)"
        />
      }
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
  readonly pending = signal<Pending | null>(null);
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

  /** First asks who with this role would be left without a method; saves directly if nobody. */
  save(r: Row): void {
    const setting: MfaPolicySetting = {
      requireMfa: r.require === 'on' ? true : null,
      methods: {},
      minLevel: r.minLevel === 'inherit' ? null : Number(r.minLevel),
      factors: r.factors === 'inherit' ? null : Number(r.factors),
    };
    this.busy.set(true);
    this.error.set(null);
    this.notice.set(null);
    this.pending.set(null);
    this.api
      .previewMfaRolePolicy(r.role, setting)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (impact) => {
          if (impactIsClear(impact)) {
            this.commit(r.role, setting);
            return;
          }
          this.pending.set({ role: r.role, setting, impact });
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  commit(
    role: MfaRolePolicy['role'],
    setting: MfaPolicySetting,
    acceptAffected?: number,
    acceptFingerprint?: string | null,
  ): void {
    this.pending.set(null);
    this.run(
      this.api.setMfaRolePolicy(role, setting, acceptAffected, acceptFingerprint),
      'Exigencias del rol guardadas.',
      (impact) => this.pending.set({ role, setting, impact }),
    );
  }

  private run(
    call: Observable<MfaRolePolicy[]>,
    done?: string,
    onConflict?: (impact: MfaPolicyImpact) => void,
  ): void {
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
        const impact = onConflict ? impactFromError(err) : null;
        if (impact && onConflict) onConflict(impact);
        else this.error.set(humanizeError(err));
        this.busy.set(false);
      },
    });
  }
}
