import { Component, DestroyRef, OnInit, computed, inject, input, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { PermissionsService } from '../../core/permissions.service';
import {
  AdminApiService,
  AppResponse,
  InvitationSummary,
  RoleResponse,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { AppDatePipe } from '../../core/app-date.pipe';

/** Invite a person by email: the link lets them choose username and password. */
@Component({
  standalone: true,
  selector: 'app-invitations',
  imports: [FormsModule, AppDatePipe],
  template: `
    <div class="invitations" [class.card-surface]="!embedded()">
      @if (!embedded()) {
        <h2>Invitar por correo</h2>
      }
      <p class="muted">
        La persona recibe un enlace de un solo uso (caduca a los 7 días) para elegir su usuario y su
        contraseña. Su correo queda verificado al usarlo.
        @if (!isSuperadmin()) {
          Elige una aplicación y un rol de los que administras.
        }
      </p>
      @if (error()) {
        <p role="alert" class="alert">{{ error() }}</p>
      }
      @if (sent()) {
        <p role="status" class="muted">Invitación enviada a {{ sent() }}.</p>
      }
      <form class="inv-form" (ngSubmit)="send()" #form="ngForm">
        <label class="field">
          <span>Correo</span>
          <input
            class="input"
            type="email"
            name="email"
            autocomplete="off"
            [(ngModel)]="email"
            maxlength="254"
            required
          />
        </label>
        <label class="field">
          <span>Aplicación</span>
          <select class="select" name="app" [ngModel]="app()" (ngModelChange)="selectApp($event)">
            @if (isSuperadmin()) {
              <option value="">Sin rol</option>
            }
            @for (a of apps(); track a.code) {
              <option [value]="a.code">{{ a.name }}</option>
            }
          </select>
        </label>
        <label class="field">
          <span>Rol</span>
          <select
            class="select"
            name="role"
            [(ngModel)]="role"
            [disabled]="!app()"
            [required]="!!app()"
          >
            @for (r of roles(); track r.id) {
              <option [value]="r.name">{{ r.name }}</option>
            }
          </select>
        </label>
        <button class="btn primary" type="submit" [disabled]="form.invalid || busy()">
          Enviar invitación
        </button>
      </form>
      @if (pending().length) {
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Correo</th>
                <th scope="col">Aplicación · rol</th>
                <th scope="col">Caduca</th>
                <th scope="col"><span class="sr-only">Acciones</span></th>
              </tr>
            </thead>
            <tbody>
              @for (i of pending(); track i.id) {
                <tr>
                  <td>{{ i.email }}</td>
                  <td>{{ i.appCode ? i.appCode + ' · ' + i.roleName : 'Sin rol' }}</td>
                  <td>{{ i.expiresAt | appDate: 'dd/MM/yyyy HH:mm' }}</td>
                  <td>
                    <button
                      class="btn danger"
                      type="button"
                      (click)="revoke(i)"
                      [disabled]="busy()"
                    >
                      Anular
                    </button>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      } @else {
        <p class="muted">No hay invitaciones pendientes.</p>
      }
    </div>
  `,
  styles: [
    `
      .invitations {
        margin-top: 16px;
        padding: 16px;
      }
      .inv-form {
        display: flex;
        flex-wrap: wrap;
        gap: 12px;
        align-items: flex-end;
        margin: 12px 0;
      }
      .inv-form .field {
        flex: 1 1 180px;
      }
    `,
  ],
})
export class InvitationsComponent implements OnInit {
  /** Inside a dialog: no card and no heading (the dialog has them). */
  readonly embedded = input(false);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);
  private readonly destroyRef = inject(DestroyRef);

  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());
  readonly apps = signal<AppResponse[]>([]);
  readonly roles = signal<RoleResponse[]>([]);
  readonly pending = signal<InvitationSummary[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly sent = signal<string | null>(null);
  readonly app = signal('');
  email = '';
  role = '';

  ngOnInit(): void {
    this.api
      .listApps()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        // Global roles are never granted by invitation, so GLOBAL is not offered.
        next: (apps) => {
          this.apps.set(apps.filter((a) => a.code !== 'GLOBAL'));
          if (!this.isSuperadmin() && this.apps().length) this.selectApp(this.apps()[0].code);
        },
        error: (e: unknown) => this.error.set(humanizeError(e)),
      });
    this.loadPending();
  }

  selectApp(code: string): void {
    this.app.set(code);
    this.role = '';
    this.roles.set([]);
    if (!code) return;
    this.api
      .listRoles(code)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (roles) => {
          this.roles.set(roles);
          this.role = roles[0]?.name ?? '';
        },
        error: (e: unknown) => this.error.set(humanizeError(e)),
      });
  }

  loadPending(): void {
    this.api
      .pendingInvitations()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) => this.pending.set(rows),
        error: (e: unknown) => this.error.set(humanizeError(e)),
      });
  }

  send(): void {
    const address = this.email.trim();
    this.busy.set(true);
    this.error.set(null);
    this.sent.set(null);
    this.api
      .invite({
        email: address,
        appCode: this.app() || null,
        roleName: this.app() ? this.role : null,
      })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.sent.set(address);
          this.email = '';
          this.busy.set(false);
          this.loadPending();
        },
        error: (e: unknown) => {
          this.error.set(humanizeError(e));
          this.busy.set(false);
        },
      });
  }

  revoke(invitation: InvitationSummary): void {
    this.busy.set(true);
    this.error.set(null);
    this.api
      .revokeInvitation(invitation.id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busy.set(false);
          this.loadPending();
        },
        error: (e: unknown) => {
          this.error.set(humanizeError(e));
          this.busy.set(false);
        },
      });
  }
}
