import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { RouterLink } from '@angular/router';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable, Subscription, forkJoin } from 'rxjs';
import { AuthService } from '../../auth/auth.service';
import {
  AdminApiService,
  OpSessionResponse,
  PagedResponse,
  SessionResponse,
  SessionRevocationResponse,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

@Component({
  standalone: true,
  selector: 'app-user-sessions',
  imports: [DatePipe, RouterLink],
  template: `
    <section aria-label="Sesiones y accesos">
      <h3>Sesiones y accesos</h3>
      <p>
        El cierre de un navegador revoca también sus accesos offline. El cierre global alcanza todas
        las aplicaciones.
      </p>
      <div class="actions">
        <button type="button" (click)="reload()" [disabled]="busy()">Actualizar sesiones</button>
        <button class="danger" type="button" (click)="revokeAll()" [disabled]="busy()">
          Cerrar todas las sesiones
        </button>
      </div>
      @if (error()) {
        <p role="alert">{{ error() }}</p>
      }
      <h4>Navegadores y dispositivos</h4>
      <p>
        La etiqueta identifica una sesión de navegador, no un dispositivo verificado. La actividad
        corresponde al último uso del SSO.
      </p>
      @for (s of devices().items; track s.id) {
        <article [attr.data-op-session-id]="s.id">
          <strong>{{ s.deviceLabel }} {{ s.current ? '(sesión actual)' : '' }}</strong>
          <p>Estado: {{ deviceState(s.state) }} · {{ s.id }}</p>
          <p>Autenticación: {{ s.authenticatedAt | date: 'dd/MM/yyyy HH:mm:ss' }}</p>
          <p>Última actividad SSO: {{ s.lastSeenAt | date: 'dd/MM/yyyy HH:mm:ss' }}</p>
          <p>Caducidad del SSO: {{ s.expiresAt | date: 'dd/MM/yyyy HH:mm:ss' }}</p>
          @if (s.revocationReason) {
            <p>Motivo de cierre: {{ closeReason(s.revocationReason) }}</p>
          }
          <button type="button" class="danger" (click)="revokeDevice(s)" [disabled]="busy()">
            Cerrar navegador y revocar accesos
          </button>
        </article>
      } @empty {
        <p>Sin sesiones de navegador registradas.</p>
      }
      <nav aria-label="Páginas de navegadores" class="actions">
        <button type="button" (click)="devicePage(-1)" [disabled]="busy() || devices().page === 0">
          Anterior
        </button>
        <span>Página {{ devices().page + 1 }} · {{ devices().total }} sesiones</span>
        <button
          type="button"
          (click)="devicePage(1)"
          [disabled]="busy() || (devices().page + 1) * devices().size >= devices().total"
        >
          Siguiente
        </button>
      </nav>
      <h4>Accesos autorizados</h4>
      <p>Una fila por concesión. La última emisión o renovación no mide el uso de las APIs.</p>
      @for (s of grants().items; track s.id) {
        <article [attr.data-session-id]="s.id">
          <strong>{{ s.clientId }} {{ s.current ? '(acceso actual)' : '' }}</strong>
          <p>
            @if (s.appCode && linkApps) {
              <a [routerLink]="['/app/apps', s.appCode]">{{ s.appCode }}</a>
            } @else {
              {{ s.appCode || 'Sin aplicación' }}
            }
            · {{ s.accessTokenFormat }} ·
            {{ grantState(s.state) }}
          </p>
          <p>{{ s.renewable ? 'Permite renovar el acceso' : 'Sin renovación disponible' }}</p>
          <p>Scopes: {{ s.scopes.join(', ') }}</p>
          <p>Creado: {{ s.createdAt | date: 'dd/MM/yyyy HH:mm:ss' }}</p>
          <p>Última emisión o renovación: {{ s.lastUsedAt | date: 'dd/MM/yyyy HH:mm:ss' }}</p>
          <p>Acceso actual hasta: {{ s.accessExpiresAt | date: 'dd/MM/yyyy HH:mm:ss' }}</p>
          @if (s.renewable) {
            <p>
              Renovación disponible hasta: {{ s.refreshExpiresAt | date: 'dd/MM/yyyy HH:mm:ss' }}
            </p>
          }
          <p>Vigencia efectiva: {{ s.expiresAt | date: 'dd/MM/yyyy HH:mm:ss' }}</p>
          <p>Navegador: {{ s.opSessionId || 'Sin vinculación a navegador' }}</p>
          <button type="button" class="danger" (click)="revokeGrant(s)" [disabled]="busy()">
            Revocar acceso
          </button>
        </article>
      } @empty {
        <p>Sin accesos autorizados activos.</p>
      }
      <nav aria-label="Páginas de accesos" class="actions">
        <button type="button" (click)="grantPage(-1)" [disabled]="busy() || grants().page === 0">
          Anterior
        </button>
        <span>Página {{ grants().page + 1 }} · {{ grants().total }} accesos</span>
        <button
          type="button"
          (click)="grantPage(1)"
          [disabled]="busy() || (grants().page + 1) * grants().size >= grants().total"
        >
          Siguiente
        </button>
      </nav>
    </section>
  `,
  styles: [
    `
      section {
        overflow-wrap: anywhere;
      }
      article {
        border: 1px solid var(--muted);
        border-radius: 8px;
        padding: 12px;
        margin: 12px 0;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 12px;
        margin: 12px 0;
      }
      button {
        cursor: pointer;
        padding: 8px 12px;
        border-radius: 6px;
      }
      button:disabled {
        cursor: default;
        opacity: 0.5;
      }
      .danger {
        color: var(--danger);
        background: var(--danger);
      }
    `,
  ],
})
export class UserSessionsComponent implements OnChanges {
  @Input({ required: true }) userId = '';
  /** Superadmin views link each grant to its application. */
  @Input() linkApps = false;
  private readonly api = inject(AdminApiService);
  private readonly auth = inject(AuthService);
  private readonly destroyRef = inject(DestroyRef);
  private request?: Subscription;
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly grants = signal<PagedResponse<SessionResponse>>({
    items: [],
    total: 0,
    page: 0,
    size: 10,
  });
  readonly devices = signal<PagedResponse<OpSessionResponse>>({
    items: [],
    total: 0,
    page: 0,
    size: 10,
  });

  ngOnChanges(): void {
    this.grants.set({ items: [], total: 0, page: 0, size: 10 });
    this.devices.set({ items: [], total: 0, page: 0, size: 10 });
    this.reload();
  }

  reload(): void {
    this.request?.unsubscribe();
    if (!this.userId) return;
    this.busy.set(true);
    this.error.set(null);
    this.request = forkJoin({
      grants: this.api.sessions(this.userId, this.grants().page, 10),
      devices: this.api.opSessions(this.userId, this.devices().page, 10),
    })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: ({ grants, devices }) => {
          this.grants.set(grants);
          this.devices.set(devices);
          // Revocation can empty the last page. Request the preceding page once.
          if (
            (!grants.items.length && grants.page > 0) ||
            (!devices.items.length && devices.page > 0)
          ) {
            if (!grants.items.length && grants.page > 0)
              this.grants.update((p) => ({
                ...p,
                page: Math.max(0, Math.ceil(p.total / p.size) - 1),
              }));
            if (!devices.items.length && devices.page > 0)
              this.devices.update((p) => ({
                ...p,
                page: Math.max(0, Math.ceil(p.total / p.size) - 1),
              }));
            this.reload();
            return;
          }
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }

  grantPage(delta: number): void {
    this.grants.update((p) => ({ ...p, page: Math.max(0, p.page + delta) }));
    this.reload();
  }
  devicePage(delta: number): void {
    this.devices.update((p) => ({ ...p, page: Math.max(0, p.page + delta) }));
    this.reload();
  }

  revokeGrant(s: SessionResponse): void {
    this.revoke(
      '¿Revocar este acceso y todas sus renovaciones?' +
        (s.current ? ' Se cerrará tu acceso al portal.' : ''),
      () => this.api.revokeSession(this.userId, s.id),
    );
  }
  revokeDevice(s: OpSessionResponse): void {
    this.revoke(
      '¿Cerrar este navegador y revocar todos sus accesos, incluidos los offline?' +
        (s.current ? ' Se cerrará tu acceso al portal.' : ''),
      () => this.api.revokeOpSession(this.userId, s.id),
    );
  }
  revokeAll(): void {
    this.revoke(
      '¿Cerrar todas las sesiones y revocar todos los accesos de este usuario en todas las aplicaciones?',
      () => this.api.revokeAllSessions(this.userId),
    );
  }
  private revoke(message: string, action: () => Observable<SessionRevocationResponse>): void {
    if (this.busy() || !confirm(message)) return;
    this.busy.set(true);
    this.error.set(null);
    this.request?.unsubscribe();
    this.request = action()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (result) => {
          if (result.currentSessionRevoked) {
            this.auth.sessionRevoked();
            return;
          }
          this.reload();
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }
  closeReason(reason: string): string {
    return (
      (
        {
          LOGOUT: 'Salida del navegador',
          CREDENTIAL_CHANGE: 'Cambio de credenciales',
          OP_SESSION_REVOKED: 'Cierre explícito del navegador',
          ALL_SESSIONS_REVOKED: 'Cierre de todas las sesiones',
        } as Record<string, string>
      )[reason] ?? 'Sesión cerrada'
    );
  }
  deviceState(state: OpSessionResponse['state']): string {
    return { ACTIVE: 'Activa', EXPIRED: 'Caducada', REVOKED: 'Cerrada', INVALIDATED: 'Invalidada' }[
      state
    ];
  }
  grantState(state: SessionResponse['state']): string {
    return {
      ACCESS_AND_REFRESH: 'Acceso y renovación activos',
      REFRESH_ONLY: 'Solo renovación activa',
      ACCESS_ONLY: 'Solo acceso activo',
    }[state];
  }
}
