import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable, Subscription, forkJoin, map } from 'rxjs';
import { AuthService } from '../../auth/auth.service';
import {
  AdminApiService,
  OpSessionResponse,
  PagedResponse,
  SessionResponse,
  SessionRevocationResponse,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { SessionNameComponent } from './session-name.component';
import { AppDatePipe } from '../../core/app-date.pipe';

const SIMPLE_PAGE_SIZE = 100;
const RECENT_CLOSED = 3;

interface ClientGroup {
  clientId: string;
  grants: SessionResponse[];
  lastUsedAt: string;
  current: boolean;
}

@Component({
  standalone: true,
  selector: 'app-user-sessions',
  imports: [AppDatePipe, RouterLink, SessionNameComponent],
  template: `
    <section aria-label="Sesiones y accesos">
      <div class="head">
        <div>
          <h3>Sesiones y accesos</h3>
          <p class="muted">
            El cierre de un navegador revoca también sus accesos offline. El cierre global alcanza
            todas las aplicaciones.
          </p>
        </div>
        <div class="actions">
          <button class="btn secondary" type="button" (click)="reload()" [disabled]="busy()">
            Actualizar sesiones
          </button>
          <button class="btn danger" type="button" (click)="revokeAll()" [disabled]="busy()">
            Cerrar todas las sesiones
          </button>
        </div>
      </div>
      @if (error()) {
        <p class="alert" role="alert">{{ error() }}</p>
      }

      @if (simple) {
        <h4>Tus navegadores</h4>
        <p class="muted">Los que siguen abiertos y los últimos que cerraste (uno por navegador).</p>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Navegador</th>
                <th scope="col">Estado</th>
                <th scope="col">Última actividad</th>
                <th scope="col"><span class="sr-only">Acciones</span></th>
              </tr>
            </thead>
            <tbody>
              @for (s of visibleDevices(); track s.id) {
                <tr [attr.data-op-session-id]="s.id">
                  <td>
                    <app-session-name
                      [session]="s"
                      [userId]="userId"
                      (renamed)="renamed(s, $event)"
                    />
                    @if (s.current) {
                      <span class="badge ok">este navegador</span>
                    }
                  </td>
                  <td>
                    <span
                      class="badge"
                      [class.ok]="s.state === 'ACTIVE'"
                      [class.warn]="s.state === 'EXPIRED'"
                      [class.danger]="s.state === 'REVOKED' || s.state === 'INVALIDATED'"
                      >{{ deviceState(s.state) }}</span
                    >
                  </td>
                  <td class="nowrap">{{ s.lastSeenAt | appDate: 'dd/MM/yyyy HH:mm' }}</td>
                  <td class="end">
                    @if (s.state === 'ACTIVE') {
                      <button
                        type="button"
                        class="btn danger sm"
                        (click)="revokeDevice(s)"
                        [disabled]="busy()"
                      >
                        Cerrar
                      </button>
                    }
                  </td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="4" class="muted">Sin sesiones de navegador registradas.</td>
                </tr>
              }
            </tbody>
          </table>
        </div>

        <h4>Aplicaciones con acceso</h4>
        <p class="muted">Las aplicaciones a las que has dado permiso para entrar con tu cuenta.</p>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Aplicación</th>
                <th scope="col">Último acceso</th>
                <th scope="col"><span class="sr-only">Acciones</span></th>
              </tr>
            </thead>
            <tbody>
              @for (g of clientGroups(); track g.clientId) {
                <tr [attr.data-client]="g.clientId">
                  <td>
                    <strong>{{ g.clientId }}</strong>
                    @if (g.current) {
                      <span class="badge ok">acceso actual</span>
                    }
                    @if (g.grants.length > 1) {
                      <div class="sub">
                        En {{ g.grants.length }} navegadores o inicios de sesión
                      </div>
                    }
                  </td>
                  <td class="nowrap">{{ g.lastUsedAt | appDate: 'dd/MM/yyyy HH:mm' }}</td>
                  <td class="end">
                    <button
                      type="button"
                      class="btn danger sm"
                      (click)="revokeClient(g)"
                      [disabled]="busy()"
                    >
                      Revocar acceso
                    </button>
                  </td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="3" class="muted">Sin accesos autorizados activos.</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      } @else {
        <h4>Navegadores y dispositivos</h4>
        <p class="muted">
          La etiqueta identifica una sesión de navegador, no un dispositivo verificado. La actividad
          corresponde al último uso del SSO.
        </p>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Navegador</th>
                <th scope="col">Estado</th>
                <th scope="col">Autenticación</th>
                <th scope="col">Última actividad</th>
                <th scope="col">Caduca</th>
                <th scope="col"><span class="sr-only">Acciones</span></th>
              </tr>
            </thead>
            <tbody>
              @for (s of devices().items; track s.id) {
                <tr [attr.data-op-session-id]="s.id">
                  <td>
                    <app-session-name
                      [session]="s"
                      [userId]="userId"
                      (renamed)="renamed(s, $event)"
                    />
                    @if (s.current) {
                      <span class="badge ok">sesión actual</span>
                    }
                    <div class="sub mono" [title]="s.id">{{ s.id }}</div>
                  </td>
                  <td>
                    <span
                      class="badge"
                      [class.ok]="s.state === 'ACTIVE'"
                      [class.warn]="s.state === 'EXPIRED'"
                      [class.danger]="s.state === 'REVOKED' || s.state === 'INVALIDATED'"
                      >{{ deviceState(s.state) }}</span
                    >
                    @if (s.revocationReason) {
                      <div class="sub">Motivo de cierre: {{ closeReason(s.revocationReason) }}</div>
                    }
                  </td>
                  <td class="nowrap">{{ s.authenticatedAt | appDate: 'dd/MM/yyyy HH:mm:ss' }}</td>
                  <td class="nowrap">{{ s.lastSeenAt | appDate: 'dd/MM/yyyy HH:mm:ss' }}</td>
                  <td class="nowrap">{{ s.expiresAt | appDate: 'dd/MM/yyyy HH:mm:ss' }}</td>
                  <td class="end">
                    <button
                      type="button"
                      class="btn danger sm"
                      (click)="revokeDevice(s)"
                      [disabled]="busy()"
                    >
                      Cerrar navegador y revocar accesos
                    </button>
                  </td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="6" class="muted">Sin sesiones de navegador registradas.</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        <nav aria-label="Páginas de navegadores" class="pager">
          <button
            class="btn secondary sm"
            type="button"
            (click)="devicePage(-1)"
            [disabled]="busy() || devices().page === 0"
          >
            Anterior
          </button>
          <span class="muted"
            >Página {{ devices().page + 1 }} · {{ devices().total }} sesiones</span
          >
          <button
            class="btn secondary sm"
            type="button"
            (click)="devicePage(1)"
            [disabled]="busy() || (devices().page + 1) * devices().size >= devices().total"
          >
            Siguiente
          </button>
        </nav>

        <h4>Accesos autorizados</h4>
        <p class="muted">
          Una fila por concesión. La última emisión o renovación no mide el uso de las APIs.
        </p>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Cliente</th>
                <th scope="col">Aplicación</th>
                <th scope="col">Estado</th>
                <th scope="col">Scopes</th>
                <th scope="col">Última emisión</th>
                <th scope="col">Vigencia</th>
                <th scope="col"><span class="sr-only">Acciones</span></th>
              </tr>
            </thead>
            <tbody>
              @for (s of grants().items; track s.id) {
                <tr [attr.data-session-id]="s.id">
                  <td>
                    <strong>{{ s.clientId }}</strong>
                    @if (s.current) {
                      <span class="badge ok">acceso actual</span>
                    }
                    <div class="sub">
                      {{ s.renewable ? 'Permite renovar el acceso' : 'Sin renovación disponible' }}
                    </div>
                    <div class="sub" [title]="s.opSessionId || ''">
                      Navegador: {{ s.opSessionId || 'Sin vinculación a navegador' }}
                    </div>
                  </td>
                  <td>
                    @if (s.appCode && linkApps) {
                      <a class="entity" [routerLink]="['/app/apps', s.appCode]">{{ s.appCode }}</a>
                    } @else {
                      {{ s.appCode || 'Sin aplicación' }}
                    }
                    <div class="sub">{{ s.accessTokenFormat }}</div>
                  </td>
                  <td>{{ grantState(s.state) }}</td>
                  <td class="scopes">{{ s.scopes.join(', ') }}</td>
                  <td class="nowrap">
                    {{ s.lastUsedAt | appDate: 'dd/MM/yyyy HH:mm' }}
                    <div class="sub">Creado: {{ s.createdAt | appDate: 'dd/MM/yyyy HH:mm' }}</div>
                  </td>
                  <td class="nowrap">
                    {{ s.expiresAt | appDate: 'dd/MM/yyyy HH:mm' }}
                    <div class="sub">
                      Acceso actual hasta: {{ s.accessExpiresAt | appDate: 'dd/MM HH:mm' }}
                    </div>
                    @if (s.renewable) {
                      <div class="sub">
                        Renovación disponible hasta:
                        {{ s.refreshExpiresAt | appDate: 'dd/MM HH:mm' }}
                      </div>
                    }
                  </td>
                  <td class="end">
                    <button
                      type="button"
                      class="btn danger sm"
                      (click)="revokeGrant(s)"
                      [disabled]="busy()"
                    >
                      Revocar acceso
                    </button>
                  </td>
                </tr>
              } @empty {
                <tr>
                  <td colspan="7" class="muted">Sin accesos autorizados activos.</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        <nav aria-label="Páginas de accesos" class="pager">
          <button
            class="btn secondary sm"
            type="button"
            (click)="grantPage(-1)"
            [disabled]="busy() || grants().page === 0"
          >
            Anterior
          </button>
          <span class="muted">Página {{ grants().page + 1 }} · {{ grants().total }} accesos</span>
          <button
            class="btn secondary sm"
            type="button"
            (click)="grantPage(1)"
            [disabled]="busy() || (grants().page + 1) * grants().size >= grants().total"
          >
            Siguiente
          </button>
        </nav>
      }
    </section>
  `,
  styles: [
    `
      section {
        overflow-wrap: anywhere;
      }
      h3,
      h4 {
        margin: 0 0 6px;
      }
      h4 {
        margin-top: 22px;
      }
      p {
        margin: 0 0 10px;
      }
      .head {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 12px;
        flex-wrap: wrap;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
      }
      .alert {
        padding: 8px 12px;
        border-radius: var(--radius);
        background: var(--danger-soft);
        color: var(--danger);
      }
      .data-table td {
        vertical-align: top;
      }
      .sub {
        color: var(--muted);
        font-size: 0.78rem;
        margin-top: 2px;
      }
      .nowrap {
        white-space: nowrap;
      }
      .end {
        text-align: right;
      }
      .scopes {
        max-width: 220px;
      }
      .pager {
        display: flex;
        align-items: center;
        gap: 12px;
        margin: 10px 0 0;
      }
      .badge {
        margin-left: 6px;
      }
      .sr-only {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip: rect(0 0 0 0);
      }
    `,
  ],
})
export class UserSessionsComponent implements OnChanges {
  @Input({ required: true }) userId = '';
  /** Superadmin views link each grant to its application. */
  @Input() linkApps = false;
  /**
   * Own-profile view for people who are not administrators: no ids, only the open browsers plus
   * the latest closed ones, and one line per application instead of one per login.
   */
  @Input() simple = false;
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
    size: 5,
  });
  readonly devices = signal<PagedResponse<OpSessionResponse>>({
    items: [],
    total: 0,
    page: 0,
    size: 5,
  });

  readonly visibleDevices = computed(() => {
    const all = this.devices().items;
    const seen = new Set<string>();
    const closed = all
      .filter((d) => d.state !== 'ACTIVE')
      .filter((d) => !seen.has(d.deviceLabel) && !!seen.add(d.deviceLabel))
      .slice(0, RECENT_CLOSED);
    return all.filter((d) => d.state === 'ACTIVE' || closed.includes(d));
  });

  readonly clientGroups = computed(() => {
    const groups = new Map<string, ClientGroup>();
    for (const g of this.grants().items) {
      const group = groups.get(g.clientId);
      if (!group) {
        groups.set(g.clientId, {
          clientId: g.clientId,
          grants: [g],
          lastUsedAt: g.lastUsedAt,
          current: g.current,
        });
        continue;
      }
      group.grants.push(g);
      group.current ||= g.current;
      if (g.lastUsedAt > group.lastUsedAt) group.lastUsedAt = g.lastUsedAt;
    }
    return [...groups.values()];
  });

  private get pageSize(): number {
    return this.simple ? SIMPLE_PAGE_SIZE : 5;
  }

  ngOnChanges(): void {
    this.grants.set({ items: [], total: 0, page: 0, size: 5 });
    this.devices.set({ items: [], total: 0, page: 0, size: 5 });
    this.reload();
  }

  reload(): void {
    this.request?.unsubscribe();
    if (!this.userId) return;
    this.busy.set(true);
    this.error.set(null);
    this.request = forkJoin({
      grants: this.api.sessions(this.userId, this.grants().page, this.pageSize),
      devices: this.api.opSessions(this.userId, this.devices().page, this.pageSize),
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
  revokeClient(group: ClientGroup): void {
    this.revoke(
      `¿Revocar el acceso de ${group.clientId}?` +
        (group.current ? ' Se cerrará tu acceso al portal.' : ''),
      () =>
        forkJoin(group.grants.map((g) => this.api.revokeSession(this.userId, g.id))).pipe(
          map((results) => ({
            ...results[0],
            currentSessionRevoked: results.some((r) => r.currentSessionRevoked),
          })),
        ),
    );
  }
  renamed(session: OpSessionResponse, description: string | null): void {
    this.devices.update((page) => ({
      ...page,
      items: page.items.map((item) => (item.id === session.id ? { ...item, description } : item)),
    }));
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
