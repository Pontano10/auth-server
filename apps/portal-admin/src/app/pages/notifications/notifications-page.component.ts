import { Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import {
  AdminApiService,
  DeliveryState,
  LogoutDeliveriesResponse,
} from '../../services/admin-api.service';
import { AppDatePipe } from '../../core/app-date.pipe';

const STATE_LABELS: Record<DeliveryState, string> = {
  DELIVERED: 'Entregado',
  RETRYING: 'Reintentando',
  DEAD: 'Descartado',
};

@Component({
  standalone: true,
  selector: 'app-notifications-page',
  imports: [AppDatePipe, RouterLink],
  template: `
    <section class="page">
      <header class="page-head">
        <p class="eyebrow">Notificaciones</p>
        <h1>Avisos de cierre de sesión</h1>
        <p>
          Cuando alguien cierra sesión, el servidor avisa a cada aplicación conectada. Aquí se ve si
          esos avisos llegaron.
        </p>
      </header>

      @if (error()) {
        <p class="muted" role="alert">No se pudieron cargar los avisos.</p>
      }

      <div class="stat-grid">
        <div class="stat">
          <p class="label">Entregados</p>
          <p class="value">{{ data().delivered }}</p>
        </div>
        <div class="stat">
          <p class="label">Reintentando</p>
          <p class="value">{{ data().retrying }}</p>
        </div>
        <div class="stat">
          <p class="label">Descartados</p>
          <p class="value">{{ data().dead }}</p>
        </div>
      </div>

      <div class="card-surface">
        <div class="toolbar filter">
          <select
            class="select"
            aria-label="Estado"
            [value]="state()"
            (change)="setState($any($event.target).value)"
          >
            <option value="">Todos los estados</option>
            <option value="DELIVERED">Entregados</option>
            <option value="RETRYING">Reintentando</option>
            <option value="DEAD">Descartados</option>
          </select>
        </div>
        <div class="table-scroll">
          <table class="data-table">
            <thead>
              <tr>
                <th scope="col">Cuándo</th>
                <th scope="col">Aplicación</th>
                <th scope="col">Cliente</th>
                <th scope="col">Estado</th>
                <th scope="col">Intentos</th>
                <th scope="col">Último error</th>
              </tr>
            </thead>
            <tbody>
              @for (d of data().items; track d.id) {
                <tr>
                  <td>{{ d.createdAt | appDate: 'dd/MM HH:mm' }}</td>
                  <td>
                    @if (d.appCode) {
                      <a class="entity" [routerLink]="['/app/apps', d.appCode]">{{ d.appCode }}</a>
                    } @else {
                      —
                    }
                  </td>
                  <td>
                    @if (d.appCode && d.clientId) {
                      <a
                        class="entity"
                        [routerLink]="['/app/apps', d.appCode]"
                        [queryParams]="{ tab: 'clients' }"
                        >{{ d.clientId }}</a
                      >
                    } @else {
                      {{ d.clientId || '—' }}
                    }
                  </td>
                  <td>
                    <span
                      class="badge"
                      [class.ok]="d.state === 'DELIVERED'"
                      [class.warn]="d.state === 'RETRYING'"
                      [class.danger]="d.state === 'DEAD'"
                      >{{ stateLabel(d.state) }}</span
                    >
                  </td>
                  <td>{{ d.attempts }}</td>
                  <td class="muted">{{ d.lastError || '—' }}</td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      </div>
    </section>
  `,
  styles: [
    `
      :host {
        display: block;
      }
      .filter {
        margin-bottom: 8px;
      }
    `,
  ],
})
export class NotificationsPageComponent {
  private readonly api = inject(AdminApiService);
  readonly state = signal<DeliveryState | ''>('');
  readonly error = signal(false);
  readonly data = signal<LogoutDeliveriesResponse>({
    delivered: 0,
    retrying: 0,
    dead: 0,
    items: [],
  });

  constructor() {
    this.load();
  }

  setState(state: DeliveryState | ''): void {
    this.state.set(state);
    this.load();
  }

  stateLabel(state: DeliveryState): string {
    return STATE_LABELS[state];
  }

  private load(): void {
    this.api.logoutDeliveries(this.state()).subscribe({
      next: (data) => {
        this.error.set(false);
        this.data.set(data);
      },
      error: () => this.error.set(true),
    });
  }
}
