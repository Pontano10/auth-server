import { DatePipe } from '@angular/common';
import { Component, computed, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { DeliveryState, simulatedLogoutDeliveries } from '../../services/simulated-data';
import { SimulatedBannerComponent } from '../shared/simulated-banner.component';

const STATE_LABELS: Record<DeliveryState, string> = {
  DELIVERED: 'Entregado',
  RETRYING: 'Reintentando',
  DEAD: 'Descartado',
};

@Component({
  standalone: true,
  selector: 'app-notifications-page',
  imports: [DatePipe, RouterLink, SimulatedBannerComponent],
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

      <app-simulated-banner
        reason="Los avisos se envían de verdad, pero todavía no hay una consulta para listarlos; solo los descartados aparecen en la auditoría."
      />

      <div class="stat-grid">
        <div class="stat">
          <p class="label">Entregados</p>
          <p class="value">{{ count('DELIVERED') }}</p>
        </div>
        <div class="stat">
          <p class="label">Reintentando</p>
          <p class="value">{{ count('RETRYING') }}</p>
        </div>
        <div class="stat">
          <p class="label">Descartados</p>
          <p class="value">{{ count('DEAD') }}</p>
        </div>
      </div>

      <div class="card-surface">
        <div class="toolbar filter">
          <select
            class="select"
            aria-label="Estado"
            [value]="state()"
            (change)="state.set($any($event.target).value)"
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
              @for (d of filtered(); track d.id) {
                <tr>
                  <td>{{ d.createdAt | date: 'dd/MM HH:mm' }}</td>
                  <td>
                    <a class="entity" [routerLink]="['/app/apps', d.appCode]">{{ d.appCode }}</a>
                  </td>
                  <td>
                    <a
                      class="entity"
                      [routerLink]="['/app/apps', d.appCode]"
                      [queryParams]="{ tab: 'clients' }"
                      >{{ d.clientId }}</a
                    >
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
  readonly deliveries = simulatedLogoutDeliveries();
  readonly state = signal<DeliveryState | ''>('');
  readonly filtered = computed(() => {
    const state = this.state();
    return state ? this.deliveries.filter((d) => d.state === state) : this.deliveries;
  });

  count(state: DeliveryState): number {
    return this.deliveries.filter((d) => d.state === state).length;
  }

  stateLabel(state: DeliveryState): string {
    return STATE_LABELS[state];
  }
}
