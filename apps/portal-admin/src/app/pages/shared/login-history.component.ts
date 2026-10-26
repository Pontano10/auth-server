import { DatePipe } from '@angular/common';
import { Component, Input, OnChanges } from '@angular/core';
import { LoginEvent, LoginOutcome, simulatedLoginHistory } from '../../services/simulated-data';
import { SimulatedBannerComponent } from './simulated-banner.component';

const OUTCOMES: Record<LoginOutcome, { label: string; tone: 'ok' | 'warn' | 'danger' }> = {
  OK: { label: 'Correcto', tone: 'ok' },
  BAD_PASSWORD: { label: 'Contraseña incorrecta', tone: 'warn' },
  MFA_FAILED: { label: 'Segundo factor fallido', tone: 'warn' },
  RATE_LIMITED: { label: 'Frenado por límite', tone: 'warn' },
  BLOCKED: { label: 'Cuenta bloqueada', tone: 'danger' },
};

@Component({
  standalone: true,
  selector: 'app-login-history',
  imports: [DatePipe, SimulatedBannerComponent],
  template: `
    <h4>Historial de inicios de sesión</h4>
    <app-simulated-banner
      reason="El servidor guarda los intentos de inicio de sesión 180 días, pero aún no ofrece una consulta para verlos."
    />
    <div class="table-scroll">
      <table class="data-table">
        <thead>
          <tr>
            <th scope="col">Cuándo</th>
            <th scope="col">Resultado</th>
            <th scope="col">Método</th>
            <th scope="col">Cliente</th>
            <th scope="col">Origen</th>
          </tr>
        </thead>
        <tbody>
          @for (e of events; track e.at) {
            <tr>
              <td>{{ e.at | date: 'dd/MM HH:mm' }}</td>
              <td>
                <span class="badge" [class]="'badge ' + outcome(e).tone">{{
                  outcome(e).label
                }}</span>
              </td>
              <td>{{ e.method }}</td>
              <td>{{ e.clientId }}</td>
              <td class="muted">{{ e.ip }} · {{ e.browser }}</td>
            </tr>
          }
        </tbody>
      </table>
    </div>
  `,
  styles: [
    `
      :host {
        display: flex;
        flex-direction: column;
        gap: 10px;
      }
      h4 {
        margin: 0;
      }
    `,
  ],
})
export class LoginHistoryComponent implements OnChanges {
  @Input({ required: true }) userId = '';
  events: LoginEvent[] = [];

  ngOnChanges(): void {
    this.events = simulatedLoginHistory(this.userId);
  }

  outcome(e: LoginEvent) {
    return OUTCOMES[e.outcome];
  }
}
