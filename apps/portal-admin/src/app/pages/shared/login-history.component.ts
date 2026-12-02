import { Component, Input, OnChanges, inject, signal } from '@angular/core';
import { AdminApiService, UserLogin } from '../../services/admin-api.service';
import { AppDatePipe } from '../../core/app-date.pipe';

const KINDS: Record<UserLogin['kind'], string> = {
  PASSWORD: 'Contraseña',
  MFA: 'Segundo factor',
  RESEND: 'Reenvío de código',
  UNLOCK: 'Desbloqueo',
};

const REASONS: Record<string, string> = {
  BAD_PASSWORD: 'Contraseña incorrecta',
  MFA_CODE_MISMATCH: 'Código incorrecto',
  LOCKED: 'Cuenta bloqueada',
  EXPIRED_PWD: 'Contraseña caducada',
  RATE_LIMITED: 'Frenado por límite',
};

@Component({
  standalone: true,
  selector: 'app-login-history',
  imports: [AppDatePipe],
  template: `
    <h4>Historial de inicios de sesión</h4>
    <p class="muted small">
      La IP es un dato personal: solo la ves tú como superadministrador, cada consulta queda en la
      auditoría y se borra a los 180 días.
    </p>
    @if (error()) {
      <p class="muted" role="alert">No se pudo cargar el historial.</p>
    } @else if (events().length === 0) {
      <p class="muted">Sin intentos registrados en los últimos 180 días.</p>
    } @else {
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Cuándo</th>
              <th scope="col">Resultado</th>
              <th scope="col">Paso</th>
              <th scope="col">Cliente</th>
              <th scope="col">IP</th>
              <th scope="col">Navegador</th>
            </tr>
          </thead>
          <tbody>
            @for (e of events(); track $index) {
              <tr>
                <td>{{ e.at | appDate: 'dd/MM HH:mm' }}</td>
                <td>
                  <span class="badge" [class.ok]="e.success" [class.warn]="!e.success">{{
                    e.success ? 'Correcto' : reason(e)
                  }}</span>
                </td>
                <td>{{ kind(e) }}</td>
                <td>{{ e.clientId || '—' }}</td>
                <td class="mono">{{ e.ipAddress || '—' }}</td>
                <td>{{ e.browser }}</td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    }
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
  private readonly api = inject(AdminApiService);
  @Input({ required: true }) userId = '';
  readonly events = signal<UserLogin[]>([]);
  readonly error = signal(false);

  ngOnChanges(): void {
    this.error.set(false);
    this.api.userLogins(this.userId).subscribe({
      next: (events) => this.events.set(events),
      error: () => {
        this.events.set([]);
        this.error.set(true);
      },
    });
  }

  kind(e: UserLogin): string {
    return KINDS[e.kind] ?? e.kind;
  }

  reason(e: UserLogin): string {
    return (e.reason && REASONS[e.reason]) || e.reason || 'Fallido';
  }
}
