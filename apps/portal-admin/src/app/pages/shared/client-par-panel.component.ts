import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable } from 'rxjs';
import { AdminApiService, ClientParResponse } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * PAR (RFC 9126, ASVS 10.4.13): the client sends its authorization request through the back
 * channel first, so nobody can change it in the browser. Off by default; turning it on needs the
 * client to use PAR, or its sign-in stops working.
 */
@Component({
  standalone: true,
  selector: 'app-client-par-panel',
  template: `
    <section class="stack client-par">
      <div class="card-surface section-box">
        <h3>Inicio de sesión solo con petición empujada (PAR)</h3>
        <p class="muted small" id="par-help">
          Con PAR, la aplicación envía primero los datos del inicio de sesión directamente al
          servidor y el navegador solo lleva una referencia de un solo uso, así que nadie puede
          cambiarlos por el camino. Actívalo solo cuando la aplicación ya use PAR; si no, sus
          inicios de sesión fallarán.
        </p>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (state(); as s) {
          <div class="row gap" style="flex-wrap: wrap">
            <span class="role-chip" data-testid="par-state" role="status"
              >PAR: {{ s.requirePushedAuthorizationRequests ? 'obligatorio' : 'desactivado' }}</span
            >
            <button
              class="btn"
              [class.primary]="!s.requirePushedAuthorizationRequests"
              type="button"
              aria-describedby="par-help"
              [disabled]="busy()"
              (click)="set(!s.requirePushedAuthorizationRequests)"
            >
              {{ s.requirePushedAuthorizationRequests ? 'Admitir también sin PAR' : 'Exigir PAR' }}
            </button>
          </div>
        }
      </div>
    </section>
  `,
})
export class ClientParPanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) clientId = '';

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly state = signal<ClientParResponse | null>(null);

  ngOnChanges(): void {
    this.state.set(null);
    this.error.set(null);
    if (this.clientId) this.run(this.api.getClientPar(this.clientId));
  }

  set(required: boolean): void {
    const ask =
      `¿Exigir PAR a ${this.clientId}? Si la aplicación no envía sus peticiones por PAR, sus ` +
      'inicios de sesión fallarán. Se deshace con «Admitir también sin PAR».';
    if (required && !window.confirm(ask)) return;
    this.run(this.api.setClientPar(this.clientId, required));
  }

  private run(call: Observable<ClientParResponse>): void {
    this.busy.set(true);
    this.error.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (res) => {
        this.state.set(res);
        this.busy.set(false);
      },
      error: (err) => {
        this.error.set(humanizeError(err));
        this.busy.set(false);
      },
    });
  }
}
