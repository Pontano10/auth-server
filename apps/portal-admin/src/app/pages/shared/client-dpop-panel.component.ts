import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable } from 'rxjs';
import { AdminApiService, ClientDpopResponse } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * DPoP (RFC 9449, ASVS 10.4.14): the client proves with its own key every time it asks for or uses
 * a token, so a stolen token is useless without that key. Off by default; turning it on needs the
 * client (and the APIs it calls) to support DPoP, or its sign-in stops working.
 */
@Component({
  standalone: true,
  selector: 'app-client-dpop-panel',
  template: `
    <section class="stack client-dpop">
      <div class="card-surface section-box">
        <h3>Tokens ligados a la clave del cliente (DPoP)</h3>
        <p class="muted small" id="dpop-help">
          Con DPoP, el cliente firma cada petición con su propia clave y el token solo sirve junto a
          esa firma: si alguien roba el token, no puede usarlo. Actívalo solo cuando la aplicación y
          las APIs a las que llama ya admitan DPoP; si no, dejará de poder obtener tokens. Los
          tokens ya emitidos siguen valiendo hasta que caduquen.
        </p>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (state(); as s) {
          <div class="row gap" style="flex-wrap: wrap">
            <span class="role-chip" data-testid="dpop-state" role="status"
              >DPoP: {{ s.dpopBoundAccessTokens ? 'obligatorio' : 'desactivado' }}</span
            >
            <button
              class="btn"
              [class.primary]="!s.dpopBoundAccessTokens"
              type="button"
              aria-describedby="dpop-help"
              [disabled]="busy()"
              (click)="set(!s.dpopBoundAccessTokens)"
            >
              {{ s.dpopBoundAccessTokens ? 'Dejar de exigir DPoP' : 'Exigir DPoP' }}
            </button>
          </div>
        }
      </div>
    </section>
  `,
})
export class ClientDpopPanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) clientId = '';

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly state = signal<ClientDpopResponse | null>(null);

  ngOnChanges(): void {
    this.state.set(null);
    this.error.set(null);
    if (this.clientId) this.run(this.api.getClientDpop(this.clientId));
  }

  set(required: boolean): void {
    const ask =
      `¿Exigir DPoP a ${this.clientId}? Si la aplicación o sus APIs no lo admiten, dejarán de ` +
      'obtener o usar tokens. Se deshace con «Dejar de exigir DPoP».';
    if (required && !window.confirm(ask)) return;
    this.run(this.api.setClientDpop(this.clientId, required));
  }

  private run(call: Observable<ClientDpopResponse>): void {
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
