import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable } from 'rxjs';
import { AdminApiService, ClientFirstPartyResponse } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * Own (first-party) client: signs people in without showing the consent screen. Off by default and
 * only for confidential clients; the server keeps the consent record and still honours prompt=consent.
 */
@Component({
  standalone: true,
  selector: 'app-client-first-party-panel',
  template: `
    <section class="stack client-first-party">
      <div class="card-surface section-box">
        <h3>Cliente propio</h3>
        <p class="muted small">
          Un cliente propio de esta instalación no muestra la pantalla de consentimiento: el permiso
          se registra igualmente y la persona puede revisarlo y retirarlo en su perfil. Actívalo
          solo para aplicaciones de la organización, nunca para aplicaciones de terceros.
        </p>
        @if (error()) {
          <p class="muted" role="alert">{{ error() }}</p>
        }
        @if (!confidential) {
          <p class="muted small">
            Solo disponible para clientes confidenciales: un cliente público no puede demostrar qué
            aplicación es.
          </p>
        } @else if (state(); as s) {
          <div class="row gap" style="flex-wrap: wrap">
            <span class="role-chip" data-testid="first-party-state"
              >Pantalla de consentimiento: {{ s.firstParty ? 'omitida' : 'se muestra' }}</span
            >
            <button
              class="btn"
              [class.primary]="!s.firstParty"
              type="button"
              [disabled]="busy()"
              (click)="set(!s.firstParty)"
            >
              {{ s.firstParty ? 'Volver a mostrar la pantalla' : 'Marcar como cliente propio' }}
            </button>
          </div>
        }
      </div>
    </section>
  `,
})
export class ClientFirstPartyPanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) clientId = '';
  @Input() confidential = false;

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly state = signal<ClientFirstPartyResponse | null>(null);

  ngOnChanges(): void {
    this.state.set(null);
    this.error.set(null);
    if (this.clientId && this.confidential) this.run(this.api.getClientFirstParty(this.clientId));
  }

  set(firstParty: boolean): void {
    this.run(this.api.setClientFirstParty(this.clientId, firstParty));
  }

  private run(call: Observable<ClientFirstPartyResponse>): void {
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
