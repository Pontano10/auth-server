import { Component, Input } from '@angular/core';

/** Always shown on screens fed by services/simulated-data.ts, so nobody mistakes them for real. */
@Component({
  standalone: true,
  selector: 'app-simulated-banner',
  template: `
    <div class="simulated-banner" role="note" aria-label="Datos simulados">
      <span class="badge sim">Simulado</span>
      <p>
        <strong>Datos simulados.</strong>
        {{ reason }} Lo que ves es un ejemplo para validar la pantalla; no refleja el sistema real.
      </p>
    </div>
  `,
  styles: [
    `
      p {
        margin: 0;
      }
    `,
  ],
})
export class SimulatedBannerComponent {
  @Input({ required: true }) reason = '';
}
