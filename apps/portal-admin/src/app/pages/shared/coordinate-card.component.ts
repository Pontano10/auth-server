import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { humanizeError } from '../../utils/humanize-error';

import {
  Component,
  ElementRef,
  EventEmitter,
  Input,
  OnChanges,
  Output,
  SimpleChanges,
  ViewChild,
  computed,
  inject,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Subscription } from 'rxjs';
import {
  AdminApiService,
  CoordinateCardGenerateResponse,
  CoordinateCardStatusResponse,
} from '../../services/admin-api.service';

@Component({
  standalone: true,
  selector: 'app-coordinate-card',
  imports: [FormsModule],
  template: `
    <div class="card-surface inner-card">
      <div class="row space">
        <h4>Tarjeta de coordenadas (MFA)</h4>
        <button class="btn secondary" type="button" (click)="reload()" [disabled]="isDisabled()">
          Refrescar
        </button>
      </div>

      @if (coordError()) {
        <p class="muted top-gap">{{ coordError() }}</p>
      }

      @if (coordStatus(); as st) {
        <div class="row space top-gap">
          <p class="muted">
            Estado: {{ st.exists ? 'Generada' : 'No generada' }}
            @if (st.exists) {
              <span> | version {{ st.activeVersion }}</span>
            }
            @if (st.lastRotatedAt) {
              <span> | ultima: {{ st.lastRotatedAt }}</span>
            }
          </p>
        </div>
      } @else {
        <p class="muted top-gap">Cargando estado...</p>
      }

      <div class="toggle-row wrap top-gap">
        <label class="row gap small toggle-label">
          <span>Revocar sesiones</span>
          <span class="toggle">
            <input
              type="checkbox"
              [(ngModel)]="coordRevokeSessions"
              [ngModelOptions]="{ standalone: true }"
            />
            <span class="toggle-slider"></span>
          </span>
        </label>
        <button
          class="btn primary"
          type="button"
          (click)="generate()"
          [disabled]="isGenerateDisabled()"
        >
          <span class="row gap">
            @if (coordBusy()) {
              <span class="spinner"></span>
            }
            <span>
              {{
                coordBusy()
                  ? 'Generando...'
                  : coordStatus()?.exists
                    ? 'Usar recuperación para reponer'
                    : 'Generar tarjeta'
              }}
            </span>
          </span>
        </button>
      </div>
      <p class="muted small top-gap">
        El alta se muestra una vez. Una tarjeta existente se repone mediante recuperación con doble
        aprobación.
      </p>
    </div>

    @if (coordModalOpen() && coordCard(); as card) {
      <dialog
        #coordinateDialog
        class="modal-backdrop"
        aria-label="Tarjeta de coordenadas"
        (cancel)="$event.preventDefault(); closeModal()"
      >
        <div class="modal coordinate-print">
          <div class="row space">
            <div>
              <p class="eyebrow small">Tarjeta de coordenadas</p>
              <h3 style="margin: 0">{{ userLabel || card.userId }}</h3>
              <p class="muted small" style="margin-top: 6px">
                Version {{ card.version }} | Generada {{ card.generatedAt }}
              </p>
            </div>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="downloadCoordCard()"
                [disabled]="isDisabled()"
              >
                Descargar
              </button>
              <button
                class="btn secondary"
                type="button"
                (click)="printCoordCard()"
                [disabled]="isDisabled() || coordPrinting()"
              >
                <span class="row gap">
                  @if (coordPrinting()) {
                    <span class="spinner"></span>
                  }
                  <span>{{ coordPrinting() ? 'Preparando...' : 'Imprimir' }}</span>
                </span>
              </button>
              <button class="btn secondary" type="button" (click)="closeModal()">Cerrar</button>
            </div>
          </div>

          <p class="muted small top-gap">
            Guarda/Imprime ahora: no se podra volver a ver el contenido.
          </p>

          <div class="coord-table top-gap">
            <div class="coord-head" [style.gridTemplateColumns]="coordGridTemplate()">
              <div class="coord-cell coord-corner"></div>
              @for (c of coordCols(); track c) {
                <div class="coord-cell coord-head">{{ c }}</div>
              }
            </div>
            @for (r of coordRows(); track r) {
              <div class="coord-row" [style.gridTemplateColumns]="coordGridTemplate()">
                <div class="coord-cell coord-head">{{ r }}</div>
                @for (c of coordCols(); track c) {
                  <div class="coord-cell">{{ coordValue(card, r, c) }}</div>
                }
              </div>
            }
          </div>
        </div>
      </dialog>
    }
  `,
  styles: [
    `
      :host {
        display: block;
      }
      .row {
        display: flex;
        align-items: center;
      }
      .row.gap {
        gap: 10px;
      }
      .row.space {
        justify-content: space-between;
        gap: 10px;
      }
      .eyebrow {
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #7dc0ff;
        font-weight: 700;
        font-size: 0.85rem;
        margin: 0 0 8px 0;
      }
      .eyebrow.small {
        font-size: 0.75rem;
      }
      .muted {
        color: #aeb6c5;
        margin: 0;
      }
      .muted.small {
        font-size: 0.8rem;
      }
      .toggle-row {
        display: flex;
        gap: 14px;
        flex-wrap: wrap;
        align-items: flex-start;
        margin: 6px 0 10px 0;
      }
      .top-gap {
        margin-top: 10px;
      }
      .modal-backdrop {
        position: fixed;
        inset: 0;
        width: 100vw;
        height: 100vh;
        max-width: none;
        max-height: none;
        margin: 0;
        border: 0;
        color: inherit;
        background: transparent;
        box-sizing: border-box;
        display: flex;
        align-items: flex-start;
        justify-content: center;
        padding: 40px 16px;
        z-index: 50;
      }
      .modal-backdrop::backdrop {
        background: rgba(0, 0, 0, 0.6);
      }
      @media (max-width: 600px) {
        .modal > .row.space {
          flex-wrap: wrap;
        }
      }
      .modal {
        width: min(980px, 100%);
        border-radius: 16px;
        border: 1px solid rgba(255, 255, 255, 0.12);
        background: rgba(14, 20, 36, 0.98);
        box-shadow: 0 22px 60px rgba(0, 0, 0, 0.55);
        padding: 16px;
      }
      .coord-table {
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 12px;
        overflow: auto;
      }
      .coord-head,
      .coord-row {
        display: grid;
        align-items: center;
      }
      .coord-cell {
        padding: 10px 8px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.06);
        border-right: 1px solid rgba(255, 255, 255, 0.06);
        text-align: center;
        font-weight: 700;
      }
      .coord-corner {
        background: rgba(255, 255, 255, 0.04);
      }
      .coord-head .coord-cell,
      .coord-row .coord-head {
        background: rgba(255, 255, 255, 0.04);
        color: #7dc0ff;
        font-weight: 800;
      }
      .spinner {
        width: 14px;
        height: 14px;
        border-radius: 50%;
        border: 2px solid rgba(255, 255, 255, 0.28);
        border-top-color: #7dc0ff;
        animation: spin 900ms linear infinite;
        flex: 0 0 auto;
      }
      @keyframes spin {
        to {
          transform: rotate(360deg);
        }
      }
    `,
  ],
})
export class CoordinateCardComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private statusRequest?: Subscription;
  private generationRequest?: Subscription;

  @ViewChild('coordinateDialog')
  set coordinateDialog(element: ElementRef<HTMLDialogElement> | undefined) {
    if (element && !element.nativeElement.open) element.nativeElement.showModal();
  }

  @Input() userId: string | null = null;
  @Input() userLabel: string | null = null;
  @Input() busy = false;
  @Input() disabled = false;

  @Output() busyChange = new EventEmitter<boolean>();

  readonly coordStatus = signal<CoordinateCardStatusResponse | null>(null);
  readonly coordCard = signal<CoordinateCardGenerateResponse | null>(null);
  readonly coordModalOpen = signal(false);
  readonly coordError = signal<string | null>(null);
  readonly coordBusy = signal(false);
  readonly coordPrinting = signal(false);

  coordRevokeSessions = false;

  readonly coordRows = computed<string[]>(() => {
    const card = this.coordCard();
    if (!card) return [];
    return (card.rowLabels ?? '').slice(0, card.rows).split('');
  });

  readonly coordCols = computed<number[]>(() => {
    const card = this.coordCard();
    if (!card) return [];
    return Array.from({ length: card.cols }, (_, i) => card.colStart + i);
  });

  readonly coordGridTemplate = computed(() => {
    const cols = this.coordCols();
    const n = Math.max(1, cols.length);
    return `44px repeat(${n}, minmax(56px, 1fr))`;
  });

  ngOnChanges(changes: SimpleChanges): void {
    if (!changes['userId']) return;
    this.statusRequest?.unsubscribe();
    this.generationRequest?.unsubscribe();
    this.clearViewState();
    this.busyChange.emit(false);
    if (this.userId) {
      this.loadStatus();
    }
  }

  reload(): void {
    if (!this.userId) return;
    this.loadStatus();
  }

  generate(): void {
    if (this.isGenerateDisabled()) return;
    this.busyChange.emit(true);
    this.coordBusy.set(true);
    this.coordError.set(null);
    this.generationRequest = this.api
      .generateCoordinateCard(this.userId!, this.coordRevokeSessions)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (card) => {
          this.coordCard.set(card);
          this.coordModalOpen.set(true);
          this.coordBusy.set(false);
          this.busyChange.emit(false);
          this.loadStatus();
        },
        error: (err) => {
          this.coordError.set(this.humanize(err));
          this.coordBusy.set(false);
          this.busyChange.emit(false);
        },
      });
  }

  coordValue(card: CoordinateCardGenerateResponse, row: string, col: number): string {
    const key = `${row}${col}`;
    return card.cells?.[key] ?? '';
  }

  closeModal(): void {
    this.coordModalOpen.set(false);
    this.coordCard.set(null);
  }

  downloadCoordCard(): void {
    const card = this.coordCard();
    if (!card) return;
    const blob = new Blob([JSON.stringify(card, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `coordinate-card_${card.userId}_v${card.version}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  printCoordCard(): void {
    if (!this.coordCard()) return;
    this.coordPrinting.set(true);
    try {
      window.print();
    } finally {
      this.coordPrinting.set(false);
    }
  }

  private loadStatus(): void {
    if (!this.userId) return;
    this.statusRequest?.unsubscribe();
    this.coordError.set(null);
    this.coordStatus.set(null);
    this.statusRequest = this.api
      .coordinateCardStatus(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (res) => this.coordStatus.set(res),
        error: (err) => this.coordError.set(this.humanize(err)),
      });
  }

  private clearViewState(): void {
    this.coordStatus.set(null);
    this.coordError.set(null);
    this.coordCard.set(null);
    this.coordModalOpen.set(false);
    this.coordBusy.set(false);
    this.coordPrinting.set(false);
  }

  isDisabled(): boolean {
    return this.disabled || this.busy || !this.userId;
  }

  isGenerateDisabled(): boolean {
    return this.isDisabled() || this.coordBusy() || this.coordStatus()?.exists === true;
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
