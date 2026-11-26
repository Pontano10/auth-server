import {
  AfterViewInit,
  Component,
  ElementRef,
  OnDestroy,
  input,
  output,
  viewChild,
} from '@angular/core';

/** A modal over the page (native <dialog>): Esc, the close button and a click outside close it. */
@Component({
  standalone: true,
  selector: 'app-modal',
  template: `
    <dialog
      #dialog
      class="modal-backdrop"
      [attr.aria-label]="heading()"
      (cancel)="$event.preventDefault(); closed.emit()"
    >
      <div class="modal">
        <div class="modal-head">
          <h3>{{ heading() }}</h3>
          <button
            class="btn secondary sm"
            type="button"
            aria-label="Cerrar"
            (click)="closed.emit()"
          >
            ✕
          </button>
        </div>
        <ng-content />
      </div>
    </dialog>
  `,
  styles: [
    `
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
        overflow: auto;
        overscroll-behavior: contain;
      }
      .modal-backdrop:not([open]) {
        display: none;
      }
      .modal-backdrop::backdrop {
        background: rgba(8, 14, 12, 0.45);
        overflow: hidden;
        overscroll-behavior: contain;
      }
      .modal {
        width: min(560px, 100%);
        border-radius: 14px;
        border: 1px solid var(--border);
        background: var(--surface);
        box-shadow: var(--shadow-lg);
        padding: 20px 22px 22px;
      }
      .modal-head {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        margin-bottom: 12px;
      }
      .modal-head h3 {
        margin: 0;
        font-size: 1.2rem;
      }
    `,
  ],
})
export class ModalDialogComponent implements AfterViewInit, OnDestroy {
  readonly heading = input.required<string>();
  readonly closed = output<void>();
  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');

  ngAfterViewInit(): void {
    const element = this.dialog().nativeElement;
    element.addEventListener('click', (event) => this.outside(event));
    if (!element.open && typeof element.showModal === 'function') element.showModal();
  }

  ngOnDestroy(): void {
    const element = this.dialog().nativeElement;
    if (element.open && typeof element.close === 'function') element.close();
  }

  outside(event: MouseEvent): void {
    if (event.target === this.dialog().nativeElement) this.closed.emit();
  }
}
