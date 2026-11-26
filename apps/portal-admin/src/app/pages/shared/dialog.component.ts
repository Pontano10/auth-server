import {
  Component,
  ElementRef,
  booleanAttribute,
  effect,
  input,
  output,
  viewChild,
} from '@angular/core';

let nextId = 0;

/**
 * Native modal `<dialog>` for short forms (create an app, a group, an invitation...), so they no
 * longer push the page down or sit beside other panels. The browser makes the page inert, keeps
 * focus inside, closes on Esc and returns focus to the button that opened it. Click outside also
 * closes it (`closedby="any"`, with a fallback where the attribute is not supported).
 *
 * Usage: `<app-dialog [open]="creating()" (closed)="creating.set(false)" title="...">`.
 */
@Component({
  standalone: true,
  selector: 'app-dialog',
  template: `
    <dialog
      #dialog
      class="modal"
      [class.wide]="wide()"
      closedby="any"
      [attr.aria-labelledby]="headingId"
      (close)="onClose()"
      (pointerdown)="pressedOutside = outside($event)"
      (pointerup)="maybeLightDismiss($event)"
    >
      <div class="modal-head">
        <div>
          <h1 [id]="headingId">{{ title() }}</h1>
          @if (description()) {
            <p class="muted">{{ description() }}</p>
          }
        </div>
        <button type="button" class="close" (click)="dialog.close()" aria-label="Cerrar">
          <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" /></svg>
        </button>
      </div>
      <div class="modal-body">
        <ng-content />
      </div>
    </dialog>
  `,
  styles: [
    `
      .modal-head {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 12px;
        padding: 20px 22px 4px;
      }
      h1 {
        margin: 0;
        font-size: 1.2rem;
      }
      .modal-head p {
        margin-top: 4px;
      }
      .close {
        flex: none;
        width: 32px;
        height: 32px;
        padding: 0;
        border: 0;
        border-radius: 8px;
        background: none;
        color: var(--muted);
        cursor: pointer;
      }
      .close:hover {
        background: var(--surface-2);
        color: var(--text);
      }
      .close svg {
        width: 18px;
        height: 18px;
        fill: none;
        stroke: currentColor;
        stroke-width: 2;
        stroke-linecap: round;
      }
      .modal-body {
        padding: 12px 22px 22px;
      }
      :host ::ng-deep .modal-actions {
        display: flex;
        justify-content: flex-end;
        gap: 8px;
        margin-top: 18px;
      }
    `,
  ],
})
export class DialogComponent {
  readonly open = input(false, { transform: booleanAttribute });
  readonly title = input.required<string>();
  readonly description = input<string>('');
  readonly wide = input(false, { transform: booleanAttribute });
  readonly closed = output<void>();
  readonly headingId = `modal-title-${++nextId}`;
  private readonly dialogRef = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');
  protected pressedOutside = false;

  constructor() {
    effect(() => {
      const dialog = this.dialogRef().nativeElement;
      if (this.open() && !dialog.open) dialog.showModal();
      else if (!this.open() && dialog.open) dialog.close();
    });
  }

  protected onClose(): void {
    this.closed.emit();
  }

  /** Light-dismiss fallback where `closedby` is not supported (Safari). */
  protected outside(event: PointerEvent): boolean {
    const rect = this.dialogRef().nativeElement.getBoundingClientRect();
    return (
      event.clientX < rect.left ||
      event.clientX > rect.right ||
      event.clientY < rect.top ||
      event.clientY > rect.bottom
    );
  }

  protected maybeLightDismiss(event: PointerEvent): void {
    if ('closedBy' in HTMLDialogElement.prototype) return;
    if (this.pressedOutside && this.outside(event)) this.dialogRef().nativeElement.close();
    this.pressedOutside = false;
  }
}
