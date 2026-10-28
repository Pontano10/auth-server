import { Component, input, output } from '@angular/core';

export interface MultiOption {
  value: string;
  label: string;
}

/** Dropdown with checkboxes: nothing ticked means "all". */
@Component({
  standalone: true,
  selector: 'app-multi-select',
  template: `
    <details class="ms">
      <summary class="select">
        {{ label() }}
        @if (selected().length) {
          <span class="count">{{ selected().length }}</span>
        }
      </summary>
      <div class="panel" role="group" [attr.aria-label]="label()">
        @for (o of options(); track o.value) {
          <label class="opt">
            <input
              type="checkbox"
              [checked]="selected().includes(o.value)"
              (change)="toggle(o.value, $any($event.target).checked)"
            />
            <span>{{ o.label }}</span>
          </label>
        } @empty {
          <p class="muted empty">Sin opciones</p>
        }
        @if (selected().length) {
          <button type="button" class="clear" (click)="changed.emit([])">Quitar filtro</button>
        }
      </div>
    </details>
  `,
  styles: [
    `
      :host {
        position: relative;
        display: inline-block;
      }
      summary {
        cursor: pointer;
        list-style: none;
        white-space: nowrap;
      }
      summary::-webkit-details-marker {
        display: none;
      }
      .count {
        margin-left: 6px;
        padding: 0 6px;
        border-radius: 999px;
        background: var(--accent);
        color: #fff;
        font-size: 0.75rem;
      }
      .panel {
        position: absolute;
        z-index: 20;
        margin-top: 4px;
        min-width: 240px;
        max-height: 320px;
        overflow: auto;
        padding: 8px;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        background: var(--surface);
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.18);
      }
      .opt {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 4px 6px;
        cursor: pointer;
      }
      .opt:hover {
        background: var(--surface-2, rgba(127, 127, 127, 0.1));
      }
      .clear {
        margin-top: 6px;
        border: 0;
        background: none;
        color: var(--accent);
        cursor: pointer;
        font: inherit;
        padding: 4px 6px;
      }
      .empty {
        margin: 4px 6px;
      }
    `,
  ],
})
export class MultiSelectComponent {
  readonly label = input.required<string>();
  readonly options = input.required<MultiOption[]>();
  readonly selected = input<string[]>([]);
  readonly changed = output<string[]>();

  toggle(value: string, checked: boolean): void {
    const current = this.selected();
    this.changed.emit(checked ? [...current, value] : current.filter((v) => v !== value));
  }
}
