import { Component, ElementRef, inject, signal, viewChild } from '@angular/core';
import { MODES, THEMES, ThemeService } from './theme.service';

/**
 * Mode and colour theme, from a button at the top right that opens a small panel (as in the
 * residence app). Native radios inside: one Tab stop per group and arrow keys.
 */
@Component({
  standalone: true,
  selector: 'app-theme-picker',
  host: {
    '(document:click)': 'outside($event)',
    '(document:keydown.escape)': 'closeAndFocus()',
    '(focusout)': 'focusLeft($event)',
  },
  template: `
    <button
      #trigger
      type="button"
      class="trigger"
      aria-controls="theme-panel"
      [attr.aria-expanded]="open()"
      aria-label="Apariencia: modo y tema de color"
      title="Apariencia"
      (click)="open.set(!open())"
    >
      @if (theme.dark()) {
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5" />
        </svg>
      } @else {
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path
            d="M12 16a4 4 0 1 0 0-8a4 4 0 0 0 0 8M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"
          />
        </svg>
      }
    </button>
    @if (open()) {
      <div id="theme-panel" class="panel" role="group" aria-label="Apariencia">
        <p class="title" id="theme-mode-label">Modo</p>
        <div class="modes" role="radiogroup" aria-labelledby="theme-mode-label">
          @for (mode of modes; track mode.id) {
            <label [class.on]="theme.mode() === mode.id">
              <input
                type="radio"
                name="theme-mode"
                [checked]="theme.mode() === mode.id"
                (change)="theme.setMode(mode.id)"
              />
              {{ mode.label }}
            </label>
          }
        </div>
        <p class="title" id="theme-colour-label">Colores</p>
        <div class="themes" role="radiogroup" aria-labelledby="theme-colour-label">
          @for (option of themes; track option.id) {
            <label class="theme" [class.on]="theme.theme() === option.id">
              <input
                type="radio"
                name="theme-colour"
                [checked]="theme.theme() === option.id"
                (change)="theme.setTheme(option.id)"
              />
              <span [class]="'swatch t-' + option.id" aria-hidden="true"></span>
              {{ option.label }}
            </label>
          }
        </div>
      </div>
    }
  `,
  styles: [
    `
      :host {
        position: relative;
        display: block;
      }
      .trigger {
        display: grid;
        place-items: center;
        width: 38px;
        height: 38px;
        border: 1px solid transparent;
        border-radius: 50%;
        background: transparent;
        color: var(--text);
        cursor: pointer;
      }
      .trigger:hover,
      .trigger[aria-expanded='true'] {
        background: rgba(255, 255, 255, 0.08);
        border-color: var(--border);
      }
      .trigger:focus-visible {
        outline: 2px solid #ffffff;
        outline-offset: 2px;
      }
      .trigger svg {
        width: 20px;
        height: 20px;
        fill: none;
        stroke: currentColor;
        stroke-width: 1.8;
        stroke-linecap: round;
        stroke-linejoin: round;
      }
      /* The panel uses the page colours, not the dark bar's. */
      .panel {
        --text: var(--panel-text);
        --muted: var(--panel-muted);
        --border: var(--panel-border);
        position: absolute;
        top: calc(100% + 8px);
        right: 0;
        z-index: 40;
        display: grid;
        gap: 8px;
        width: min(260px, calc(100vw - 32px));
        padding: 12px;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        background: var(--surface);
        color: var(--text);
        box-shadow: var(--shadow-lg);
      }
      .title {
        margin: 0;
        font-size: 0.75rem;
        font-weight: 600;
        letter-spacing: 0.06em;
        text-transform: uppercase;
        color: var(--muted);
      }
      .modes {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 2px;
        padding: 3px;
        border-radius: var(--radius);
        background: var(--surface-2);
      }
      input[type='radio'] {
        position: absolute;
        opacity: 0;
        width: 1px;
        height: 1px;
        margin: 0;
      }
      label:has(input:focus-visible) {
        outline: 2px solid var(--accent);
        outline-offset: 2px;
      }
      .modes label {
        position: relative;
        text-align: center;
        border-radius: calc(var(--radius) - 3px);
        padding: 6px 0;
        color: var(--muted);
        font: 500 13px var(--sans);
        cursor: pointer;
      }
      .modes label.on {
        background: var(--surface);
        color: var(--text);
        box-shadow: var(--shadow);
      }
      .themes {
        display: grid;
        gap: 2px;
      }
      .theme {
        position: relative;
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 6px 8px;
        border-radius: var(--radius-sm);
        cursor: pointer;
      }
      .theme:hover {
        background: var(--surface-2);
      }
      .theme.on {
        background: var(--accent-soft, var(--surface-2));
        font-weight: 600;
      }
      .swatch {
        flex: none;
        width: 34px;
        height: 20px;
        border-radius: 6px;
        outline: 1px solid var(--border);
      }
      /* Fixed colours in a stylesheet: the Content-Security-Policy forbids inline styles. */
      .t-construk {
        background: linear-gradient(90deg, #1d5c47 0 34%, #4fb08a 34% 67%, #d63a2f 67%);
      }
      .t-mar {
        background: linear-gradient(90deg, #1d4f91 0 34%, #6ea2e6 34% 67%, #14202e 67%);
      }
      .t-granado {
        background: linear-gradient(90deg, #b02a20 0 34%, #f0786d 34% 67%, #1f1210 67%);
      }
      .t-grafito {
        background: linear-gradient(90deg, #4b4a8f 0 34%, #a3a1ec 34% 67%, #17171f 67%);
      }
    `,
  ],
})
export class ThemePickerComponent {
  protected readonly theme = inject(ThemeService);
  protected readonly modes = MODES;
  protected readonly themes = THEMES;
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly trigger = viewChild<ElementRef<HTMLButtonElement>>('trigger');
  readonly open = signal(false);

  outside(event: Event): void {
    if (this.open() && !this.host.nativeElement.contains(event.target as Node))
      this.open.set(false);
  }

  closeAndFocus(): void {
    if (!this.open()) return;
    this.open.set(false);
    this.trigger()?.nativeElement.focus();
  }

  focusLeft(event: FocusEvent): void {
    const next = event.relatedTarget as Node | null;
    if (next && !this.host.nativeElement.contains(next)) this.open.set(false);
  }
}
