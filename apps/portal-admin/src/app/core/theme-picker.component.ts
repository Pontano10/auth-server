import { Component, inject } from '@angular/core';
import { MODES, THEMES, ThemeService } from './theme.service';

/** Mode and colour theme, at the foot of the sidebar. */
@Component({
  standalone: true,
  selector: 'app-theme-picker',
  template: `
    <div class="modes" role="radiogroup" aria-label="Modo">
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
    <div class="themes" role="radiogroup" aria-label="Tema de color">
      @for (option of themes; track option.id) {
        <label
          [class]="'swatch t-' + option.id"
          [class.on]="theme.theme() === option.id"
          [title]="option.label"
        >
          <input
            type="radio"
            name="theme-colour"
            [attr.aria-label]="option.label"
            [checked]="theme.theme() === option.id"
            (change)="theme.setTheme(option.id)"
          />
        </label>
      }
    </div>
  `,
  styles: [
    `
      :host {
        display: grid;
        gap: 8px;
      }
      .modes {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 2px;
        padding: 3px;
        border-radius: var(--radius);
        background: rgba(255, 255, 255, 0.06);
      }
      /* Native radios: one Tab stop per group and arrow keys, as screen readers announce. */
      input[type='radio'] {
        position: absolute;
        opacity: 0;
        width: 1px;
        height: 1px;
        margin: 0;
      }
      label:has(input:focus-visible) {
        outline: 2px solid #ffffff;
        outline-offset: 2px;
      }
      .modes label {
        position: relative;
        text-align: center;
        border: 0;
        border-radius: calc(var(--radius) - 3px);
        padding: 5px 0;
        background: transparent;
        color: var(--muted);
        font: 500 12px var(--sans);
        cursor: pointer;
      }
      .modes label.on {
        background: var(--side-active);
        color: #ffffff;
      }
      .themes {
        display: flex;
        gap: 8px;
      }
      .swatch {
        position: relative;
        display: block;
        width: 34px;
        height: 22px;
        padding: 0;
        border: 2px solid transparent;
        border-radius: 7px;
        cursor: pointer;
        outline: 1px solid rgba(255, 255, 255, 0.18);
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
      .swatch.on {
        border-color: #ffffff;
      }
      @media (max-width: 900px) {
        :host {
          display: none;
        }
      }
    `,
  ],
})
export class ThemePickerComponent {
  protected readonly theme = inject(ThemeService);
  protected readonly modes = MODES;
  protected readonly themes = THEMES;
}
