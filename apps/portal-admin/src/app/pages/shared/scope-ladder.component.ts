import { Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { SCOPE_LABEL, ScopeLevel } from './scope-source.component';

/**
 * Strip shown on top of each settings screen: the chain of levels that apply to it, with the
 * current one highlighted, and the rule in one sentence. Links to the full explanation.
 */
@Component({
  standalone: true,
  selector: 'app-scope-ladder',
  imports: [RouterLink],
  template: `
    <aside class="ladder" [attr.aria-label]="'Niveles de configuración'">
      <ol>
        @for (level of levels(); track level; let last = $last) {
          <li
            [attr.aria-current]="level === here() ? 'step' : null"
            [class.here]="level === here()"
          >
            <span class="name">{{ label(level) }}</span>
            @if (names()[level]) {
              <span class="who">{{ names()[level] }}</span>
            }
          </li>
          @if (!last) {
            <li class="sep" aria-hidden="true">›</li>
          }
        }
      </ol>
      <p class="rule">
        {{ rule() }}
        <a routerLink="/app/configuration" class="how">¿Cómo se resuelve?</a>
      </p>
    </aside>
  `,
  styles: [
    `
      .ladder {
        display: flex;
        flex-wrap: wrap;
        gap: 8px 16px;
        align-items: center;
        justify-content: space-between;
        padding: 10px 14px;
        border: 1px dashed var(--border-strong);
        border-radius: var(--radius);
        background: var(--surface);
        margin-bottom: 16px;
      }
      ol {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        list-style: none;
        margin: 0;
        padding: 0;
      }
      li {
        display: inline-flex;
        gap: 6px;
        align-items: baseline;
        padding: 3px 10px;
        border-radius: 999px;
        background: var(--surface-2);
        color: var(--muted);
        font-size: 0.82rem;
        font-weight: 600;
      }
      li.here {
        background: var(--accent);
        color: var(--accent-fg);
      }
      li.sep {
        background: none;
        padding: 0;
      }
      .who {
        font-weight: 400;
        font-family: var(--mono);
        font-size: 0.78rem;
      }
      .rule {
        margin: 0;
        color: var(--muted);
        font-size: 0.84rem;
      }
      .how {
        color: var(--accent);
        margin-left: 4px;
      }
    `,
  ],
})
export class ScopeLadderComponent {
  readonly here = input.required<ScopeLevel>();
  /** Levels to draw, most general first. */
  readonly levels = input<ScopeLevel[]>(['GLOBAL', 'APP', 'CLIENT']);
  /** Optional name of the concrete level (app code, client id...). */
  readonly names = input<Partial<Record<ScopeLevel, string>>>({});
  readonly rule = computed(() => {
    const levels = this.levels();
    if (levels.includes('USER') || levels.includes('GROUP'))
      return 'Gana el nivel más concreto: usuario, después grupo activo, cliente y aplicación.';
    return 'Gana el nivel más concreto que tenga valor; los vacíos heredan. Los topes globales siempre limitan.';
  });
  label(level: ScopeLevel): string {
    return SCOPE_LABEL[level];
  }
}
