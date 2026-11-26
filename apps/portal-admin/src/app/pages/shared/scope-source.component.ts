import { Component, computed, input } from '@angular/core';

/** The configuration levels, from the most general to the most specific. */
export type ScopeLevel = 'GLOBAL' | 'APP' | 'CLIENT' | 'GROUP' | 'USER';

export const SCOPE_LABEL: Record<ScopeLevel, string> = {
  GLOBAL: 'Global',
  APP: 'Aplicación',
  CLIENT: 'Cliente',
  GROUP: 'Grupo',
  USER: 'Usuario',
};

/**
 * Says where the value in use comes from, next to the field that edits it:
 * «Definido aquí» when this level sets it, «Heredado de Aplicación» when it comes from above,
 * «Limitado por el tope global» when a global cap overrides what was saved.
 */
@Component({
  standalone: true,
  selector: 'app-scope-source',
  template: `<span class="scope-chip" [class.own]="own()" [class.capped]="capped()">{{
    text()
  }}</span>`,
})
export class ScopeSourceComponent {
  /** Level of the screen showing the chip. */
  readonly here = input.required<ScopeLevel>();
  /** Level whose value is in use. */
  readonly source = input.required<ScopeLevel>();
  /** A global cap clipped the saved value. */
  readonly capped = input(false);
  readonly own = computed(() => !this.capped() && this.here() === this.source());
  readonly text = computed(() => {
    if (this.capped()) return 'Limitado por el tope global';
    if (this.own()) return 'Definido aquí';
    return `Heredado de ${SCOPE_LABEL[this.source()]}`;
  });
}
