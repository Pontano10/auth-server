import { Component, computed, inject, input } from '@angular/core';
import { UserNamesService } from '../../services/user-names.service';

/** Shows a user by name with the UUID as tooltip; falls back to the id while unknown. */
@Component({
  standalone: true,
  selector: 'app-user-ref',
  template: `<span [title]="id() ?? ''">{{ label() }}</span>`,
})
export class UserRefComponent {
  private readonly names = inject(UserNamesService);
  readonly id = input<string | null | undefined>(null);
  readonly fallback = input('—');
  readonly label = computed(() => {
    const id = this.id();
    if (!id) return this.fallback();
    this.names.ensure(id);
    return this.names.name(id) ?? id;
  });
}
