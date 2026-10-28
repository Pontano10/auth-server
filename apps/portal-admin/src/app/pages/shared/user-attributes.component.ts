import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { AdminApiService, UserAttributeValue } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/** The custom attributes of every app the administrator manages, with this user's values. */
@Component({
  standalone: true,
  selector: 'app-user-attributes',
  imports: [FormsModule],
  template: `
    @if (error()) {
      <p role="alert" class="muted">{{ error() }}</p>
    }
    @if (!rows().length && !busy()) {
      <p class="muted">Ninguna de tus aplicaciones define atributos personalizados.</p>
    }
    @for (row of rows(); track row.defId) {
      <div class="attr-row">
        <div class="field">
          <span>
            {{ row.label }} <span class="muted">· {{ row.appCode }} · {{ row.key }}</span>
          </span>
          @if (row.type === 'BOOLEAN') {
            <select
              class="select"
              [attr.aria-label]="row.label"
              [ngModel]="row.value ?? ''"
              (ngModelChange)="draft(row, $event)"
            >
              <option value="">Sin valor</option>
              <option value="true">Sí</option>
              <option value="false">No</option>
            </select>
          } @else {
            <input
              class="input"
              [attr.aria-label]="row.label"
              [type]="row.type === 'NUMBER' ? 'number' : 'text'"
              maxlength="256"
              [ngModel]="row.value ?? ''"
              (ngModelChange)="draft(row, $event)"
            />
          }
        </div>
        <button
          class="btn secondary"
          type="button"
          (click)="save(row)"
          [disabled]="busy() || !dirty(row)"
        >
          Guardar
        </button>
      </div>
    }
  `,
  styles: [
    `
      .attr-row {
        display: flex;
        gap: 12px;
        align-items: flex-end;
        margin-bottom: 12px;
      }
      .attr-row .field {
        flex: 1;
      }
    `,
  ],
})
export class UserAttributesComponent implements OnChanges {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  @Input({ required: true }) userId = '';

  readonly rows = signal<UserAttributeValue[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  private readonly edits = new Map<number, string>();

  ngOnChanges(): void {
    if (!this.userId) return;
    this.edits.clear();
    this.busy.set(true);
    this.api
      .userAttributes(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (rows) => {
          this.rows.set(rows);
          this.busy.set(false);
        },
        error: (e: unknown) => {
          this.error.set(humanizeError(e));
          this.busy.set(false);
        },
      });
  }

  draft(row: UserAttributeValue, value: string | number | null): void {
    this.edits.set(row.defId, value === null ? '' : String(value));
  }

  dirty(row: UserAttributeValue): boolean {
    return this.edits.has(row.defId) && this.edits.get(row.defId) !== (row.value ?? '');
  }

  save(row: UserAttributeValue): void {
    this.busy.set(true);
    this.error.set(null);
    this.api
      .setUserAttribute(this.userId, row.defId, this.edits.get(row.defId) ?? '')
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (saved) => {
          this.edits.delete(row.defId);
          this.rows.update((all) => all.map((r) => (r.defId === saved.defId ? saved : r)));
          this.busy.set(false);
        },
        error: (e: unknown) => {
          this.error.set(humanizeError(e));
          this.busy.set(false);
        },
      });
  }
}
