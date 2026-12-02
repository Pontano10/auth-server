import {
  Component,
  DestroyRef,
  ElementRef,
  EventEmitter,
  Input,
  Output,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { AdminApiService, OpSessionResponse } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * Name of a browser session: the one its owner gave it (for example «Portátil de casa») or, when
 * there is none, the browser the server recognised. The owner or an administrator can change it.
 */
@Component({
  standalone: true,
  selector: 'app-session-name',
  template: `
    @if (editing()) {
      <form class="name-form" (submit)="save($event)" (keydown.escape)="cancel()">
        <label class="sr-only" [for]="'session-name-' + session.id">Nombre de la sesión</label>
        <input
          #field
          class="input"
          [id]="'session-name-' + session.id"
          maxlength="80"
          autocomplete="off"
          placeholder="Por ejemplo: Portátil de casa"
          [value]="session.description ?? ''"
          [attr.aria-describedby]="error() ? 'session-name-error-' + session.id : null"
        />
        <button type="submit" class="btn primary sm" [disabled]="busy()">Guardar</button>
        <button type="button" class="btn sm" (click)="cancel()" [disabled]="busy()">
          Cancelar
        </button>
        @if (error(); as message) {
          <p class="error" role="alert" [id]="'session-name-error-' + session.id">{{ message }}</p>
        }
      </form>
    } @else {
      <strong>{{ session.description || session.deviceLabel }}</strong>
      @if (session.description) {
        <span class="sub">{{ session.deviceLabel }}</span>
      }
      <button
        #trigger
        type="button"
        class="btn sm"
        [attr.aria-label]="
          (session.description ? 'Cambiar el nombre de ' : 'Poner nombre a ') +
          (session.description || session.deviceLabel)
        "
        (click)="edit()"
      >
        {{ session.description ? 'Cambiar nombre' : 'Poner nombre' }}
      </button>
    }
  `,
  styles: [
    `
      :host {
        display: inline-flex;
        flex-wrap: wrap;
        align-items: baseline;
        gap: 4px 8px;
      }
      .sub {
        color: var(--muted);
        font-size: 0.8rem;
      }
      .name-form {
        display: flex;
        flex-wrap: wrap;
        gap: 6px;
        align-items: center;
      }
      .name-form .input {
        min-width: 12rem;
      }
      .error {
        flex-basis: 100%;
        margin: 0;
        color: var(--danger, #b42318);
      }
    `,
  ],
})
export class SessionNameComponent {
  @Input({ required: true }) session!: OpSessionResponse;
  @Input({ required: true }) userId = '';
  @Output() readonly renamed = new EventEmitter<string | null>();
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);
  private readonly field = viewChild<ElementRef<HTMLInputElement>>('field');
  private readonly trigger = viewChild<ElementRef<HTMLButtonElement>>('trigger');
  readonly editing = signal(false);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);

  edit(): void {
    this.error.set(null);
    this.editing.set(true);
    setTimeout(() => this.field()?.nativeElement.focus());
  }

  cancel(): void {
    this.editing.set(false);
    setTimeout(() => this.trigger()?.nativeElement.focus());
  }

  save(event: Event): void {
    event.preventDefault();
    const value = this.field()?.nativeElement.value ?? '';
    this.busy.set(true);
    this.error.set(null);
    this.api
      .describeOpSession(this.userId, this.session.id, value)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: ({ description }) => {
          this.busy.set(false);
          this.renamed.emit(description ?? null);
          this.cancel();
        },
        error: (err) => {
          this.busy.set(false);
          this.error.set(humanizeError(err));
        },
      });
  }
}
