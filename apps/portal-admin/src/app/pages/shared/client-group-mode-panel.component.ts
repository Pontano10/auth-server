import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Observable } from 'rxjs';
import {
  AdminApiService,
  ClientGroupModeResponse,
  GroupMode,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * Multigrupo (P2.22): how a client works with the groups of the person who signs in. Off (all
 * groups) by default; a selectable mode lets the app work with one group (for example one database
 * pool) and switch it without signing in again.
 */
@Component({
  standalone: true,
  selector: 'app-client-group-mode-panel',
  imports: [FormsModule],
  template: `
    <section class="stack client-group-mode">
      <div class="card-surface section-box">
        <h3>Multigrupo</h3>
        <p class="muted small">
          Decide cómo trabaja este cliente con los grupos de la persona (por ejemplo, un pool de
          base de datos por grupo). Los datos de cada grupo llegan en el token con el scope
          <code>attributes</code>; guarda en ellos referencias, nunca contraseñas.
        </p>
        @if (error()) {
          <p class="alert" role="alert">{{ error() }}</p>
        }
        @if (state(); as s) {
          <fieldset class="stack" [disabled]="busy()">
            <legend class="sr-only">Modo de grupo</legend>
            @for (o of options; track o.value) {
              <label class="row gap small">
                <input
                  type="radio"
                  name="groupMode-{{ clientId }}"
                  [value]="o.value"
                  [checked]="selected === o.value"
                  (change)="selected = o.value"
                />
                <span
                  ><strong>{{ o.label }}</strong> · <span class="muted">{{ o.help }}</span></span
                >
              </label>
            }
          </fieldset>
          <div class="row gap" style="flex-wrap: wrap">
            <span class="role-chip" data-testid="group-mode-state"
              >Actual: {{ label(s.groupMode) }}</span
            >
            <button
              class="btn primary"
              type="button"
              [disabled]="busy() || selected === s.groupMode"
              (click)="save()"
            >
              Guardar modo
            </button>
          </div>
        }
      </div>
    </section>
  `,
})
export class ClientGroupModePanelComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) clientId = '';

  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly state = signal<ClientGroupModeResponse | null>(null);
  selected: GroupMode = 'ALL';

  readonly options: { value: GroupMode; label: string; help: string }[] = [
    {
      value: 'ALL',
      label: 'Todos los grupos',
      help: 'El token lleva todos los grupos de la persona y sus roles se suman. Es el comportamiento de siempre.',
    },
    {
      value: 'SWITCH',
      label: 'Cambiar de grupo en la aplicación',
      help: 'La aplicación puede pedir un grupo con group:<código> al entrar o al renovar el token, solo de los grupos de la persona, sin volver a pedir la contraseña.',
    },
    {
      value: 'CHOOSE',
      label: 'Elegir al entrar',
      help: 'Como el anterior y, si la persona tiene varios grupos, el inicio de sesión le pregunta con cuál entrar.',
    },
  ];

  label(mode: GroupMode): string {
    return this.options.find((o) => o.value === mode)?.label ?? mode;
  }

  ngOnChanges(): void {
    this.state.set(null);
    this.error.set(null);
    if (this.clientId) this.run(this.api.getClientGroupMode(this.clientId));
  }

  save(): void {
    this.run(this.api.setClientGroupMode(this.clientId, this.selected));
  }

  private run(call: Observable<ClientGroupModeResponse>): void {
    this.busy.set(true);
    this.error.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (res) => {
        this.state.set(res);
        this.selected = res.groupMode;
        this.busy.set(false);
      },
      error: (err) => {
        this.busy.set(false);
        this.error.set(humanizeError(err));
      },
    });
  }
}
