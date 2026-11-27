import { Component, DestroyRef, Input, OnInit, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable } from 'rxjs';
import { AdminApiService, EmailLoginScope } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';

/**
 * Per application and per client switches of the e-mail login. The global switch is the master:
 * here a scope can only turn the login off where the global policy leaves it on, and a client
 * value wins over the one of its application. It lives inside the global security form, so it
 * uses plain inputs and button type="button" instead of a nested form.
 *
 * With kind="mfa" it holds the same kind of exceptions for the mailed code as second factor
 * (ASVS 6.3.6); there the global value is a default and a scope may also turn it back on.
 */
@Component({
  standalone: true,
  selector: 'app-email-login-scopes',
  template: `
    <h4>Por aplicación o cliente</h4>
    @if (kind === 'mfa') {
      <p class="muted">
        Aquí puedes cambiar el valor global para una aplicación o para un cliente concreto. El valor
        del cliente prevalece sobre el de su aplicación, y el de la aplicación sobre el global.
      </p>
    } @else {
      <p class="muted">
        Con el interruptor global activo, aquí puedes apagarlo para una aplicación o para un cliente
        concreto. El valor del cliente prevalece sobre el de su aplicación.
      </p>
    }
    @if (error()) {
      <p class="alert" role="alert">{{ error() }}</p>
    }
    @for (r of rows(); track r.scope + r.code) {
      <div class="row-space">
        <span>
          {{ r.scope === 'app' ? 'Aplicación' : 'Cliente' }} <code>{{ r.code }}</code> ·
          {{ r.enabled ? onText() : offText() }}
        </span>
        <button class="btn secondary sm" type="button" (click)="clear(r)" [disabled]="busy()">
          Quitar excepción
        </button>
      </div>
    } @empty {
      <p class="muted" data-testid="no-exceptions">
        Sin excepciones: todas las aplicaciones y clientes usan el valor global.
      </p>
    }
    <div class="row-space">
      <select
        class="input"
        aria-label="Ámbito"
        (change)="scope = pick($event) === 'client' ? 'client' : 'app'"
      >
        <option value="app">Aplicación</option>
        <option value="client">Cliente</option>
      </select>
      <input
        class="input"
        aria-label="Código de la aplicación o identificador del cliente"
        placeholder="código o client_id"
        maxlength="100"
        (input)="code = text($event)"
      />
      <select class="input" aria-label="Valor" (change)="enabled = pick($event) === 'on'">
        <option value="off">{{ kind === 'mfa' ? 'No aceptado' : 'Apagado' }}</option>
        <option value="on">{{ kind === 'mfa' ? 'Aceptado' : 'Permitido' }}</option>
      </select>
      <button class="btn secondary" type="button" (click)="add()" [disabled]="busy()">
        Añadir excepción
      </button>
    </div>
  `,
})
export class EmailLoginScopesComponent implements OnInit {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  readonly rows = signal<EmailLoginScope[]>([]);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);

  /** login: e-mail sign-in switches; mfa: the mailed code as second factor. */
  @Input() kind: 'login' | 'mfa' = 'login';

  onText(): string {
    return this.kind === 'mfa' ? 'aceptado' : 'permitido';
  }

  offText(): string {
    return this.kind === 'mfa' ? 'no aceptado' : 'apagado';
  }

  scope: 'app' | 'client' = 'app';
  code = '';
  enabled = false;

  ngOnInit(): void {
    const list = this.kind === 'mfa' ? this.api.emailMfaScopes() : this.api.emailLoginScopes();
    this.run(list, (rows) => this.rows.set(rows));
  }

  pick(event: Event): string {
    return (event.target as HTMLSelectElement).value;
  }

  text(event: Event): string {
    return (event.target as HTMLInputElement).value.trim();
  }

  add(): void {
    if (!this.code) return;
    const body = { scope: this.scope, code: this.code, enabled: this.enabled };
    this.run(
      this.kind === 'mfa' ? this.api.saveEmailMfaScope(body) : this.api.saveEmailLoginScope(body),
      () => this.ngOnInit(),
    );
  }

  clear(r: EmailLoginScope): void {
    this.run(
      this.kind === 'mfa'
        ? this.api.clearEmailMfaScope(r.scope, r.code)
        : this.api.clearEmailLoginScope(r.scope, r.code),
      () => this.ngOnInit(),
    );
  }

  private run<T>(call: Observable<T>, next: (value: T) => void): void {
    this.busy.set(true);
    this.error.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (value) => {
        next(value);
        this.busy.set(false);
      },
      error: (e: unknown) => {
        this.error.set(humanizeError(e));
        this.busy.set(false);
      },
    });
  }
}
