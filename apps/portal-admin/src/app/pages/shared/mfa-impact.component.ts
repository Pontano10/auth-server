import {
  AfterViewInit,
  Component,
  ElementRef,
  EventEmitter,
  Input,
  OnDestroy,
  Output,
  ViewChild,
} from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { MfaPolicyImpact } from '../../services/admin-api.service';
import { MFA_METHOD_INFO } from './mfa-policy';

/** Changes the server never saves, whatever the administrator accepts. */
export function impactRefused(impact: MfaPolicyImpact): boolean {
  return impact.locksYouOut || impact.leavesNoSuperadmin;
}

/** Whether an MFA change can be saved straight away: nobody would be left without a method. */
export function impactIsClear(impact: MfaPolicyImpact): boolean {
  return impact.affected === 0 && !impactRefused(impact);
}

/** The impact carried by a 409 answer to a save (the data changed since the preview). */
export function impactFromError(error: unknown): MfaPolicyImpact | null {
  if (!(error instanceof HttpErrorResponse) || error.status !== 409) return null;
  const body = error.error as { impact?: MfaPolicyImpact } | null;
  return body && typeof body === 'object' && body.impact ? body.impact : null;
}

/**
 * P2.25-B: before a stricter MFA policy is saved, the accounts it would leave unable to sign in
 * with the methods they have today, and what each one needs. Focus moves to the heading so the
 * list is read before the choice; a change that would lock out yourself or every superadmin has
 * no save button.
 */
@Component({
  standalone: true,
  selector: 'app-mfa-impact',
  imports: [NgTemplateOutlet],
  template: `
    <section class="impact" aria-labelledby="mfa-impact-title">
      <h4 id="mfa-impact-title" tabindex="-1" #title>{{ headline() }}</h4>
      @if (impact.locksYouOut) {
        <p>
          Tu propia cuenta no podría entrar en el portal. Configura antes en
          <strong>Mi cuenta › Seguridad</strong> uno de los métodos que se aceptarían.
        </p>
      } @else if (impact.leavesNoSuperadmin) {
        <p>
          Ningún superadministrador podría entrar en el portal. Pide antes a uno de ellos que
          configure un método aceptado.
        </p>
      } @else {
        <p>
          Pídeles que configuren antes uno de los métodos aceptados desde
          <strong>Mi cuenta › Seguridad</strong>. Si guardas igualmente, no podrán entrar: la página
          de acceso se lo explicará y tendrán que usar un código de respaldo, donde sirva, o pedir
          ayuda a un administrador.
        </p>
      }
      <div class="row gap">
        @if (!refused()) {
          <button
            class="btn danger"
            type="button"
            aria-describedby="mfa-impact-title"
            [disabled]="busy"
            (click)="accepted.emit()"
          >
            Guardar igualmente ({{ impact.affected }}
            {{ impact.affected === 1 ? 'cuenta' : 'cuentas' }})
          </button>
        }
        <button class="btn" type="button" [disabled]="busy" (click)="dismissed.emit()">
          {{ refused() ? 'Volver' : 'Cancelar' }}
        </button>
      </div>
      <ul class="accounts">
        @for (a of first(); track a.userId) {
          <li>
            <ng-container *ngTemplateOutlet="account; context: { $implicit: a }" />
          </li>
        }
      </ul>
      @if (rest().length) {
        <details>
          <summary>Ver las otras {{ rest().length }} cuentas</summary>
          <ul class="accounts">
            @for (a of rest(); track a.userId) {
              <li>
                <ng-container *ngTemplateOutlet="account; context: { $implicit: a }" />
              </li>
            }
          </ul>
        </details>
      }
      <ng-template #account let-a>
        <strong>{{ a.username }}</strong>
        @if (a.you) {
          <span class="badge warn">Tú</span>
        }
        @if (a.superadmin) {
          <span class="badge">Superadministrador</span>
        }
        <span class="sr-only">.</span>
        <span class="muted small hint">
          En {{ clients(a.clients) }}. Necesita
          {{ a.factors > 1 ? a.factors + ' métodos distintos entre' : 'uno de' }}:
          {{ names(a.methods) }}.
          {{
            a.recoveryCode
              ? 'Con un código de respaldo puede entrar y configurarlo.'
              : 'Con esta política el código de respaldo no sirve: debe configurar el método antes.'
          }}
        </span>
      </ng-template>
      @if (impact.affected > impact.accounts.length) {
        <p class="muted small">Y {{ impact.affected - impact.accounts.length }} cuentas más.</p>
      }
      @if (impact.alreadyBlocked > 0) {
        <p class="muted small">
          Además, {{ impact.alreadyBlocked }}
          {{ impact.alreadyBlocked === 1 ? 'cuenta ya no tiene' : 'cuentas ya no tienen' }}
          un método aceptado en algún cliente afectado, con o sin este cambio.
        </p>
      }
    </section>
  `,
  styles: [
    `
      .impact {
        border: 1px solid var(--warn, currentColor);
        border-radius: 8px;
        background: var(--warn-soft, transparent);
        padding: 12px 16px;
        margin-top: 12px;
      }
      .accounts {
        padding-left: 18px;
      }
      .accounts li + li {
        margin-top: 6px;
      }
      .hint {
        display: block;
      }
      h4:focus {
        outline: none;
      }
      h4:focus-visible {
        outline: 2px solid currentColor;
        outline-offset: 2px;
      }
    `,
  ],
})
export class MfaImpactComponent implements AfterViewInit, OnDestroy {
  /** Accounts shown without unfolding; the rest wait behind «Ver las otras». */
  static readonly FIRST = 5;

  @Input({ required: true }) impact!: MfaPolicyImpact;
  @Input() busy = false;
  /** What the change is about when the panel holds several (the role, for instance). */
  @Input() subject = '';
  @Output() readonly accepted = new EventEmitter<void>();
  @Output() readonly dismissed = new EventEmitter<void>();
  @ViewChild('title') private title?: ElementRef<HTMLElement>;

  private opener: HTMLElement | null = null;

  ngAfterViewInit(): void {
    // Remember the button that asked, so the keyboard returns to it when the notice goes away.
    this.opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const title = this.title?.nativeElement;
    title?.scrollIntoView?.({ block: 'nearest' });
    title?.focus();
  }

  ngOnDestroy(): void {
    // Wait for the opener to be enabled again (it is disabled while the change is saved).
    const opener = this.opener;
    if (opener?.isConnected) setTimeout(() => opener.focus());
  }

  first() {
    return this.impact.accounts.slice(0, MfaImpactComponent.FIRST);
  }

  rest() {
    return this.impact.accounts.slice(MfaImpactComponent.FIRST);
  }

  clients(ids: string[]): string {
    return ids.length > 3
      ? `${ids.slice(0, 3).join(', ')} y ${ids.length - 3} más`
      : ids.join(', ');
  }

  refused(): boolean {
    return impactRefused(this.impact);
  }

  headline(): string {
    const about = this.subject ? `${this.subject}: ` : '';
    if (this.refused()) return `${about}este cambio no se puede guardar`;
    const n = this.impact.affected;
    return n === 1
      ? `${about}1 cuenta se quedaría sin un método aceptado`
      : `${about}${n} cuentas se quedarían sin un método aceptado`;
  }

  names(ids: string[]): string {
    return ids
      .map((id) => MFA_METHOD_INFO[id as keyof typeof MFA_METHOD_INFO]?.name ?? id)
      .join(', ');
  }
}
