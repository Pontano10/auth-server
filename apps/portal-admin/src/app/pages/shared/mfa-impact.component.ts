import {
  AfterViewInit,
  Component,
  ElementRef,
  EventEmitter,
  Input,
  Output,
  ViewChild,
} from '@angular/core';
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
          No podrían entrar hasta configurar uno de los métodos aceptados. Pídeles que lo hagan
          antes desde <strong>Mi cuenta › Seguridad</strong>, o guarda igualmente: al entrar verán
          un aviso para configurarlo.
        </p>
      }
      <ul class="accounts">
        @for (a of impact.accounts; track a.userId) {
          <li>
            <strong>{{ a.username }}</strong>
            @if (a.you) {
              <span class="badge warn">Tú</span>
            }
            @if (a.superadmin) {
              <span class="badge">Superadministrador</span>
            }
            <span class="muted small hint">
              En {{ a.clients.join(', ') }}. Necesita
              {{ a.factors > 1 ? a.factors + ' métodos distintos entre' : 'uno de' }}:
              {{ names(a.methods) }}.
              {{
                a.recoveryCode
                  ? 'Un código de respaldo le sirve para entrar y configurarlo.'
                  : 'Un código de respaldo no basta con esta política: debe configurarlo antes.'
              }}
            </span>
          </li>
        }
      </ul>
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
      <div class="row gap">
        @if (!refused()) {
          <button class="btn danger" type="button" [disabled]="busy" (click)="confirm.emit()">
            Guardar igualmente ({{ impact.affected }}
            {{ impact.affected === 1 ? 'cuenta' : 'cuentas' }})
          </button>
        }
        <button class="btn" type="button" [disabled]="busy" (click)="cancel.emit()">
          {{ refused() ? 'Volver' : 'Cancelar' }}
        </button>
      </div>
    </section>
  `,
  styles: [
    `
      .impact {
        border: 1px solid var(--warn, currentColor);
        border-radius: 8px;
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
export class MfaImpactComponent implements AfterViewInit {
  @Input({ required: true }) impact!: MfaPolicyImpact;
  @Input() busy = false;
  @Output() readonly confirm = new EventEmitter<void>();
  @Output() readonly cancel = new EventEmitter<void>();
  @ViewChild('title') private title?: ElementRef<HTMLElement>;

  ngAfterViewInit(): void {
    this.title?.nativeElement.focus();
  }

  refused(): boolean {
    return impactRefused(this.impact);
  }

  headline(): string {
    if (this.refused()) return 'Este cambio no se puede guardar';
    const n = this.impact.affected;
    return n === 1
      ? '1 cuenta se quedaría sin un método aceptado'
      : `${n} cuentas se quedarían sin un método aceptado`;
  }

  names(ids: string[]): string {
    return ids
      .map((id) => MFA_METHOD_INFO[id as keyof typeof MFA_METHOD_INFO]?.name ?? id)
      .join(', ');
  }
}
