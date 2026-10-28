import {
  Component,
  DestroyRef,
  ElementRef,
  HostListener,
  Input,
  OnChanges,
  ViewChild,
  inject,
  signal,
} from '@angular/core';
import { FormsModule } from '@angular/forms';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable } from 'rxjs';
import { AdminApiService, CoordinateCardGenerateResponse } from '../../services/admin-api.service';
import { AuthService } from '../../auth/auth.service';
import { recoveryError } from '../../utils/humanize-error';
@Component({
  standalone: true,
  selector: 'app-factor-recovery',
  imports: [FormsModule],
  template: ` <section class="recovery" [attr.aria-busy]="busy()">
    <h3>Recuperación de factores</h3>
    <p>Requiere contraseña y MFA autenticados hace menos de cinco minutos.</p>
    <button type="button" (click)="auth.login(true)" [disabled]="busy()">
      Volver a autenticarme con MFA
    </button>
    @if (error()) {
      <p #feedback role="alert" aria-atomic="true" tabindex="-1">{{ error() }}</p>
    }
    @if (busy()) {
      <p role="status">Procesando la operación. No se reintentará automáticamente.</p>
    }
    @if (admin) {
      <p>
        Verifica la identidad por un canal conocido antes de solicitar la recuperación. Otro
        superadministrador distinto debe aprobarla. Ningún paso desactiva MFA. Si la cuenta usa una
        app autenticadora, se repone como código por correo (sin correo nuevo) y se cierran sus
        sesiones.
      </p>
      <label
        >Referencia de evidencia
        <input [(ngModel)]="reference" name="recoveryReference" maxlength="120"
      /></label>
      <label
        >Nuevo correo (solo al recuperar un factor de correo)<input
          [(ngModel)]="replacementEmail"
          name="replacementEmail"
          type="email"
          maxlength="254"
      /></label>
      <button type="button" (click)="request()" [disabled]="busy() || !reference.trim()">
        Solicitar recuperación
      </button>
      @if (requestInfo()) {
        <p #feedback role="status" aria-atomic="true" tabindex="-1">{{ requestInfo() }}</p>
      }
      <label
        >Identificador de solicitud a aprobar
        <input
          [(ngModel)]="requestId"
          (ngModelChange)="reviewedRequestId = ''"
          name="recoveryRequestId"
          maxlength="36"
      /></label>
      <button type="button" (click)="pending()" [disabled]="busy()">
        Consultar solicitud antes de aprobar
      </button>
      <button
        type="button"
        (click)="approve()"
        [disabled]="busy() || !requestId.trim() || reviewedRequestId !== requestId"
      >
        Aprobar reposición del factor
      </button>
    } @else {
      <p>
        Los códigos son de un uso. Regenerarlos invalida el lote anterior; solo se muestran una vez.
        Guárdalos fuera del navegador.
      </p>
      <button type="button" (click)="status()" [disabled]="busy()">
        Consultar respaldos restantes
      </button>
      @if (remaining() !== null) {
        <p role="status">Códigos restantes: {{ remaining() }}</p>
      }
      <label
        ><input type="checkbox" [(ngModel)]="confirmed" name="recoveryConfirmed" /> Entiendo que
        sustituiré mis respaldos o mi tarjeta</label
      >
      <button type="button" (click)="generate()" [disabled]="busy() || !confirmed">
        Generar nuevos respaldos
      </button>
      <button type="button" (click)="replace()" [disabled]="busy() || !confirmed">
        Reponer mi tarjeta y cerrar sesiones
      </button>
    }
    @if (codes().length) {
      <div #result role="region" aria-label="Códigos de respaldo nuevos" tabindex="-1">
        <p>Guárdalos ahora. No se podrán consultar después.</p>
        @for (code of codes(); track code) {
          <p class="secret">
            <code>{{ code }}</code>
          </p>
        }
        <p>Caducidad: {{ expiresAt() }}</p>
        <button type="button" (click)="clear()">He guardado los códigos</button>
      </div>
    }
    @if (card(); as current) {
      <div #result role="region" aria-label="Tarjeta MFA repuesta" tabindex="-1">
        <p>
          Versión {{ current.version }}. Las sesiones y los respaldos anteriores han sido revocados.
          Guarda la tarjeta antes de salir y entrégala al titular por el canal verificado.
        </p>
        @for (cell of cardCells(); track cell[0]) {
          <p>
            <code>{{ cell[0] }}: {{ cell[1] }}</code>
          </p>
        }
        <button type="button" (click)="closeCard()">He guardado la tarjeta</button>
      </div>
    }
  </section>`,
  styles: [
    `
      .recovery {
        padding: 1rem;
        border: 1px solid var(--muted);
        border-radius: 8px;
        margin-top: 1rem;
      }
      label,
      button {
        display: block;
        margin: 0.6rem 0;
      }
      .secret {
        overflow-wrap: anywhere;
      }
      input {
        max-width: 100%;
      }
    `,
  ],
})
export class FactorRecoveryComponent implements OnChanges {
  @Input() userId = '';
  @Input() admin = false;
  readonly auth = inject(AuthService);
  private readonly api = inject(AdminApiService);
  private readonly destroy = inject(DestroyRef);
  readonly codes = signal<string[]>([]);
  readonly expiresAt = signal('');
  readonly card = signal<CoordinateCardGenerateResponse | null>(null);
  readonly remaining = signal<number | null>(null);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly requestInfo = signal('');
  confirmed = false;
  reference = '';
  replacementEmail = '';
  requestId = '';
  reviewedRequestId = '';
  private generation = 0;
  @ViewChild('result') set result(element: ElementRef<HTMLElement> | undefined) {
    element?.nativeElement.focus();
  }
  @ViewChild('feedback') set feedback(element: ElementRef<HTMLElement> | undefined) {
    element?.nativeElement.focus();
  }
  @HostListener('document:keydown.escape') dismissSecrets(): void {
    if (this.card()) this.closeCard();
    else if (this.codes().length) this.clear();
  }
  @HostListener('window:pagehide') pageHidden(): void {
    this.generation++;
    this.clear();
    this.reviewedRequestId = '';
    if (this.busy())
      this.error.set(
        'No se pudo confirmar el resultado. Comprueba el estado antes de repetir la operación.',
      );
    this.busy.set(false);
  }
  constructor() {
    this.destroy.onDestroy(() => this.clear());
  }
  ngOnChanges(): void {
    this.generation++;
    this.clear();
    this.remaining.set(null);
    this.error.set(null);
    this.busy.set(false);
    this.reference = '';
    this.replacementEmail = '';
    this.reviewedRequestId = '';
    this.requestId = '';
    this.requestInfo.set('');
  }
  clear(): void {
    this.codes.set([]);
    this.expiresAt.set('');
    this.card.set(null);
    this.confirmed = false;
  }
  private run<T>(operation: Observable<T>, success: (value: T) => void): void {
    if (this.busy() || !this.userId) return;
    const generation = this.generation;
    this.busy.set(true);
    this.error.set(null);
    operation.pipe(takeUntilDestroyed(this.destroy)).subscribe({
      next: (value) => {
        if (generation !== this.generation) return;
        this.busy.set(false);
        success(value);
      },
      error: (err) => {
        if (generation !== this.generation) return;
        this.busy.set(false);
        this.error.set(recoveryError(err));
      },
    });
  }
  status(): void {
    this.run(this.api.recoveryStatus(this.userId), (r) => this.remaining.set(r.remaining));
  }
  generate(): void {
    if (!this.confirmed || this.busy()) return;
    this.clear();
    this.run(this.api.generateRecoveryCodes(this.userId), (r) => {
      this.codes.set(r.codes);
      this.expiresAt.set(r.expiresAt);
      this.remaining.set(r.codes.length);
    });
  }
  replace(): void {
    if (!this.confirmed || this.busy()) return;
    this.clear();
    this.run(this.api.replaceOwnCard(this.userId), (r) => this.card.set(r));
  }
  request(): void {
    if (this.busy() || !this.reference.trim()) return;
    this.requestInfo.set('');
    this.reviewedRequestId = '';
    this.requestId = '';
    this.run(
      this.api.requestFactorRecovery(
        this.userId,
        this.reference.trim(),
        this.replacementEmail.trim() || null,
      ),
      (r) =>
        this.requestInfo.set(
          `Solicitud ${r.requestId}; caduca ${r.expiresAt}. Otro superadministrador debe aprobarla.`,
        ),
    );
  }
  pending(): void {
    if (this.busy()) return;
    this.reviewedRequestId = '';
    this.requestInfo.set('');
    this.run(this.api.pendingFactorRecovery(this.userId), (r) => {
      this.requestId = r.requestId;
      this.reviewedRequestId = r.requestId;
      this.requestInfo.set(
        `Solicitud ${r.requestId}; solicitante ${r.requesterId}; evidencia ${r.evidenceReference}; destino ${r.replacementEmail || 'tarjeta nueva'}; caduca ${r.expiresAt}. Verifica estos datos antes de aprobar.`,
      );
    });
  }
  approve(): void {
    if (this.busy() || this.reviewedRequestId !== this.requestId || !this.requestId) return;
    const requestId = this.requestId.trim();
    this.reviewedRequestId = '';
    this.requestInfo.set('');
    this.clear();
    this.run(this.api.approveFactorRecovery(this.userId, requestId), (r) => {
      this.card.set(r.card);
      if (r.emailChanged)
        this.requestInfo.set(
          'Factor de correo repuesto sin desactivar MFA; sesiones revocadas y dirección nueva sin verificar.',
        );
      this.reviewedRequestId = '';
      this.requestId = '';
    });
  }
  cardCells(): [string, string][] {
    return Object.entries(this.card()?.cells ?? {});
  }
  closeCard(): void {
    this.clear();
    if (!this.admin) this.auth.sessionRevoked();
  }
}
