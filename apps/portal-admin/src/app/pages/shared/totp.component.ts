import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { Observable } from 'rxjs';
import qrcode from 'qrcode-generator';
import { AdminApiService, TotpEnrollment, TotpStatus } from '../../services/admin-api.service';
import { AuthService } from '../../auth/auth.service';
import { recoveryError } from '../../utils/humanize-error';

/** Draws the otpauth URI as one SVG path, so no markup from a string is ever injected. */
export function qrPath(uri: string): { size: number; path: string } {
  const qr = qrcode(0, 'M');
  qr.addData(uri);
  qr.make();
  const count = qr.getModuleCount();
  let path = '';
  for (let r = 0; r < count; r++)
    for (let c = 0; c < count; c++) if (qr.isDark(r, c)) path += `M${c} ${r}h1v1h-1z`;
  return { size: count, path };
}

@Component({
  standalone: true,
  selector: 'app-totp',
  imports: [FormsModule],
  template: `<section class="totp" [attr.aria-busy]="busy()">
    <h3>App autenticadora (TOTP)</h3>
    @if (error()) {
      <p role="alert">{{ error() }}</p>
    }
    @if (status()?.enabled) {
      <p role="status">
        Tu segundo factor es una app autenticadora. Para quitarla necesitas haber entrado hace menos
        de cinco minutos con ese segundo factor.
      </p>
      <button type="button" (click)="auth.login(true)" [disabled]="busy()">
        Volver a autenticarme con MFA
      </button>
      <button type="button" class="danger" (click)="disable()" [disabled]="busy()">
        Quitar la app autenticadora
      </button>
    } @else if (enrollment(); as e) {
      <p>
        Escanea el código con Google Authenticator, Aegis, 1Password o similar. Si no puedes
        escanearlo, escribe la clave a mano.
      </p>
      @if (qr(); as q) {
        <svg
          class="qr"
          role="img"
          aria-label="Código QR para añadir la cuenta a la app autenticadora"
          [attr.viewBox]="'-2 -2 ' + (q.size + 4) + ' ' + (q.size + 4)"
        >
          <rect x="-2" y="-2" [attr.width]="q.size + 4" [attr.height]="q.size + 4" fill="#fff" />
          <path [attr.d]="q.path" fill="#000" />
        </svg>
      }
      <p class="secret">
        Clave: <code>{{ e.secret }}</code>
      </p>
      <label
        >Código de 6 dígitos que muestra la app
        <input
          [(ngModel)]="code"
          name="totpCode"
          inputmode="numeric"
          autocomplete="one-time-code"
          maxlength="6"
      /></label>
      <button type="button" (click)="confirm()" [disabled]="busy() || code.trim().length !== 6">
        Activar
      </button>
      <button type="button" (click)="cancel()" [disabled]="busy()">Cancelar</button>
    } @else {
      <p>
        Genera un código de 6 dígitos en tu móvil cada vez que inicies sesión. Requiere haber
        iniciado sesión con contraseña hace menos de cinco minutos.
      </p>
      <button type="button" (click)="auth.login(true)" [disabled]="busy()">
        Volver a autenticarme
      </button>
      <button type="button" (click)="enroll()" [disabled]="busy()">Configurar app</button>
    }
  </section>`,
  styles: [
    `
      .totp {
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
      .qr {
        width: 12rem;
        max-width: 100%;
        height: auto;
        background: #fff;
      }
      .secret {
        overflow-wrap: anywhere;
      }
    `,
  ],
})
export class TotpComponent implements OnChanges {
  @Input() userId = '';
  readonly auth = inject(AuthService);
  private readonly api = inject(AdminApiService);
  private readonly destroy = inject(DestroyRef);
  readonly status = signal<TotpStatus | null>(null);
  readonly enrollment = signal<TotpEnrollment | null>(null);
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly qr = computed(() => {
    const e = this.enrollment();
    return e ? qrPath(e.uri) : null;
  });
  code = '';
  private generation = 0;

  constructor() {
    this.destroy.onDestroy(() => this.enrollment.set(null));
  }

  ngOnChanges(): void {
    this.generation++;
    this.enrollment.set(null);
    this.code = '';
    this.error.set(null);
    this.busy.set(false);
    this.status.set(null);
    this.run(this.api.totpStatus(this.userId), (s) => this.status.set(s));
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

  enroll(): void {
    this.run(this.api.totpEnroll(this.userId), (e) => this.enrollment.set(e));
  }

  confirm(): void {
    const code = this.code.trim();
    if (code.length !== 6) return;
    this.run(this.api.totpConfirm(this.userId, code), (s) => {
      this.status.set(s);
      this.enrollment.set(null);
      this.code = '';
    });
  }

  cancel(): void {
    this.enrollment.set(null);
    this.code = '';
  }

  disable(): void {
    this.run(this.api.totpDisable(this.userId), (s) => this.status.set(s));
  }
}
