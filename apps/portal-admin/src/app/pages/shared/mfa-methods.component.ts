import { Component, DestroyRef, Input, OnChanges, inject, output, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { AdminApiService } from '../../services/admin-api.service';
import { MFA_LEVEL_LABEL } from './mfa-policy';

type Goto = 'passkeys' | 'email';

interface Method {
  id: string;
  name: string;
  help: string;
  level: number;
  status: string;
  ready: boolean;
  action?: { label: string; run: () => void };
}

/**
 * The person's own second-factor methods at a glance: what each one is, how reliable it is and
 * whether it is ready, with a button that leads to where it is set up. Which ones an application
 * accepts depends on its policy; the stronger the method, the more applications accept it.
 */
@Component({
  standalone: true,
  selector: 'app-mfa-methods',
  template: `
    <section class="card-surface section-box">
      <h3>Verificación en dos pasos</h3>
      <p class="muted small" id="mfa-methods-help">
        Configura uno o varios métodos. Cada aplicación decide cuáles acepta y cuántos pide: los de
        nivel alto valen en todas. Al entrar, podrás elegir entre los que tengas configurados.
      </p>
      <ul class="methods" aria-describedby="mfa-methods-help">
        @for (m of methods(); track m.id) {
          <li class="method">
            <div>
              <strong>{{ m.name }}</strong>
              <span class="badge" [class.ok]="m.level === 3" [class.warn]="m.level === 1"
                >Nivel {{ levelLabel(m.level) }}</span
              >
              <p class="muted small">{{ m.help }}</p>
            </div>
            <div class="row gap">
              <span class="small" [class.muted]="!m.ready">{{ m.status }}</span>
              @if (m.action; as a) {
                <button class="btn secondary sm" type="button" (click)="a.run()">
                  {{ a.label }}
                </button>
              }
            </div>
          </li>
        }
      </ul>
    </section>
  `,
  styles: [
    `
      .methods {
        list-style: none;
        margin: 0;
        padding: 0;
        display: grid;
        gap: 8px;
      }
      .method {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 8px;
        padding: 10px 12px;
        border: 1px solid var(--border);
        border-radius: var(--radius, 8px);
      }
      .method p {
        margin: 2px 0 0;
      }
      .badge {
        margin-left: 8px;
      }
    `,
  ],
})
export class MfaMethodsComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);

  @Input({ required: true }) userId = '';
  @Input() emailVerified = false;
  /** Section of the profile where a method is set up. */
  readonly goto = output<Goto>();

  readonly totp = signal<boolean | null>(null);
  readonly methods = signal<Method[]>([]);

  ngOnChanges(): void {
    this.build();
    if (!this.userId) return;
    this.api
      .totpStatus(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (s) => {
          this.totp.set(!!s.enabled);
          this.build();
        },
        error: () => this.build(),
      });
  }

  levelLabel(level: number): string {
    return (MFA_LEVEL_LABEL[level] ?? String(level)).toLowerCase();
  }

  private build(): void {
    const totp = this.totp();
    this.methods.set([
      {
        id: 'webauthn',
        name: 'Passkey: biometría o llave de seguridad',
        help: 'Tu huella, tu cara o el PIN del dispositivo, o una llave física (FIDO2/U2F). Resiste el phishing.',
        level: 3,
        status: 'Se gestiona en Passkeys',
        ready: true,
        action: { label: 'Configurar', run: () => this.goto.emit('passkeys') },
      },
      {
        id: 'totp',
        name: 'App autenticadora (TOTP)',
        help: 'Un código de 6 dígitos de una app como las de Google, Microsoft o 1Password.',
        level: 2,
        status: totp === null ? 'Comprobando…' : totp ? 'Configurada' : 'Sin configurar',
        ready: !!totp,
        action: {
          label: totp ? 'Ver' : 'Configurar',
          run: () => this.focus('totp-setup'),
        },
      },
      {
        id: 'push',
        name: 'Notificación push',
        help: 'Aprobar el acceso desde el móvil.',
        level: 2,
        status: 'Próximamente',
        ready: false,
      },
      {
        id: 'email',
        name: 'Código por correo',
        help: 'Un código enviado a tu correo. Algunas aplicaciones no lo aceptan.',
        level: 1,
        status: this.emailVerified ? 'Disponible' : 'Verifica tu correo',
        ready: this.emailVerified,
        action: this.emailVerified
          ? undefined
          : { label: 'Verificar correo', run: () => this.goto.emit('email') },
      },
      {
        id: 'card',
        name: 'Tarjeta de coordenadas',
        help: 'Una tarjeta impresa que te entrega un administrador.',
        level: 1,
        status: 'La entrega un administrador',
        ready: false,
      },
      {
        id: 'sms',
        name: 'Código por SMS',
        help: 'Un código enviado al móvil.',
        level: 1,
        status: 'Próximamente',
        ready: false,
      },
    ]);
  }

  private focus(id: string): void {
    const target = document.getElementById(id);
    if (!target) return;
    target.scrollIntoView({ behavior: 'smooth', block: 'start' });
    target.focus({ preventScroll: true });
  }
}
