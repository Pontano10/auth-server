import { Component, DestroyRef, effect, inject, input, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { AdminApiService, AppBranding } from '../../../services/admin-api.service';
import { humanizeError } from '../../../utils/humanize-error';

export const MAX_LOGO_BYTES = 64 * 1024;
const COLOR = /^#[0-9a-fA-F]{6}$/;

/** Client-side check; the server repeats it and is the one that decides. */
export function brandingProblem(b: AppBranding): string | null {
  if (b.color && !COLOR.test(b.color)) return 'El color debe tener el formato #rrggbb.';
  if ((b.title ?? '').length > 80) return 'El título admite hasta 80 caracteres.';
  if ((b.message ?? '').length > 280) return 'El mensaje admite hasta 280 caracteres.';
  if (b.lang && b.lang !== 'es' && b.lang !== 'en') return 'El idioma debe ser es o en.';
  return null;
}

@Component({
  standalone: true,
  selector: 'app-detail-branding',
  imports: [FormsModule],
  template: `
    <section class="stack">
      <div class="card-surface section-box">
        <h3>Marca en el inicio de sesión</h3>
        <p class="muted">
          Título, color, logo y mensaje que verán los usuarios al entrar desde los clientes de esta
          aplicación. Todo es opcional: lo que dejes vacío usa el aspecto por defecto. El logo
          admite PNG, JPEG o WebP de hasta 64 KB (no SVG).
        </p>
        @if (error()) {
          <p role="alert" class="muted">{{ error() }}</p>
        }
        @if (saved()) {
          <p role="status" class="muted">Guardado.</p>
        }
        <form class="form" (ngSubmit)="save()">
          <label class="field"
            ><span>Título</span>
            <input class="input" name="title" [(ngModel)]="title" maxlength="80"
          /></label>
          <label class="field"
            ><span>Color (#rrggbb)</span>
            <input
              class="input"
              name="color"
              [(ngModel)]="color"
              maxlength="7"
              placeholder="#1d4f91"
          /></label>
          <label class="field"
            ><span>Mensaje bajo el título</span>
            <textarea class="input" name="message" [(ngModel)]="message" maxlength="280"></textarea>
          </label>
          <label class="field"
            ><span>Idioma por defecto de las pantallas</span>
            <select class="input" name="lang" [(ngModel)]="lang">
              <option value="">Automático (idioma del navegador)</option>
              <option value="es">Español</option>
              <option value="en">English</option>
            </select>
          </label>
          <label class="field"
            ><span>Logo</span>
            <input
              class="input"
              name="logo"
              type="file"
              accept="image/png,image/jpeg,image/webp"
              (change)="pickLogo($event)"
          /></label>
          @if (logo) {
            <p><img [src]="logo" alt="Vista previa del logo" class="logo-preview" /></p>
            <button class="btn secondary" type="button" (click)="logo = ''">Quitar logo</button>
          }
          <div class="preview" [style.border-color]="validColor() ? color : null">
            <strong>{{ title || 'Título por defecto' }}</strong>
            @if (message) {
              <p>{{ message }}</p>
            }
          </div>
          <div>
            <button class="btn primary" type="submit" [disabled]="busy()">Guardar marca</button>
          </div>
        </form>
      </div>
    </section>
  `,
  styles: [
    `
      .logo-preview {
        max-height: 64px;
        max-width: 240px;
      }
      .preview {
        border: 2px solid var(--border);
        border-radius: var(--radius);
        padding: 12px;
      }
    `,
  ],
})
export class AppDetailBrandingComponent {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);
  readonly appCode = input.required<string>();
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly saved = signal(false);
  title = '';
  color = '';
  message = '';
  logo = '';
  lang = '';

  constructor() {
    effect(() => {
      const code = this.appCode();
      this.api
        .appBranding(code)
        .pipe(takeUntilDestroyed(this.destroyRef))
        .subscribe({
          next: (b) => this.apply(b),
          error: (err) => this.error.set(humanizeError(err)),
        });
    });
  }

  validColor(): boolean {
    return COLOR.test(this.color);
  }

  private apply(b: AppBranding): void {
    this.title = b.title ?? '';
    this.color = b.color ?? '';
    this.message = b.message ?? '';
    this.logo = b.logo ?? '';
    this.lang = b.lang ?? '';
  }

  pickLogo(event: Event): void {
    const file = (event.target as HTMLInputElement).files?.[0];
    if (!file) return;
    if (file.size > MAX_LOGO_BYTES) {
      this.error.set('El logo supera los 64 KB.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      this.error.set(null);
      this.logo = String(reader.result);
    };
    reader.readAsDataURL(file);
  }

  save(): void {
    const body: AppBranding = {
      title: this.title,
      color: this.color,
      message: this.message,
      logo: this.logo,
      lang: this.lang,
    };
    const problem = brandingProblem(body);
    if (problem) {
      this.error.set(problem);
      return;
    }
    this.busy.set(true);
    this.error.set(null);
    this.saved.set(false);
    this.api
      .saveAppBranding(this.appCode(), body)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (b) => {
          this.apply(b);
          this.busy.set(false);
          this.saved.set(true);
        },
        error: (err) => {
          this.error.set(humanizeError(err));
          this.busy.set(false);
        },
      });
  }
}
