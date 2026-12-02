import { Component, DestroyRef, Input, OnChanges, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import {
  AdminApiService,
  PersonalData,
  PersonalDataUpdate,
} from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { MeService } from '../../core/me.service';
import { AppDatePipe } from '../../core/app-date.pipe';

const PHOTO_SIDE = 256;
/** The API proxy carries 64 KiB of text, so the picture is shrunk until it fits. */
const PHOTO_MAX_BYTES = 40 * 1024;

const LOCALES = [
  { id: 'es', label: 'Español' },
  { id: 'ca', label: 'Català' },
  { id: 'gl', label: 'Galego' },
  { id: 'eu', label: 'Euskara' },
  { id: 'en', label: 'English' },
];

function zones(): string[] {
  const intl = Intl as unknown as { supportedValuesOf?: (key: string) => string[] };
  return intl.supportedValuesOf?.('timeZone') ?? ['Europe/Madrid', 'Atlantic/Canary', 'UTC'];
}

/** Draws the picture on a square canvas and lowers the quality until it is small enough. */
export async function shrinkPhoto(file: Blob): Promise<string> {
  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement('canvas');
  canvas.width = PHOTO_SIDE;
  canvas.height = PHOTO_SIDE;
  const context = canvas.getContext('2d');
  if (!context) throw new Error('canvas');
  const side = Math.min(bitmap.width, bitmap.height);
  context.drawImage(
    bitmap,
    (bitmap.width - side) / 2,
    (bitmap.height - side) / 2,
    side,
    side,
    0,
    0,
    PHOTO_SIDE,
    PHOTO_SIDE,
  );
  bitmap.close();
  for (const quality of [0.9, 0.8, 0.7, 0.6, 0.5, 0.4]) {
    const blob = await new Promise<Blob | null>((resolve) =>
      canvas.toBlob(resolve, 'image/jpeg', quality),
    );
    if (blob && blob.size <= PHOTO_MAX_BYTES) {
      const bytes = new Uint8Array(await blob.arrayBuffer());
      let binary = '';
      for (const byte of bytes) binary += String.fromCharCode(byte);
      return btoa(binary);
    }
  }
  throw new Error('too-large');
}

/**
 * Optional personal data and photo. The owner and a superadmin edit both (name, job title, phone,
 * language, time zone and photo). Nothing is required, and every field
 * can be cleared.
 */
@Component({
  standalone: true,
  selector: 'app-personal-data',
  imports: [FormsModule, AppDatePipe],
  template: `
    <div class="photo-row">
      <div class="avatar" aria-hidden="true">
        @if (photo(); as src) {
          <img [src]="src" alt="" />
        } @else {
          <span>{{ initial }}</span>
        }
      </div>
      @if (editable && photoEditable) {
        <div class="photo-actions">
          <label class="btn secondary">
            Subir foto
            <input
              class="sr-only"
              type="file"
              accept="image/png,image/jpeg,image/webp"
              (change)="choosePhoto($event)"
              [disabled]="busy()"
            />
          </label>
          @if (data()?.hasPhoto) {
            <button class="btn secondary" type="button" (click)="removePhoto()" [disabled]="busy()">
              Quitar foto
            </button>
          }
          <p class="muted small">
            Se recorta y reduce en tu navegador. Solo la ven tú y los superadministradores.
          </p>
        </div>
      }
    </div>

    @if (message()) {
      <p class="muted" role="status">{{ message() }}</p>
    }
    @if (error()) {
      <p class="muted" role="alert">{{ error() }}</p>
    }

    @if (editable) {
      <form class="form" (ngSubmit)="save()">
        <div class="grid-two">
          <label class="field">
            <span>Nombre para mostrar</span>
            <input
              class="input"
              name="displayName"
              maxlength="100"
              [(ngModel)]="model.displayName"
            />
          </label>
          <label class="field">
            <span>Cargo o puesto</span>
            <input class="input" name="jobTitle" maxlength="100" [(ngModel)]="model.jobTitle" />
          </label>
          <label class="field">
            <span>Teléfono</span>
            <input
              class="input"
              name="phone"
              type="tel"
              maxlength="32"
              placeholder="+34 600 000 000"
              [(ngModel)]="model.phone"
            />
          </label>
          <label class="field">
            <span>Idioma</span>
            <select class="select" name="locale" [(ngModel)]="model.locale">
              <option [ngValue]="null">Sin indicar</option>
              @for (l of locales; track l.id) {
                <option [value]="l.id">{{ l.label }}</option>
              }
            </select>
          </label>
          <label class="field">
            <span>Zona horaria</span>
            <select class="select" name="timeZone" [(ngModel)]="model.timeZone">
              <option [ngValue]="null">Sin indicar</option>
              @for (z of zoneList; track z) {
                <option [value]="z">{{ z }}</option>
              }
            </select>
          </label>
        </div>
        <p class="muted small">
          Todo es opcional. Lo usan los administradores para saber con quién hablan y las
          aplicaciones que tú autorices; puedes borrarlo cuando quieras dejando el campo vacío.
        </p>
        <div>
          <button class="btn primary" type="submit" [disabled]="busy()">Guardar</button>
        </div>
      </form>
    } @else {
      <dl class="facts">
        <dt>Nombre</dt>
        <dd>{{ data()?.displayName || '—' }}</dd>
        <dt>Cargo</dt>
        <dd>{{ data()?.jobTitle || '—' }}</dd>
        <dt>Teléfono</dt>
        <dd>{{ data()?.phone || '—' }}</dd>
        <dt>Idioma</dt>
        <dd>{{ data()?.locale || '—' }}</dd>
        <dt>Zona horaria</dt>
        <dd>{{ data()?.timeZone || '—' }}</dd>
        @if (data()?.updatedAt) {
          <dt>Actualizado</dt>
          <dd>{{ data()?.updatedAt | appDate: 'dd/MM/yyyy HH:mm' }}</dd>
        }
      </dl>
    }
  `,
  styles: [
    `
      :host {
        display: flex;
        flex-direction: column;
        gap: 12px;
      }
      .photo-row {
        display: flex;
        gap: 16px;
        align-items: center;
        flex-wrap: wrap;
      }
      .avatar {
        width: 72px;
        height: 72px;
        border-radius: 50%;
        overflow: hidden;
        background: var(--accent-soft);
        color: var(--accent);
        display: grid;
        place-items: center;
        font-weight: 700;
        font-size: 1.8rem;
      }
      .avatar img {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }
      .photo-actions {
        display: flex;
        gap: 8px;
        flex-wrap: wrap;
        align-items: center;
      }
      .photo-actions .muted {
        flex-basis: 100%;
        margin: 0;
      }
      .form {
        display: flex;
        flex-direction: column;
        gap: 12px;
      }
      .field {
        display: flex;
        flex-direction: column;
        gap: 4px;
      }
      .facts {
        display: grid;
        grid-template-columns: max-content 1fr;
        gap: 6px 16px;
        margin: 0;
      }
      .facts dt {
        color: var(--muted);
      }
      .facts dd {
        margin: 0;
      }
      .small {
        font-size: 0.85rem;
        margin: 0;
      }
      .sr-only {
        position: absolute;
        width: 1px;
        height: 1px;
        overflow: hidden;
        clip: rect(0 0 0 0);
      }
    `,
  ],
})
export class PersonalDataComponent implements OnChanges {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);

  @Input({ required: true }) userId = '';
  @Input() editable = false;
  /** The photo stays the person's own choice: an administrator edits the data, not the picture. */
  @Input() photoEditable = true;
  @Input() initial = '?';

  readonly locales = LOCALES;
  readonly zoneList = zones();
  readonly data = signal<PersonalData | null>(null);
  readonly photo = signal<string | null>(null);
  readonly busy = signal(false);
  readonly message = signal<string | null>(null);
  readonly error = signal<string | null>(null);
  model: PersonalDataUpdate = {
    displayName: null,
    phone: null,
    jobTitle: null,
    locale: null,
    timeZone: null,
  };

  ngOnChanges(): void {
    if (!this.userId) return;
    this.api
      .personalData(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (data) => this.show(data),
        error: (err) => this.error.set(humanizeError(err)),
      });
  }

  save(): void {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set(null);
    this.message.set(null);
    this.api
      .updatePersonalData(this.userId, this.model)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (data) => {
          this.show(data);
          this.message.set('Datos guardados.');
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.explain(err));
          this.busy.set(false);
        },
      });
  }

  async choosePhoto(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file || this.busy()) return;
    this.error.set(null);
    this.message.set(null);
    let base64: string;
    try {
      base64 = await shrinkPhoto(file);
    } catch {
      this.error.set('No se pudo preparar la imagen. Prueba con otra foto.');
      return;
    }
    this.busy.set(true);
    this.api
      .setPhoto(this.userId, base64)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (data) => {
          this.show(data);
          this.message.set('Foto actualizada.');
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.explain(err));
          this.busy.set(false);
        },
      });
  }

  removePhoto(): void {
    if (this.busy()) return;
    this.busy.set(true);
    this.api
      .deletePhoto(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (data) => {
          this.show(data);
          this.message.set('Foto eliminada.');
          this.busy.set(false);
        },
        error: (err) => {
          this.error.set(this.explain(err));
          this.busy.set(false);
        },
      });
  }

  private show(data: PersonalData): void {
    this.data.set(data);
    if (!data.hasPhoto) this.me?.updated(this.userId, data, null);
    this.model = {
      displayName: data.displayName,
      phone: data.phone,
      jobTitle: data.jobTitle,
      locale: data.locale,
      timeZone: data.timeZone,
    };
    if (!data.hasPhoto) {
      this.photo.set(null);
      return;
    }
    this.api
      .photo(this.userId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (p) => {
          this.photo.set(`data:${p.contentType};base64,${p.data}`);
          this.me?.updated(this.userId, data, this.photo());
        },
        error: () => this.photo.set(null),
      });
  }

  private readonly me = inject(MeService, { optional: true });

  private explain(err: unknown): string {
    const status = (err as { status?: number })?.status;
    if (status === 400) return 'Revisa los datos: alguno no tiene un formato válido.';
    if (status === 413) return 'La foto es demasiado grande.';
    if (status === 415) return 'Usa una imagen PNG, JPEG o WebP.';
    if (status === 422)
      return 'No se puede usar esa imagen: está dañada o tiene demasiados píxeles. Prueba con otra foto.';
    return humanizeError(err);
  }
}
