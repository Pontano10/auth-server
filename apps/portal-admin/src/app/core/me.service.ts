import { Injectable, Injector, computed, inject, signal } from '@angular/core';
import { AuthService } from '../auth/auth.service';
import { AdminApiService, PersonalData } from '../services/admin-api.service';
import { TimeZoneService } from './time-zone.service';

/** «Ana López» → «AL»; one letter for a single word; «?» when there is nothing to show. */
export function initialsOf(name: string | null | undefined): string {
  const words = (name ?? '')
    .trim()
    .split(/[\s._@-]+/)
    .filter(Boolean);
  const letters = words.slice(0, 2).map((word) => [...word][0]!.toLocaleUpperCase('es'));
  return letters.join('') || '?';
}

function validZone(zone: string | null | undefined): string | null {
  if (!zone) return null;
  try {
    new Intl.DateTimeFormat('es-ES', { timeZone: zone });
    return zone;
  } catch {
    return null;
  }
}

/**
 * The signed-in person's own data used across the portal: name and photo for the top bar, and
 * the time zone every date is shown in (the browser's when they have not chosen one).
 */
@Injectable({ providedIn: 'root' })
export class MeService {
  // Resolved on first use: components that only report a change must not need the whole session.
  private readonly injector = inject(Injector);
  private get auth(): AuthService {
    return this.injector.get(AuthService);
  }
  private get api(): AdminApiService {
    return this.injector.get(AdminApiService);
  }
  private readonly zones = inject(TimeZoneService);
  private loadedFor: string | null = null;
  readonly data = signal<PersonalData | null>(null);
  readonly photo = signal<string | null>(null);
  readonly displayName = computed(
    () => this.data()?.displayName?.trim() || this.auth.username() || 'Usuario',
  );
  readonly initials = computed(() => initialsOf(this.displayName()));
  readonly timeZone = computed(() => validZone(this.data()?.timeZone));

  /** Reads the person's data once per signed-in account. */
  load(): void {
    const userId = this.auth.userId();
    if (!userId || this.loadedFor === userId) return;
    this.loadedFor = userId;
    this.api.personalData(userId).subscribe({
      next: (data) => this.updated(userId, data),
      error: () => (this.loadedFor = null),
    });
  }

  /** Keeps the top bar and the dates in step after the person edits their own data. */
  updated(userId: string, data: PersonalData, photo?: string | null): void {
    if (!this.loadedFor || userId !== this.loadedFor) return;
    this.data.set(data);
    this.zones.zone.set(validZone(data.timeZone));
    if (!data.hasPhoto) {
      this.photo.set(null);
      return;
    }
    if (photo !== undefined) {
      this.photo.set(photo);
      return;
    }
    this.api.photo(userId).subscribe({
      next: (p) => this.photo.set(`data:${p.contentType};base64,${p.data}`),
      error: () => this.photo.set(null),
    });
  }
}
