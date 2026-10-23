import { Injectable, computed, effect, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { AuthService } from '../auth/auth.service';
import { AdminApiService } from '../services/admin-api.service';

@Injectable({ providedIn: 'root' })
export class PermissionsService {
  private readonly auth = inject(AuthService);
  private readonly api = inject(AdminApiService);
  private readonly authoritiesSignal = signal<string[] | null>(null);
  private context = -1;
  private inFlight: Promise<void> | null = null;
  readonly loaded = computed(() => this.authoritiesSignal() !== null);
  readonly authorities = computed(() => this.authoritiesSignal() ?? []);
  readonly isSuperadmin = computed(() => this.authorities().includes('ROLE_GLOBAL_superadmin'));
  readonly isAdmin = computed(() => this.authorities().includes('ROLE_GLOBAL_admin'));

  constructor() {
    effect(() => {
      this.resetFor(this.auth.revision());
      if (this.auth.isAuthenticated()) void this.ensureLoaded();
    });
  }

  private resetFor(context: number): void {
    if (context === this.context) return;
    this.context = context;
    this.authoritiesSignal.set(null);
    this.inFlight = null;
  }

  loadIfNeeded(): void {
    void this.ensureLoaded();
  }

  async ensureLoaded(): Promise<void> {
    this.resetFor(this.auth.revision());
    if (!this.auth.isAuthenticated() || this.loaded()) return;
    if (this.inFlight) return this.inFlight;
    const context = this.context;
    this.inFlight = firstValueFrom(this.api.me())
      .then(
        (me) => {
          if (context === this.context && this.auth.isAuthenticated())
            this.authoritiesSignal.set(me.authorities ?? []);
        },
        () => {
          if (context === this.context && this.auth.isAuthenticated())
            this.authoritiesSignal.set([]);
        },
      )
      .finally(() => {
        if (context === this.context) this.inFlight = null;
      });
    return this.inFlight;
  }
}
