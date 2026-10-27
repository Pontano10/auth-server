import { Injectable, inject, signal } from '@angular/core';
import { AdminApiService } from './admin-api.service';

const BATCH = 100;

/**
 * Turns user ids into usernames for tables, so people see who an action concerns. Ids are asked
 * for in batches (one request per tick, not one per row) and each id is resolved only once;
 * unknown ids stay as they are.
 */
@Injectable({ providedIn: 'root' })
export class UserNamesService {
  private readonly api = inject(AdminApiService);
  private readonly known = signal<Record<string, string>>({});
  private readonly requested = new Set<string>();
  private pending: string[] = [];
  private scheduled = false;

  /** The username if already resolved, otherwise undefined. Reactive: reads a signal. */
  name(id: string): string | undefined {
    return this.known()[id];
  }

  ensure(id: string): void {
    if (this.requested.has(id)) return;
    this.requested.add(id);
    this.pending.push(id);
    if (this.scheduled) return;
    this.scheduled = true;
    queueMicrotask(() => this.flush());
  }

  private flush(): void {
    this.scheduled = false;
    const ids = this.pending;
    this.pending = [];
    for (let i = 0; i < ids.length; i += BATCH) {
      this.api.userNames(ids.slice(i, i + BATCH)).subscribe({
        next: (names) => this.known.update((k) => ({ ...k, ...names })),
        error: () => undefined,
      });
    }
  }
}
