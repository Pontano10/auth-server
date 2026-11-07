import {
  Component,
  DestroyRef,
  computed,
  effect,
  inject,
  input,
  output,
  signal,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { forkJoin, of } from 'rxjs';
import { catchError } from 'rxjs/operators';
import { AdminApiService } from '../../services/admin-api.service';
import {
  ReviewItem,
  ReviewTab,
  buildAccountReview,
  pendingCount,
  staleSessionCount,
} from './account-review';

@Component({
  standalone: true,
  selector: 'app-account-review',
  template: `
    <div class="card review">
      <h3>Revisión de seguridad</h3>
      <p class="muted" aria-live="polite">
        @if (pending() === 0) {
          Todo en orden en lo que podemos comprobar.
        } @else {
          {{ pending() }} cosa(s) por revisar.
        }
      </p>
      <ul class="items">
        @for (item of items(); track item.id) {
          <li [class]="'item ' + item.status">
            <span class="mark" aria-hidden="true">{{ mark(item) }}</span>
            <div class="text">
              <strong>{{ item.title }}</strong>
              <span class="muted">{{ item.detail }}</span>
            </div>
            @if (item.action; as a) {
              <button class="btn secondary sm" type="button" (click)="goto.emit(a.tab)">
                {{ a.label }}
              </button>
            }
          </li>
        }
      </ul>
    </div>
  `,
  styles: [
    `
      .items {
        list-style: none;
        margin: 12px 0 0;
        padding: 0;
        display: flex;
        flex-direction: column;
        gap: 10px;
      }
      .item {
        display: flex;
        align-items: center;
        gap: 12px;
        flex-wrap: wrap;
      }
      .text {
        flex: 1;
        min-width: 200px;
        display: flex;
        flex-direction: column;
      }
      .mark {
        width: 1.5rem;
        text-align: center;
        font-weight: 700;
      }
      .ok .mark {
        color: var(--ok);
      }
      .warn .mark {
        color: var(--danger);
      }
    `,
  ],
})
export class AccountReviewComponent {
  private readonly api = inject(AdminApiService);
  private readonly destroyRef = inject(DestroyRef);
  readonly userId = input.required<string>();
  readonly hasEmail = input(false);
  readonly emailVerified = input(false);
  readonly requireMfa = input(false);
  readonly consents = input(0);
  readonly goto = output<ReviewTab>();

  private readonly totp = signal<boolean | null>(null);
  private readonly sessions = signal<{ active: number; stale: number } | null>(null);

  readonly items = computed(() =>
    buildAccountReview({
      hasEmail: this.hasEmail(),
      emailVerified: this.emailVerified(),
      requireMfa: this.requireMfa(),
      totpEnabled: this.totp(),
      activeSessions: this.sessions()?.active ?? null,
      staleSessions: this.sessions()?.stale ?? null,
      consents: this.consents(),
    }),
  );
  readonly pending = computed(() => pendingCount(this.items()));

  constructor() {
    effect(() => {
      const id = this.userId();
      forkJoin({
        totp: this.api.totpStatus(id).pipe(catchError(() => of(null))),
        sessions: this.api.opSessions(id, 0, 100).pipe(catchError(() => of(null))),
      })
        .pipe(takeUntilDestroyed(this.destroyRef))
        .subscribe(({ totp, sessions }) => {
          this.totp.set(totp ? totp.enabled : null);
          if (sessions) {
            const active = sessions.items.filter((s) => s.state === 'ACTIVE');
            this.sessions.set({
              active: active.length,
              stale: staleSessionCount(
                active.filter((s) => !s.current).map((s) => s.lastSeenAt),
                Date.now(),
              ),
            });
          } else {
            this.sessions.set(null);
          }
        });
    });
  }

  mark(item: ReviewItem): string {
    return item.status === 'ok' ? '✓' : item.status === 'warn' ? '!' : 'i';
  }
}
