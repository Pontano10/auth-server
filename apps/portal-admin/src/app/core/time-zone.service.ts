import { Injectable, signal } from '@angular/core';

/** Time zone the signed-in person chose (null: the browser's); dates in the portal use it. */
@Injectable({ providedIn: 'root' })
export class TimeZoneService {
  readonly zone = signal<string | null>(null);
}
