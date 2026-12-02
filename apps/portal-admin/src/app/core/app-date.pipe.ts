import { Pipe, PipeTransform, inject } from '@angular/core';
import { TimeZoneService } from './time-zone.service';

type Parts = Record<'dd' | 'MM' | 'yyyy' | 'HH' | 'mm' | 'ss', string>;
const TOKENS = /yyyy|dd|MM|HH|mm|ss/g;
const formatters = new Map<string, Intl.DateTimeFormat>();

function formatter(timeZone: string | undefined): Intl.DateTimeFormat {
  const key = timeZone ?? '';
  let found = formatters.get(key);
  if (!found) {
    found = new Intl.DateTimeFormat('es-ES', {
      timeZone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    });
    formatters.set(key, found);
  }
  return found;
}

/**
 * Formats a date with a fixed pattern (`dd/MM/yyyy HH:mm`, `yyyy-MM-dd`...) in the time zone the
 * person chose in their data, or the browser's when they have none.
 */
export function formatInZone(
  value: string | number | Date | null | undefined,
  pattern: string,
  timeZone?: string | null,
): string | null {
  if (value === null || value === undefined || value === '') return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  const parts = {} as Parts;
  for (const part of formatter(timeZone ?? undefined).formatToParts(date)) {
    if (part.type === 'day') parts.dd = part.value;
    else if (part.type === 'month') parts.MM = part.value;
    else if (part.type === 'year') parts.yyyy = part.value;
    else if (part.type === 'hour') parts.HH = part.value;
    else if (part.type === 'minute') parts.mm = part.value;
    else if (part.type === 'second') parts.ss = part.value;
  }
  return pattern.replace(TOKENS, (token) => parts[token as keyof Parts]);
}

/** `{{ value | appDate: 'dd/MM/yyyy HH:mm' }}` in the person's time zone. */
@Pipe({ name: 'appDate', standalone: true, pure: false })
export class AppDatePipe implements PipeTransform {
  private readonly zones = inject(TimeZoneService);
  private last: {
    value: unknown;
    pattern: string;
    zone: string | null;
    text: string | null;
  } | null = null;

  transform(
    value: string | number | Date | null | undefined,
    pattern = 'dd/MM/yyyy HH:mm',
  ): string | null {
    const zone = this.zones.zone();
    const last = this.last;
    if (last && last.value === value && last.pattern === pattern && last.zone === zone)
      return last.text;
    const text = formatInZone(value, pattern, zone);
    this.last = { value, pattern, zone, text };
    return text;
  }
}
