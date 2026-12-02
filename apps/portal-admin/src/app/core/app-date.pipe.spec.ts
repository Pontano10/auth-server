import { TestBed } from '@angular/core/testing';
import { AppDatePipe, formatInZone } from './app-date.pipe';
import { initialsOf } from './me.service';
import { TimeZoneService } from './time-zone.service';

describe('Fechas en la zona horaria de la persona', () => {
  const at = '2026-07-01T22:30:05Z';

  it('aplica la zona elegida y el patrón', () => {
    expect(formatInZone(at, 'dd/MM/yyyy HH:mm', 'Europe/Madrid')).toBe('02/07/2026 00:30');
    expect(formatInZone(at, 'yyyy-MM-dd HH:mm:ss', 'America/New_York')).toBe('2026-07-01 18:30:05');
    expect(formatInZone(at, 'dd/MM HH:mm', 'UTC')).toBe('01/07 22:30');
    expect(formatInZone(null, 'dd/MM/yyyy')).toBeNull();
    expect(formatInZone('no es una fecha', 'dd/MM/yyyy')).toBeNull();
  });

  it('el filtro cambia en cuanto la persona cambia de zona', () => {
    const pipe = TestBed.runInInjectionContext(() => new AppDatePipe());
    const zones = TestBed.inject(TimeZoneService);
    zones.zone.set('Europe/Madrid');
    expect(pipe.transform(at, 'HH:mm')).toBe('00:30');
    zones.zone.set('Asia/Tokyo');
    expect(pipe.transform(at, 'HH:mm')).toBe('07:30');
  });

  it('las iniciales salen de las primeras palabras del nombre', () => {
    expect(initialsOf('ana  lópez garcía')).toBe('AL');
    expect(initialsOf('juan')).toBe('J');
    expect(initialsOf('juan.perez@example.test')).toBe('JP');
    expect(initialsOf('  ')).toBe('?');
    expect(initialsOf(null)).toBe('?');
  });
});
