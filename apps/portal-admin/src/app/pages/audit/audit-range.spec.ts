import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { UserNamesService } from '../../services/user-names.service';
import { AuditPageComponent, resolveRange } from './audit-page.component';

describe('Rango de fechas de la auditoría', () => {
  const now = new Date('2026-10-28T12:00:00Z');

  it('resuelve rangos relativos en cada unidad', () => {
    const r = (unit: 'minutes' | 'hours' | 'days' | 'weeks') =>
      resolveRange('relative', 2, unit, '', '', now) as { from: string; to: string };
    expect(r('minutes').from).toBe('2026-10-28T11:58:00.000Z');
    expect(r('hours').from).toBe('2026-10-28T10:00:00.000Z');
    expect(r('days').from).toBe('2026-10-26T12:00:00.000Z');
    expect(r('weeks').from).toBe('2026-10-14T12:00:00.000Z');
    expect(r('days').to).toBe(now.toISOString());
  });

  it('rechaza cantidades inválidas y fechas absolutas incompletas o al revés', () => {
    expect(resolveRange('relative', 0, 'days', '', '', now)).toHaveProperty('error');
    expect(resolveRange('relative', NaN, 'days', '', '', now)).toHaveProperty('error');
    expect(resolveRange('absolute', 1, 'days', '', '2026-10-28T10:00', now)).toHaveProperty(
      'error',
    );
    expect(
      resolveRange('absolute', 1, 'days', '2026-10-28T10:00', '2026-10-27T10:00', now),
    ).toHaveProperty('error');
    const ok = resolveRange('absolute', 1, 'days', '2026-10-27T10:00', '2026-10-28T10:00', now);
    expect(ok).toHaveProperty('from');
  });

  describe('página', () => {
    const api = { audit: vi.fn() };
    beforeEach(() => {
      vi.resetAllMocks();
      api.audit.mockReturnValue(of([]));
      TestBed.configureTestingModule({
        providers: [
          { provide: AdminApiService, useValue: api },
          { provide: UserNamesService, useValue: { name: () => null, ensure: () => {} } },
        ],
      });
    });
    afterEach(() => TestBed.resetTestingModule());

    it('no consulta al entrar y busca al pulsar Buscar', () => {
      const f = TestBed.createComponent(AuditPageComponent);
      f.detectChanges();
      expect(api.audit).not.toHaveBeenCalled();
      expect(f.nativeElement.textContent).toContain('pulsa «Buscar»');
      f.componentInstance.load();
      expect(api.audit).toHaveBeenCalledTimes(1);
      f.detectChanges();
      expect(f.nativeElement.textContent).toContain('No hay registros en este rango');
    });

    it('no consulta si el rango absoluto es inválido', () => {
      const f = TestBed.createComponent(AuditPageComponent);
      f.componentInstance.mode.set('absolute');
      f.componentInstance.load();
      expect(api.audit).not.toHaveBeenCalled();
      expect(f.componentInstance.error()).toContain('fecha');
    });
  });
});
