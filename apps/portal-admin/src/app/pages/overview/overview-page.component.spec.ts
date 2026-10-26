import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import {
  ActivityResponse,
  ActivityTotals,
  AdminApiService,
} from '../../services/admin-api.service';
import { OverviewPageComponent } from './overview-page.component';

const totals = (over: Partial<ActivityTotals> = {}): ActivityTotals => ({
  loginsOk: 10,
  activeUsers: 4,
  passwordFailures: 3,
  mfaFailures: 0,
  lockouts: 1,
  tokensIssued: 20,
  refreshReuse: 0,
  ...over,
});

const response = (over: Partial<ActivityResponse> = {}): ActivityResponse => ({
  from: '2026-10-25T10:00:00Z',
  to: '2026-10-26T10:00:00Z',
  bucket: 'hour',
  current: totals(),
  previous: totals({ loginsOk: 6, passwordFailures: 5, lockouts: 1 }),
  openSessions: 2,
  series: [
    { start: '2026-10-25T10:00:00Z', loginsOk: 4, failures: 1 },
    { start: '2026-10-25T11:00:00Z', loginsOk: 6, failures: 2 },
  ],
  attention: [{ code: 'OUTBOX_DEAD', severity: 'danger', count: 3, link: '/app/notifications' }],
  ...over,
});

function create(api: Partial<AdminApiService>) {
  TestBed.configureTestingModule({
    providers: [provideRouter([]), { provide: AdminApiService, useValue: api }],
  });
  const fixture = TestBed.createComponent(OverviewPageComponent);
  fixture.detectChanges();
  return fixture;
}

describe('Resumen con datos reales', () => {
  it('muestra indicadores, comparación y atención sin avisos de simulación', () => {
    const activity = vi.fn(() => of(response()));
    const fixture = create({ activity, audit: vi.fn(() => of([])) } as never);
    const el = fixture.nativeElement as HTMLElement;
    expect(activity).toHaveBeenCalledWith('24h');
    expect(el.textContent).toContain('+4 frente al periodo anterior (6)');
    expect(el.textContent).toContain('eventos de la cola sin entregar');
    expect(el.textContent).not.toContain('simulad');
    const c = fixture.componentInstance;
    expect(c.summary()).toBe('10 inicios correctos y 3 fallidos en 2 horas');
    expect(c.maxBucket()).toBe(6);
    expect(c.delta({ label: 'x', value: 2, previous: 5, badWhenUp: true })).toMatchObject({
      good: true,
      bad: false,
    });
    expect(c.delta({ label: 'x', value: 5, previous: 5, badWhenUp: true })?.text).toContain(
      'Igual',
    );
    expect(c.delta({ label: 'x', value: 5, previous: null, badWhenUp: true })).toBeNull();
    fixture.destroy();
  });

  it('cambia de periodo y vuelve a leer; informa de los errores', () => {
    const activity = vi.fn((r: string) =>
      r === '30d'
        ? throwError(() => new Error('x'))
        : of(response({ bucket: 'day', attention: [] })),
    );
    const fixture = create({
      activity,
      audit: vi.fn(() => throwError(() => new Error('x'))),
    } as never);
    const c = fixture.componentInstance;
    expect(c.auditError()).toBe(true);
    c.select('7d');
    c.select('7d');
    expect(activity).toHaveBeenCalledTimes(2);
    expect(c.summary()).toContain('días');
    c.select('30d');
    fixture.detectChanges();
    expect(c.error()).toBe(true);
    expect(c.data()).toBeNull();
    expect(c.kpis()).toEqual([]);
    expect(c.summary()).toBe('');
    fixture.destroy();
  });
});
