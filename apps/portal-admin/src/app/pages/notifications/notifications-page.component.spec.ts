import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { NotificationsPageComponent } from './notifications-page.component';

describe('Avisos de cierre de sesión', () => {
  const api = { logoutDeliveries: vi.fn() };
  const data = {
    delivered: 3,
    retrying: 1,
    dead: 0,
    items: [
      {
        id: 'a',
        createdAt: '2026-10-27T10:00:00Z',
        clientId: 'gestion-web',
        appCode: 'GESTION',
        target: 'https://x/bc',
        state: 'RETRYING' as const,
        attempts: 2,
        lastError: 'HTTP_503',
      },
      {
        id: 'b',
        createdAt: '2026-10-27T09:00:00Z',
        clientId: null,
        appCode: null,
        target: null,
        state: 'DELIVERED' as const,
        attempts: 1,
        lastError: null,
      },
    ],
  };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({
      providers: [provideRouter([]), { provide: AdminApiService, useValue: api }],
    });
  });
  afterEach(() => TestBed.resetTestingModule());

  it('muestra los avisos reales y filtra por estado en el servidor', () => {
    api.logoutDeliveries.mockReturnValue(of(data));
    const f = TestBed.createComponent(NotificationsPageComponent);
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('HTTP_503');
    expect(f.nativeElement.textContent).not.toContain('Datos simulados');
    f.componentInstance.setState('DEAD');
    expect(api.logoutDeliveries).toHaveBeenLastCalledWith('DEAD');
    expect(f.componentInstance.stateLabel('DEAD')).toBe('Descartado');
  });

  it('avisa si no se pueden cargar', () => {
    api.logoutDeliveries.mockReturnValue(throwError(() => new Error('x')));
    const f = TestBed.createComponent(NotificationsPageComponent);
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('No se pudieron cargar');
  });
});
