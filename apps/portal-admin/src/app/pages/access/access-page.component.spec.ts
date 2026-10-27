import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter } from '@angular/router';
import { BehaviorSubject, of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { AccessPageComponent, reasonLabel, toAccessTab } from './access-page.component';

const locks = {
  blockedUsers: [{ userId: 'u-1', username: 'ana', email: 'ana@example.test' }],
  appLocks: [
    {
      userId: 'u-2',
      username: 'luis',
      appCode: 'APP',
      kind: 'PASSWORD',
      until: '2026-10-27T12:00:00Z',
      attempts: 5,
    },
  ],
};
const failed = {
  from: '2026-10-26T10:00:00Z',
  to: '2026-10-27T10:00:00Z',
  total: 30,
  page: 0,
  size: 25,
  byReason: [
    { reason: 'BAD_PASSWORD', count: 28 },
    { reason: 'ODD', count: 2 },
  ],
  items: [
    {
      at: '2026-10-27T09:00:00Z',
      userId: 'u-2',
      username: 'luis',
      clientId: 'c1',
      kind: 'PASSWORD',
      reason: 'BAD_PASSWORD',
    },
    {
      at: '2026-10-27T08:00:00Z',
      userId: null,
      username: null,
      clientId: null,
      kind: 'MFA',
      reason: null,
    },
  ],
};

function create(tab: string | null, api: Record<string, unknown>) {
  const params = convertToParamMap(tab ? { tab } : {});
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      { provide: AdminApiService, useValue: api },
      {
        provide: ActivatedRoute,
        useValue: {
          queryParamMap: new BehaviorSubject(params),
          snapshot: { queryParamMap: params },
        },
      },
    ],
  });
  const fixture = TestBed.createComponent(AccessPageComponent);
  fixture.detectChanges();
  return fixture;
}

describe('Accesos y bloqueos', () => {
  it('lista bloqueos y permite desbloquear y levantar bloqueos', () => {
    const api = {
      locks: vi.fn(() => of(locks)),
      failedLogins: vi.fn(() => of(failed)),
      unblockUserGlobal: vi.fn(() => of(undefined)),
      clearLocks: vi.fn(() => of(undefined)),
    };
    const f = create(null, api);
    const el = f.nativeElement as HTMLElement;
    expect(el.textContent).toContain('ana');
    expect(el.textContent).toContain('luis');
    expect(f.componentInstance.count(locks as never)).toBe(2);
    vi.spyOn(globalThis, 'confirm').mockReturnValueOnce(false).mockReturnValue(true);
    f.componentInstance.unblock('u-1');
    expect(api.unblockUserGlobal).not.toHaveBeenCalled();
    f.componentInstance.unblock('u-1');
    f.componentInstance.clear('u-2');
    expect(api.unblockUserGlobal).toHaveBeenCalledWith('u-1');
    expect(api.clearLocks).toHaveBeenCalledWith('u-2');
    expect(api.locks).toHaveBeenCalledTimes(3);
    f.destroy();
    vi.restoreAllMocks();
  });

  it('muestra los intentos fallidos con motivos y pagina', () => {
    const api = { locks: () => of(locks), failedLogins: vi.fn(() => of(failed)) };
    const f = create('intentos', api);
    const el = f.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Contraseña incorrecta');
    expect(el.textContent).toContain('Usuario desconocido');
    expect(el.textContent).toContain('Sin motivo registrado');
    f.componentInstance.selectRange('7d');
    f.componentInstance.selectRange('7d');
    f.componentInstance.goPage(1);
    f.componentInstance.goPage(-5);
    expect(api.failedLogins).toHaveBeenLastCalledWith('7d', 0, 25);
    expect(api.failedLogins).toHaveBeenCalledTimes(4);
    f.destroy();
  });

  it('informa de los errores y las ayudas son puras', () => {
    const boom = () => throwError(() => new Error('x'));
    const f = create(null, { locks: boom, failedLogins: boom });
    expect(f.componentInstance.error()).toBeTruthy();
    f.destroy();
    expect(toAccessTab('intentos')).toBe('intentos');
    expect(toAccessTab('x')).toBe('bloqueos');
    expect(reasonLabel('LOCKED')).toBe('Cuenta bloqueada');
    expect(reasonLabel('RARE')).toBe('RARE');
    expect(reasonLabel(null)).toBe('Sin motivo registrado');
  });
});
