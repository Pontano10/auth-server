import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { ClientParPanelComponent } from './client-par-panel.component';

describe('Inicio de sesión solo con PAR', () => {
  const api = { getClientPar: vi.fn(), setClientPar: vi.fn() };
  const state = (on: boolean) => of({ requirePushedAuthorizationRequests: on });
  beforeEach(() => {
    vi.resetAllMocks();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });

  function setup() {
    const fixture = TestBed.createComponent(ClientParPanelComponent);
    fixture.componentRef.setInput('clientId', 'shop-web');
    fixture.detectChanges();
    return fixture;
  }

  it('muestra el estado, lo exige y vuelve a admitir peticiones sin PAR', () => {
    api.getClientPar.mockReturnValue(state(false));
    api.setClientPar.mockReturnValueOnce(state(true)).mockReturnValueOnce(state(false));
    const f = setup();
    const el: HTMLElement = f.nativeElement;
    expect(api.getClientPar).toHaveBeenCalledWith('shop-web');
    expect(el.querySelector('[data-testid="par-state"]')?.textContent).toContain('desactivado');

    el.querySelector('button')!.click();
    f.detectChanges();
    expect(api.setClientPar).toHaveBeenCalledWith('shop-web', true);
    expect(el.querySelector('[data-testid="par-state"]')?.textContent).toContain('obligatorio');
    expect(el.querySelector('button')!.textContent).toContain('Admitir también sin PAR');

    el.querySelector('button')!.click();
    f.detectChanges();
    expect(api.setClientPar).toHaveBeenLastCalledWith('shop-web', false);
    expect(el.querySelector('button')!.textContent).toContain('Exigir PAR');
  });

  it('explica el fallo y conserva el estado anterior', () => {
    api.getClientPar.mockReturnValue(state(false));
    api.setClientPar.mockReturnValue(throwError(() => new Error('x')));
    const f = setup();
    f.nativeElement.querySelector('button').click();
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
    expect(f.nativeElement.textContent).toContain('desactivado');
    expect(f.componentInstance.busy()).toBe(false);
  });

  it('pide confirmación antes de exigir PAR y no cambia nada si se cancela', () => {
    vi.mocked(window.confirm).mockReturnValue(false);
    api.getClientPar.mockReturnValue(state(false));
    const f = setup();
    f.nativeElement.querySelector('button').click();
    expect(window.confirm).toHaveBeenCalledWith(expect.stringContaining('shop-web'));
    expect(api.setClientPar).not.toHaveBeenCalled();
  });
});
