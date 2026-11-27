import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { ClientDpopPanelComponent } from './client-dpop-panel.component';

describe('Tokens ligados a la clave del cliente (DPoP)', () => {
  const api = { getClientDpop: vi.fn(), setClientDpop: vi.fn() };
  const state = (on: boolean) => of({ clientId: 'shop-web', dpopBoundAccessTokens: on });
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
    const fixture = TestBed.createComponent(ClientDpopPanelComponent);
    fixture.componentRef.setInput('clientId', 'shop-web');
    fixture.detectChanges();
    return fixture;
  }

  it('muestra el estado, lo exige y deja de exigirlo', () => {
    api.getClientDpop.mockReturnValue(state(false));
    api.setClientDpop.mockReturnValueOnce(state(true)).mockReturnValueOnce(state(false));
    const f = setup();
    const el: HTMLElement = f.nativeElement;
    expect(api.getClientDpop).toHaveBeenCalledWith('shop-web');
    expect(el.querySelector('[data-testid="dpop-state"]')?.textContent).toContain('desactivado');

    el.querySelector('button')!.click();
    f.detectChanges();
    expect(api.setClientDpop).toHaveBeenCalledWith('shop-web', true);
    expect(el.querySelector('[data-testid="dpop-state"]')?.textContent).toContain('obligatorio');
    expect(el.querySelector('button')!.textContent).toContain('Dejar de exigir DPoP');

    el.querySelector('button')!.click();
    f.detectChanges();
    expect(api.setClientDpop).toHaveBeenLastCalledWith('shop-web', false);
    expect(el.querySelector('button')!.textContent).toContain('Exigir DPoP');
  });

  it('explica el fallo y conserva el estado anterior', () => {
    api.getClientDpop.mockReturnValue(state(false));
    api.setClientDpop.mockReturnValue(throwError(() => new Error('x')));
    const f = setup();
    f.nativeElement.querySelector('button').click();
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
    expect(f.nativeElement.textContent).toContain('desactivado');
    expect(f.componentInstance.busy()).toBe(false);
  });
});
