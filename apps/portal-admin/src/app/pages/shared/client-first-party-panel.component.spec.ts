import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { ClientFirstPartyPanelComponent } from './client-first-party-panel.component';

describe('Cliente propio (sin pantalla de consentimiento)', () => {
  const api = { getClientFirstParty: vi.fn(), setClientFirstParty: vi.fn() };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup(confidential: boolean) {
    const fixture = TestBed.createComponent(ClientFirstPartyPanelComponent);
    fixture.componentRef.setInput('clientId', 'marketplace-bff');
    fixture.componentRef.setInput('confidential', confidential);
    fixture.detectChanges();
    return fixture;
  }

  it('un cliente público no se consulta ni se puede marcar', () => {
    const f = setup(false);
    expect(api.getClientFirstParty).not.toHaveBeenCalled();
    expect(f.nativeElement.textContent).toContain('Solo disponible para clientes confidenciales');
    expect(f.nativeElement.querySelector('button')).toBeNull();
  });

  it('muestra el estado, lo activa y lo vuelve a desactivar', () => {
    api.getClientFirstParty.mockReturnValue(of({ firstParty: false }));
    api.setClientFirstParty.mockReturnValueOnce(of({ firstParty: true }));
    api.setClientFirstParty.mockReturnValueOnce(of({ firstParty: false }));
    const f = setup(true);
    expect(api.getClientFirstParty).toHaveBeenCalledWith('marketplace-bff');
    expect(f.nativeElement.textContent).toContain('se muestra');

    f.nativeElement.querySelector('button').click();
    f.detectChanges();
    expect(api.setClientFirstParty).toHaveBeenCalledWith('marketplace-bff', true);
    expect(f.nativeElement.textContent).toContain('omitida');
    expect(f.nativeElement.querySelector('button').textContent).toContain('Volver a mostrar');

    f.nativeElement.querySelector('button').click();
    f.detectChanges();
    expect(api.setClientFirstParty).toHaveBeenLastCalledWith('marketplace-bff', false);
    expect(f.nativeElement.textContent).toContain('se muestra');
  });

  it('explica el fallo y conserva el estado anterior', () => {
    api.getClientFirstParty.mockReturnValue(of({ firstParty: false }));
    api.setClientFirstParty.mockReturnValue(throwError(() => new Error('x')));
    const f = setup(true);
    f.nativeElement.querySelector('button').click();
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
    expect(f.nativeElement.textContent).toContain('se muestra');
    expect(f.componentInstance.busy()).toBe(false);
  });
});
