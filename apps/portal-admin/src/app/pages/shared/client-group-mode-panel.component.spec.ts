import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { ClientGroupModePanelComponent } from './client-group-mode-panel.component';

describe('Multigrupo del cliente', () => {
  const api = { getClientGroupMode: vi.fn(), setClientGroupMode: vi.fn() };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup() {
    const fixture = TestBed.createComponent(ClientGroupModePanelComponent);
    fixture.componentRef.setInput('clientId', 'gestion-bff');
    fixture.detectChanges();
    return fixture;
  }

  function radio(f: ReturnType<typeof setup>, value: string): HTMLInputElement {
    return f.nativeElement.querySelector(`input[type=radio][value=${value}]`);
  }

  it('muestra el modo actual y guarda otro', () => {
    api.getClientGroupMode.mockReturnValue(of({ groupMode: 'ALL' }));
    api.setClientGroupMode.mockReturnValue(of({ groupMode: 'CHOOSE' }));
    const f = setup();
    expect(api.getClientGroupMode).toHaveBeenCalledWith('gestion-bff');
    expect(f.nativeElement.querySelector('[data-testid=group-mode-state]').textContent).toContain(
      'Todos los grupos',
    );
    const save: HTMLButtonElement = f.nativeElement.querySelector('button');
    expect(save.disabled).toBe(true);

    radio(f, 'CHOOSE').click();
    f.detectChanges();
    expect(save.disabled).toBe(false);
    save.click();
    f.detectChanges();
    expect(api.setClientGroupMode).toHaveBeenCalledWith('gestion-bff', 'CHOOSE');
    expect(f.nativeElement.querySelector('[data-testid=group-mode-state]').textContent).toContain(
      'Elegir al entrar',
    );
  });

  it('explica el fallo y conserva el modo anterior', () => {
    api.getClientGroupMode.mockReturnValue(of({ groupMode: 'SWITCH' }));
    api.setClientGroupMode.mockReturnValue(throwError(() => new Error('x')));
    const f = setup();
    radio(f, 'ALL').click();
    f.detectChanges();
    f.nativeElement.querySelector('button').click();
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
    expect(f.componentInstance.state()?.groupMode).toBe('SWITCH');
    expect(f.componentInstance.busy()).toBe(false);
  });
});
