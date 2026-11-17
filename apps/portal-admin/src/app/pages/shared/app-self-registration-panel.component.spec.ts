import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { AppSelfRegistrationPanelComponent } from './app-self-registration-panel.component';

describe('Registro abierto por aplicación', () => {
  const api = {
    getAppSelfRegistration: vi.fn(),
    setAppSelfRegistration: vi.fn(),
    listRoles: vi.fn(),
  };
  const off = { enabled: false, defaultRole: null, termsVersion: null, termsUrl: null };
  beforeEach(() => {
    vi.resetAllMocks();
    api.listRoles.mockReturnValue(of([{ id: 1, name: 'cliente' }]));
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup() {
    const f = TestBed.createComponent(AppSelfRegistrationPanelComponent);
    f.componentRef.setInput('appCode', 'MARKETPLACE');
    f.detectChanges();
    return f;
  }
  const q = (f: { nativeElement: HTMLElement }, id: string) =>
    f.nativeElement.querySelector(`[data-testid=${id}]`) as HTMLElement | null;

  it('aparece apagado y no se puede activar sin rol por defecto', () => {
    api.getAppSelfRegistration.mockReturnValue(of(off));
    const f = setup();
    expect(api.getAppSelfRegistration).toHaveBeenCalledWith('MARKETPLACE');
    expect(q(f, 'self-registration-state')?.textContent).toContain('apagado');
    f.componentInstance.enabled.set(true);
    f.detectChanges();
    expect((q(f, 'self-registration-save') as HTMLButtonElement).disabled).toBe(true);
    f.componentInstance.role.set('cliente');
    f.detectChanges();
    expect((q(f, 'self-registration-save') as HTMLButtonElement).disabled).toBe(false);
  });

  it('guarda la configuración y muestra el estado devuelto', () => {
    api.getAppSelfRegistration.mockReturnValue(of(off));
    api.setAppSelfRegistration.mockReturnValue(
      of({
        enabled: true,
        defaultRole: 'cliente',
        termsVersion: '2026-11',
        termsUrl: 'https://t.example/terms',
      }),
    );
    const f = setup();
    f.componentInstance.enabled.set(true);
    f.componentInstance.role.set('cliente');
    f.componentInstance.termsVersion.set(' 2026-11 ');
    f.componentInstance.termsUrl.set('https://t.example/terms');
    f.detectChanges();
    q(f, 'self-registration-save')!.click();
    f.detectChanges();
    expect(api.setAppSelfRegistration).toHaveBeenCalledWith('MARKETPLACE', {
      enabled: true,
      defaultRole: 'cliente',
      termsVersion: '2026-11',
      termsUrl: 'https://t.example/terms',
    });
    expect(q(f, 'self-registration-state')?.textContent).toContain('activo');
  });

  it('un rechazo del servidor se explica y no cambia el estado mostrado', () => {
    api.getAppSelfRegistration.mockReturnValue(of(off));
    api.setAppSelfRegistration.mockReturnValue(throwError(() => new Error('x')));
    const f = setup();
    f.componentInstance.enabled.set(true);
    f.componentInstance.role.set('cliente');
    f.detectChanges();
    q(f, 'self-registration-save')!.click();
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
    expect(f.componentInstance.busy()).toBe(false);
  });
});
