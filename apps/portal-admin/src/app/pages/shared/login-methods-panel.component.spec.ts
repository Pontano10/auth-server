import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { AdminApiService, LoginMethodsView } from '../../services/admin-api.service';
import { LoginMethodsPanelComponent } from './login-methods-panel.component';

describe('Métodos de inicio de sesión por ámbito', () => {
  const api = {
    getLoginMethods: vi.fn(),
    setLoginMethods: vi.fn(),
    clearLoginMethods: vi.fn(),
  };

  const view = (
    own: Record<string, boolean>,
    ownDefault: string | null = null,
  ): LoginMethodsView => ({
    scope: 'app',
    code: 'SHOP',
    own: { methods: own, defaultMethod: ownDefault },
    inherited: {
      methods: { PASSWORD: true, PASSKEY: false, EMAIL_CODE: false },
      defaultMethod: 'PASSWORD',
      methodSources: {},
      allowed: ['PASSWORD'],
      defaultSource: 'GLOBAL',
    },
    effective: {
      methods: {
        PASSWORD: own['PASSWORD'] ?? true,
        PASSKEY: false,
        EMAIL_CODE: own['EMAIL_CODE'] ?? false,
      },
      methodSources: {
        PASSWORD: own['PASSWORD'] === undefined ? 'GLOBAL' : 'APP',
        PASSKEY: 'UNAVAILABLE',
        EMAIL_CODE: own['EMAIL_CODE'] === undefined ? 'GLOBAL' : 'APP',
      },
      allowed: ['PASSWORD', ...(own['EMAIL_CODE'] ? ['EMAIL_CODE'] : [])].filter(
        (id) => id !== 'PASSWORD' || own['PASSWORD'] !== false,
      ),
      defaultMethod: ownDefault ?? 'PASSWORD',
      defaultSource: ownDefault ? 'APP' : 'GLOBAL',
    },
    catalog: [
      { id: 'PASSWORD', kind: 'PASSWORD', name: 'Contraseña', available: true },
      { id: 'PASSKEY', kind: 'PASSKEY', name: 'Llave de acceso', available: false },
      { id: 'EMAIL_CODE', kind: 'EMAIL_CODE', name: 'Código por correo', available: true },
    ],
  });

  beforeEach(() => {
    vi.resetAllMocks();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    TestBed.configureTestingModule({
      providers: [provideRouter([]), { provide: AdminApiService, useValue: api }],
    });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });

  function setup(scope: 'global' | 'app' | 'client' = 'app', code = 'SHOP') {
    const fixture = TestBed.createComponent(LoginMethodsPanelComponent);
    fixture.componentRef.setInput('scope', scope);
    fixture.componentRef.setInput('code', code);
    fixture.detectChanges();
    return fixture;
  }

  it('muestra qué se usa, de dónde viene y qué verá la pantalla de inicio', () => {
    api.getLoginMethods.mockReturnValue(of(view({ EMAIL_CODE: true })));
    const f = setup();
    const text: string = f.nativeElement.textContent;
    expect(api.getLoginMethods).toHaveBeenCalledWith('app', 'SHOP');
    expect(text).toContain('Definido aquí');
    expect(text).toContain('Heredado de Global');
    expect(text).toContain('Apagada en el servidor');
    expect(text).toContain('Contraseña y, debajo, Código por correo');
    expect(f.componentInstance.choices).toEqual({
      PASSWORD: 'inherit',
      PASSKEY: 'inherit',
      EMAIL_CODE: 'on',
    });
    expect(f.nativeElement.textContent).toContain('Volver a heredar todo');
  });

  it('guarda solo lo que se cambia aquí y no escribe métodos no disponibles', () => {
    api.getLoginMethods.mockReturnValue(of(view({})));
    api.setLoginMethods.mockReturnValue(of(view({ EMAIL_CODE: true }, 'EMAIL_CODE')));
    const f = setup();
    const c = f.componentInstance;
    c.choices['EMAIL_CODE'] = 'on';
    c.choices['PASSKEY'] = 'on';
    c.defaultChoice = 'EMAIL_CODE';
    c.save(c.view()!);
    expect(window.confirm).not.toHaveBeenCalled();
    expect(api.setLoginMethods).toHaveBeenCalledWith('app', 'SHOP', {
      methods: { EMAIL_CODE: true },
      defaultMethod: 'EMAIL_CODE',
    });
    expect(c.notice()).toContain('guardados');
  });

  it('pide confirmación al dejar de ofrecer un método y no guarda si se cancela', () => {
    vi.mocked(window.confirm).mockReturnValue(false);
    api.getLoginMethods.mockReturnValue(of(view({})));
    const f = setup();
    const c = f.componentInstance;
    c.choices['PASSWORD'] = 'off';
    c.save(c.view()!);
    expect(window.confirm).toHaveBeenCalled();
    expect(api.setLoginMethods).not.toHaveBeenCalled();
  });

  it('vuelve a heredar todo y explica los errores', () => {
    api.getLoginMethods.mockReturnValue(of(view({ PASSWORD: false })));
    api.clearLoginMethods
      .mockReturnValueOnce(of(void 0))
      .mockReturnValueOnce(throwError(() => new Error('x')));
    const f = setup('client', 'shop-web');
    const c = f.componentInstance;
    c.inheritAll();
    expect(api.clearLoginMethods).toHaveBeenCalledWith('client', 'shop-web');
    expect(c.notice()).toContain('heredar');
    c.inheritAll();
    f.detectChanges();
    expect(c.error()).not.toBeNull();
    expect(c.busy()).toBe(false);
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
  });

  it('en el ámbito global no ofrece heredar y muestra el valor en uso', () => {
    api.getLoginMethods.mockReturnValue(of({ ...view({}), scope: 'global', code: null }));
    const f = setup('global', '');
    const c = f.componentInstance;
    expect(api.getLoginMethods).toHaveBeenCalledWith('global', undefined);
    expect(c.choices['PASSWORD']).toBe('on');
    expect(c.choices['EMAIL_CODE']).toBe('off');
    expect(c.intro()).toContain('todas las aplicaciones');
    c.inheritAll();
    expect(api.clearLoginMethods).not.toHaveBeenCalled();
    expect(f.nativeElement.textContent).not.toContain('Volver a heredar todo');
  });

  it('no carga nada mientras falta el código de la aplicación', () => {
    setup('app', '');
    expect(api.getLoginMethods).not.toHaveBeenCalled();
  });
});
