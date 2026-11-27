import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService, MfaPolicyView } from '../../services/admin-api.service';
import { MfaPolicyPanelComponent } from './mfa-policy-panel.component';
import { MfaRolePolicyPanelComponent } from './mfa-role-policy-panel.component';

const catalog: MfaPolicyView['catalog'] = [
  { id: 'WEBAUTHN_KEY', level: 3, available: true, phishingResistant: true },
  { id: 'TOTP', level: 2, available: true, phishingResistant: false },
  { id: 'PUSH', level: 2, available: false, phishingResistant: false },
  { id: 'EMAIL_CODE', level: 1, available: true, phishingResistant: false },
];

const resolved = (over: Partial<MfaPolicyView['effective']> = {}): MfaPolicyView['effective'] => ({
  requireMfa: false,
  requireSource: 'GLOBAL',
  minLevel: 1,
  minLevelSource: 'DEFAULT',
  factors: 1,
  factorsSource: 'DEFAULT',
  methods: { WEBAUTHN_KEY: true, TOTP: true, PUSH: false, EMAIL_CODE: true },
  methodSources: {
    WEBAUTHN_KEY: 'GLOBAL',
    TOTP: 'GLOBAL',
    PUSH: 'UNAVAILABLE',
    EMAIL_CODE: 'GLOBAL',
  },
  allowed: ['WEBAUTHN_KEY', 'TOTP', 'EMAIL_CODE'],
  ...over,
});

const view = (own: Partial<MfaPolicyView['own']> = {}): MfaPolicyView => ({
  scope: 'app',
  code: 'shop',
  own: { requireMfa: null, methods: {}, minLevel: null, factors: null, ...own },
  inherited: resolved(),
  effective: resolved(),
  guardrailRequireMfa: false,
  catalog,
});

describe('Política de MFA de un ámbito', () => {
  const api = {
    getMfaPolicy: vi.fn(),
    setMfaPolicy: vi.fn(),
    clearMfaPolicy: vi.fn(),
    getMfaRolePolicies: vi.fn(),
    setMfaRolePolicy: vi.fn(),
  };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });

  function setup(scope: 'global' | 'app' = 'app') {
    const fixture = TestBed.createComponent(MfaPolicyPanelComponent);
    fixture.componentRef.setInput('scope', scope);
    if (scope !== 'global') fixture.componentRef.setInput('code', 'shop');
    fixture.detectChanges();
    return fixture;
  }

  it('muestra cada método con su fiabilidad y lo que necesita proveedor', () => {
    api.getMfaPolicy.mockReturnValue(of(view()));
    const f = setup();
    const text = (f.nativeElement as HTMLElement).textContent ?? '';
    expect(api.getMfaPolicy).toHaveBeenCalledWith('app', 'shop');
    expect(text).toContain('Llave de seguridad (FIDO2/U2F)');
    expect(text).toContain('Alto');
    expect(text).toContain('no vale para el nivel 3');
    expect(text).toContain('Requiere proveedor');
    expect(text).toContain('nunca cuenta');
    // Unavailable methods have no control to turn them on.
    expect(f.nativeElement.querySelector('select[name=mfaMethodPUSH]')).toBeNull();
  });

  it('guarda solo lo que este ámbito cambia y hereda el resto', () => {
    api.getMfaPolicy.mockReturnValue(of(view({ minLevel: 2 })));
    api.setMfaPolicy.mockReturnValue(of(view({ minLevel: 2 })));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const f = setup();
    const c = f.componentInstance;
    expect(c.minLevel).toBe('2');
    expect(c.require).toBe('inherit');
    c.methods.EMAIL_CODE = 'off';
    c.factors = '2';
    c.save(c.view()!);
    expect(window.confirm).toHaveBeenCalled();
    expect(api.setMfaPolicy).toHaveBeenCalledWith('app', 'shop', {
      requireMfa: null,
      methods: { EMAIL_CODE: false },
      minLevel: 2,
      factors: 2,
    });
    expect(c.notice()).toContain('guardada');
  });

  it('no guarda una política más estricta sin confirmar', () => {
    api.getMfaPolicy.mockReturnValue(of(view()));
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    const f = setup();
    const c = f.componentInstance;
    c.minLevel = '3';
    c.save(c.view()!);
    expect(api.setMfaPolicy).not.toHaveBeenCalled();
  });

  it('en el ámbito global no hay «heredar» y se envía el valor de cada método', () => {
    const global = { ...view({ requireMfa: true }), scope: 'global' as const, code: null };
    api.getMfaPolicy.mockReturnValue(of(global));
    api.setMfaPolicy.mockReturnValue(of(global));
    const f = setup('global');
    const c = f.componentInstance;
    expect(api.getMfaPolicy).toHaveBeenCalledWith('global', undefined);
    expect(c.require).toBe('on');
    expect(c.minLevel).toBe('1');
    c.save(c.view()!);
    expect(api.setMfaPolicy).toHaveBeenCalledWith('global', undefined, {
      requireMfa: true,
      methods: { WEBAUTHN_KEY: true, TOTP: true, EMAIL_CODE: true },
      minLevel: 1,
      factors: 1,
    });
  });

  it('vuelve a heredar todo y explica los errores', () => {
    api.getMfaPolicy.mockReturnValue(of(view({ requireMfa: true })));
    api.clearMfaPolicy.mockReturnValue(of(undefined));
    const f = setup();
    f.componentInstance.inheritAll();
    expect(api.clearMfaPolicy).toHaveBeenCalledWith('app', 'shop');
    expect(api.getMfaPolicy).toHaveBeenCalledTimes(2);
    api.setMfaPolicy.mockReturnValue(throwError(() => new Error('x')));
    f.componentInstance.save(f.componentInstance.view()!);
    expect(f.componentInstance.error()).toBeTruthy();
    expect(f.componentInstance.busy()).toBe(false);
  });

  it('por rol solo se endurece y se pide confirmación', () => {
    api.getMfaRolePolicies.mockReturnValue(
      of([
        { role: 'superadmin', own: { requireMfa: true, methods: {}, minLevel: 3, factors: null } },
        { role: 'admin', own: { requireMfa: null, methods: {}, minLevel: null, factors: null } },
      ]),
    );
    api.setMfaRolePolicy.mockReturnValue(of([]));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const f = TestBed.createComponent(MfaRolePolicyPanelComponent);
    f.detectChanges();
    const rows = f.componentInstance.rows();
    expect(rows[0]).toEqual({
      role: 'superadmin',
      require: 'on',
      minLevel: '3',
      factors: 'inherit',
    });
    rows[1].factors = '2';
    f.componentInstance.save(rows[1]);
    expect(window.confirm).toHaveBeenCalled();
    expect(api.setMfaRolePolicy).toHaveBeenCalledWith('admin', {
      requireMfa: null,
      methods: {},
      minLevel: null,
      factors: 2,
    });
  });
});
