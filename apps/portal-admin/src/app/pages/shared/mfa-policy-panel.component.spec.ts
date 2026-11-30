import { TestBed } from '@angular/core/testing';
import { HttpErrorResponse } from '@angular/common/http';
import { of, throwError } from 'rxjs';
import { AdminApiService, MfaPolicyImpact, MfaPolicyView } from '../../services/admin-api.service';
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

const clear: MfaPolicyImpact = {
  affected: 0,
  alreadyBlocked: 0,
  includesYou: false,
  locksYouOut: false,
  leavesNoSuperadmin: false,
  checkedAccounts: 3,
  accounts: [],
};

const affecting = (over: Partial<MfaPolicyImpact> = {}): MfaPolicyImpact => ({
  ...clear,
  affected: 1,
  alreadyBlocked: 2,
  accounts: [
    {
      userId: 'u1',
      username: 'ana',
      you: false,
      superadmin: false,
      clients: ['shop-web'],
      methods: ['TOTP', 'WEBAUTHN_KEY'],
      factors: 1,
      recoveryCode: true,
    },
  ],
  fingerprint: 'f1',
  ...over,
});

describe('Política de MFA de un ámbito', () => {
  const api = {
    getMfaPolicy: vi.fn(),
    setMfaPolicy: vi.fn(),
    clearMfaPolicy: vi.fn(),
    previewMfaPolicy: vi.fn(),
    getMfaRolePolicies: vi.fn(),
    setMfaRolePolicy: vi.fn(),
    previewMfaRolePolicy: vi.fn(),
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
    api.previewMfaPolicy.mockReturnValue(of(clear));
    const f = setup();
    const c = f.componentInstance;
    expect(c.minLevel).toBe('2');
    expect(c.require).toBe('inherit');
    c.methods.EMAIL_CODE = 'off';
    c.factors = '2';
    c.save(c.view()!);
    const sent = { requireMfa: null, methods: { EMAIL_CODE: false }, minLevel: 2, factors: 2 };
    // Nobody would be left out: it is saved without asking.
    expect(api.previewMfaPolicy).toHaveBeenCalledWith('app', 'shop', sent);
    expect(api.setMfaPolicy).toHaveBeenCalledWith('app', 'shop', sent, undefined, undefined);
    expect(c.notice()).toContain('guardada');
  });

  it('enseña quién se quedaría sin método y guarda solo al aceptarlo', () => {
    api.getMfaPolicy.mockReturnValue(of(view()));
    api.previewMfaPolicy.mockReturnValue(of(affecting()));
    api.setMfaPolicy.mockReturnValue(of(view({ minLevel: 3 })));
    const f = setup();
    const c = f.componentInstance;
    c.minLevel = '3';
    c.save(c.view()!);
    f.detectChanges();
    expect(api.setMfaPolicy).not.toHaveBeenCalled();
    const el = f.nativeElement as HTMLElement;
    const text = el.textContent ?? '';
    expect(text).toContain('1 cuenta se quedaría sin un método aceptado');
    expect(text).toContain('ana');
    expect(text).toContain('App autenticadora (TOTP)');
    expect(text).toContain('Con un código de respaldo puede entrar');
    expect(text).toContain('2 cuentas ya no tienen');
    expect(document.activeElement?.id).toBe('mfa-impact-title');
    // Cancelling keeps everything as it was.
    (el.querySelector('.impact button:not(.danger)') as HTMLButtonElement).click();
    expect(c.pending()).toBeNull();
    c.save(c.view()!);
    f.detectChanges();
    (el.querySelector('.impact button.danger') as HTMLButtonElement).click();
    expect(api.setMfaPolicy).toHaveBeenCalledWith(
      'app',
      'shop',
      expect.objectContaining({ minLevel: 3 }),
      1,
      'f1',
    );
  });

  it('sin botón de guardar si te dejaría fuera, y muestra la lista nueva si cambió', () => {
    api.getMfaPolicy.mockReturnValue(of(view()));
    api.previewMfaPolicy.mockReturnValue(of(affecting({ locksYouOut: true, includesYou: true })));
    const f = setup();
    const c = f.componentInstance;
    c.minLevel = '3';
    c.save(c.view()!);
    f.detectChanges();
    const el = f.nativeElement as HTMLElement;
    expect(el.textContent).toContain('ste cambio no se puede guardar');
    expect(el.textContent).toContain('Tu propia cuenta');
    expect(el.querySelector('.impact button.danger')).toBeNull();

    // The data changed between the preview and the save: the 409 brings the new list.
    api.previewMfaPolicy.mockReturnValue(of(affecting()));
    api.setMfaPolicy.mockReturnValue(
      throwError(
        () =>
          new HttpErrorResponse({
            status: 409,
            error: { error: 'mfa_policy_affects_accounts', impact: affecting({ affected: 4 }) },
          }),
      ),
    );
    c.save(c.view()!);
    c.accept(c.pending()!);
    expect(c.pending()?.impact.affected).toBe(4);
    expect(c.error()).toBeNull();
  });

  it('en el ámbito global no hay «heredar» y se envía el valor de cada método', () => {
    const global = { ...view({ requireMfa: true }), scope: 'global' as const, code: null };
    api.getMfaPolicy.mockReturnValue(of(global));
    api.setMfaPolicy.mockReturnValue(of(global));
    api.previewMfaPolicy.mockReturnValue(of(clear));
    const f = setup('global');
    const c = f.componentInstance;
    expect(api.getMfaPolicy).toHaveBeenCalledWith('global', undefined);
    expect(c.require).toBe('on');
    expect(c.minLevel).toBe('1');
    c.save(c.view()!);
    expect(api.setMfaPolicy).toHaveBeenCalledWith(
      'global',
      undefined,
      {
        requireMfa: true,
        methods: { WEBAUTHN_KEY: true, TOTP: true, EMAIL_CODE: true },
        minLevel: 1,
        factors: 1,
      },
      undefined,
      undefined,
    );
  });

  it('vuelve a heredar todo y explica los errores', () => {
    api.getMfaPolicy.mockReturnValue(of(view({ requireMfa: true })));
    api.clearMfaPolicy.mockReturnValue(of(undefined));
    api.previewMfaPolicy.mockReturnValue(of(clear));
    const f = setup();
    f.componentInstance.inheritAll();
    expect(api.previewMfaPolicy).toHaveBeenCalledWith('app', 'shop', null);
    expect(api.clearMfaPolicy).toHaveBeenCalledWith('app', 'shop', undefined, undefined);
    expect(api.getMfaPolicy).toHaveBeenCalledTimes(2);
    api.setMfaPolicy.mockReturnValue(throwError(() => new Error('x')));
    f.componentInstance.save(f.componentInstance.view()!);
    expect(f.componentInstance.error()).toBeTruthy();
    expect(f.componentInstance.busy()).toBe(false);
  });

  it('por rol solo se endurece y se enseña a quién deja fuera', () => {
    api.getMfaRolePolicies.mockReturnValue(
      of([
        { role: 'superadmin', own: { requireMfa: true, methods: {}, minLevel: 3, factors: null } },
        { role: 'admin', own: { requireMfa: null, methods: {}, minLevel: null, factors: null } },
      ]),
    );
    api.setMfaRolePolicy.mockReturnValue(of([]));
    api.previewMfaRolePolicy.mockReturnValue(of(affecting()));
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
    const sent = { requireMfa: null, methods: {}, minLevel: null, factors: 2 };
    expect(api.previewMfaRolePolicy).toHaveBeenCalledWith('admin', sent);
    expect(api.setMfaRolePolicy).not.toHaveBeenCalled();
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('ana');
    expect(f.nativeElement.textContent).toContain('Administradores: 1 cuenta');
    const p = f.componentInstance.pending()!;
    f.componentInstance.commit(p.role, p.setting, p.impact.affected, p.impact.fingerprint);
    expect(api.setMfaRolePolicy).toHaveBeenCalledWith('admin', sent, 1, 'f1');
    expect(f.componentInstance.notice()).toContain('guardadas');
    // A 409 on saving shows the new list; other errors are explained.
    api.setMfaRolePolicy.mockReturnValue(
      throwError(() => new HttpErrorResponse({ status: 409, error: { impact: affecting() } })),
    );
    f.componentInstance.commit('admin', sent, 1);
    expect(f.componentInstance.pending()?.role).toBe('admin');
    api.previewMfaRolePolicy.mockReturnValue(throwError(() => new Error('x')));
    f.componentInstance.save(rows[1]);
    expect(f.componentInstance.error()).toBeTruthy();
  });
});
