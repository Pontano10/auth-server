import { TestBed } from '@angular/core/testing';
import { Subject, of, throwError } from 'rxjs';
import { AdminApiService, ClientResponse } from '../../services/admin-api.service';
import { AsvsPanelComponent } from './asvs-panel.component';

const global = {
  pwdMinLength: 12,
  pwdMaxLength: 128,
  pwdRequireUpper: false,
  pwdRequireLower: false,
  pwdRequireDigit: false,
  pwdRequireSymbol: false,
  pwdAllowedSymbols: '',
  maxPwdAttempts: 5,
  maxMfaAttempts: 5,
  lockPwdMinutes: 15,
  lockMfaMinutes: 15,
  pwdHistorySize: 5,
  pwdMaxAgeDays: 0,
  emailLoginEnabled: false,
  guardrails: {
    attemptsMin: 1,
    attemptsMax: 10,
    lockMinutesMin: 1,
    lockMinutesMax: 60,
    maxAgeDaysCap: 0,
    requireMfa: true,
  },
};
const effective = { ...global, requireMfa: true };
const client = (clientId: string, over: Partial<ClientResponse> = {}) =>
  ({
    clientId,
    appCode: 'shop',
    confidential: true,
    requirePkce: true,
    refreshTokenTtl: 86400,
    requireMfa: false,
    grantTypes: ['authorization_code', 'refresh_token'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    ...over,
  }) as ClientResponse;

const session = (over: Record<string, unknown> = {}) => ({
  enforcedMaxSeconds: 3600,
  effectiveIdleSeconds: 600,
  effectiveAppMaxSeconds: 3600,
  effectiveAppIdleSeconds: 600,
  machine: false,
  ...over,
});
const mfaView = {
  effective: {
    requireMfa: false,
    minLevel: 1,
    factors: 1,
    allowed: ['EMAIL_CODE', 'TOTP', 'WEBAUTHN_KEY'],
  },
  catalog: [
    { id: 'EMAIL_CODE', level: 1, available: true, phishingResistant: false },
    { id: 'TOTP', level: 2, available: true, phishingResistant: false },
    { id: 'WEBAUTHN_KEY', level: 3, available: true, phishingResistant: true },
  ],
  guardrailRequireMfa: false,
};

describe('Panel de nivel ASVS', () => {
  const api = {
    getGlobalSecurityPolicy: vi.fn(),
    getSessionSecurity: vi.fn(),
    getMfaPolicy: vi.fn(),
    getLoginMethods: vi.fn(),
    getClientDpop: vi.fn(),
    getClientPar: vi.fn(),
    getAppSecurityPolicy: vi.fn(),
    getClientSecurityPolicy: vi.fn(),
    getClient: vi.fn(),
    listClients: vi.fn(),
  };
  beforeEach(() => {
    vi.resetAllMocks();
    api.getGlobalSecurityPolicy.mockReturnValue(of(global));
    api.getSessionSecurity.mockReturnValue(of(session()));
    api.getMfaPolicy.mockReturnValue(of(mfaView));
    api.getLoginMethods.mockReturnValue(
      of({ effective: { allowed: ['PASSWORD'], methods: {}, methodSources: {} } }),
    );
    api.getClientDpop.mockReturnValue(of({ clientId: 'web', dpopBoundAccessTokens: false }));
    api.getClientPar.mockReturnValue(
      of({ clientId: 'web', requirePushedAuthorizationRequests: false }),
    );
    api.getClientSecurityPolicy.mockReturnValue(of({ effective }));
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup(scope: 'global' | 'app' | 'client', key = '') {
    const fixture = TestBed.createComponent(AsvsPanelComponent);
    fixture.componentRef.setInput('scope', scope);
    fixture.componentRef.setInput('key', key);
    fixture.detectChanges();
    return fixture;
  }

  it('el ámbito global calcula el nivel con los ajustes globales y anuncia el resultado', () => {
    const f = setup('global');
    const status = f.nativeElement.querySelector('.level-badge');
    const live = f.nativeElement.querySelector('[role="status"]');
    expect(status.textContent.trim()).toBe('L2 estimado');
    expect(live.textContent.trim()).toBe('Nivel ASVS estimado según los ajustes: nivel 2');
    expect(f.nativeElement.textContent).toContain('Para subir al Nivel');
    expect(api.getClient).not.toHaveBeenCalled();
    expect(api.getClientDpop).not.toHaveBeenCalled();
  });

  it('un cliente sin DPoP queda en L2 y dice que falta exigir DPoP', () => {
    api.getClient.mockReturnValue(
      of(client('web', { tokenEndpointAuthMethod: 'private_key_jwt' })),
    );
    const f = setup('client', 'web');
    expect(f.nativeElement.querySelector('.level-badge').textContent.trim()).toBe('L2 estimado');
    expect(f.nativeElement.textContent).toContain('Cliente · Exigir DPoP');
    expect(api.getClientDpop).toHaveBeenCalledWith('web');
    expect(api.getClientPar).toHaveBeenCalledWith('web');
    expect(api.getMfaPolicy).toHaveBeenCalledWith('client', 'web');
    expect(api.getLoginMethods).toHaveBeenCalledWith('client', 'web');
    expect(api.getSessionSecurity).toHaveBeenCalledWith('client', 'web');
  });

  it('lee la política MFA y los métodos de inicio del global sin código', () => {
    setup('global');
    expect(api.getMfaPolicy).toHaveBeenCalledWith('global', undefined);
    expect(api.getLoginMethods).toHaveBeenCalledWith('global', undefined);
  });

  it('un cliente de máquina explica que solo se miden los controles de OAuth', () => {
    api.getSessionSecurity.mockReturnValue(of(session({ machine: true })));
    api.getClient.mockReturnValue(
      of(client('m2m', { grantTypes: ['client_credentials'], requirePkce: false })),
    );
    const f = setup('client', 'm2m');
    expect(f.nativeElement.textContent).toContain('Es un cliente de máquina');
    expect(f.nativeElement.textContent).not.toContain('Longitud mínima de contraseña');
  });

  it('al cambiar de cliente no muestra el nivel del anterior ni una respuesta atrasada', () => {
    const slow = new Subject<ClientResponse>();
    api.getClient.mockImplementation((id: string) =>
      id === 'old' ? slow : of(client('new', { requirePkce: false })),
    );
    const f = setup('client', 'old');
    expect(f.nativeElement.querySelector('.level-badge').textContent.trim()).toBe('Calculando…');
    f.componentRef.setInput('key', 'new');
    f.detectChanges();
    expect(f.nativeElement.querySelector('.level-badge').textContent.trim()).toBe('L1 estimado');
    slow.next(client('old', { tokenEndpointAuthMethod: 'private_key_jwt' }));
    slow.complete();
    f.detectChanges();
    expect(f.nativeElement.querySelector('.level-badge').textContent.trim()).toBe('L1 estimado');
  });

  it('la aplicación toma el nivel de su cliente más débil y los enumera (DA-17 7b)', () => {
    api.getAppSecurityPolicy.mockReturnValue(of({ effective }));
    api.listClients.mockReturnValue(of([client('strong'), client('weak'), client('m2m')]));
    api.getClient.mockImplementation((id: string) =>
      of(
        id === 'weak'
          ? client('weak', { requirePkce: false })
          : id === 'm2m'
            ? client('m2m', { grantTypes: ['client_credentials'], requirePkce: false })
            : client(id, { tokenEndpointAuthMethod: 'private_key_jwt' }),
      ),
    );
    api.getSessionSecurity.mockImplementation((scope: string, key: string) =>
      of(session({ machine: scope === 'client' && key === 'm2m' })),
    );
    const f = setup('app', 'shop');
    const items = Array.from(f.nativeElement.querySelectorAll('.client-levels li')).map((li) =>
      (li as HTMLElement).textContent!.replace(/\s+/g, ' ').trim(),
    );
    expect(items.slice(0, 2)).toEqual(['strong: L2', 'weak: L1']);
    // A machine client is listed but does not lower the level for people.
    expect(items[2]).toMatch(/^m2m: (L\d|por debajo de L1) \(cliente de máquina, solo OAuth\)$/);
    expect(f.nativeElement.querySelector('.level-badge').textContent.trim()).toBe('L1 estimado');
    expect(f.nativeElement.querySelector('[role="status"]').textContent.trim()).toBe(
      'Nivel ASVS estimado según los ajustes: nivel 1',
    );
  });

  it('si un cliente de la aplicación no se puede medir, el nivel queda sin calcular', () => {
    api.getAppSecurityPolicy.mockReturnValue(of({ effective }));
    api.listClients.mockReturnValue(of([client('web')]));
    api.getClient.mockReturnValue(throwError(() => new Error('boom')));
    const f = setup('app', 'shop');
    expect(f.nativeElement.querySelector('.level-badge').textContent.trim()).toBe('Sin calcular');
    expect(f.nativeElement.textContent).toContain('web: sin calcular');
  });

  it('si falla la carga dice qué hacer', () => {
    api.getGlobalSecurityPolicy.mockReturnValue(throwError(() => new Error('boom')));
    const f = setup('global');
    expect(f.nativeElement.querySelector('[role="alert"]').textContent).toContain(
      'Pulsa «Recalcular»',
    );
  });
});
