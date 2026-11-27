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

describe('Panel de nivel ASVS', () => {
  const api = {
    getGlobalSecurityPolicy: vi.fn(),
    getSessionSecurity: vi.fn(),
    emailLoginScopes: vi.fn(),
    emailMfaScopes: vi.fn(),
    getClientDpop: vi.fn(),
    getClientPar: vi.fn(),
    getAppSecurityPolicy: vi.fn(),
    getClientSecurityPolicy: vi.fn(),
    getClient: vi.fn(),
  };
  beforeEach(() => {
    vi.resetAllMocks();
    api.getGlobalSecurityPolicy.mockReturnValue(of(global));
    api.getSessionSecurity.mockReturnValue(
      of({ effectiveMaxSeconds: 3600, effectiveIdleSeconds: 600 }),
    );
    api.emailLoginScopes.mockReturnValue(of([]));
    api.emailMfaScopes.mockReturnValue(of([]));
    api.getClientDpop.mockReturnValue(of({ clientId: 'web', dpopBoundAccessTokens: false }));
    api.getClientPar.mockReturnValue(
      of({ clientId: 'web', requirePushedAuthorizationRequests: false }),
    );
    api.getClientSecurityPolicy.mockReturnValue(of({ effective }));
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup(scope: 'global' | 'client', key = '') {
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

  it('si falla la carga dice qué hacer', () => {
    api.getGlobalSecurityPolicy.mockReturnValue(throwError(() => new Error('boom')));
    const f = setup('global');
    expect(f.nativeElement.querySelector('[role="alert"]').textContent).toContain(
      'Pulsa «Recalcular»',
    );
  });
});
