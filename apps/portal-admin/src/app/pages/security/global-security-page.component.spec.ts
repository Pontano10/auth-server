import { TestBed } from '@angular/core/testing';
import { HttpErrorResponse } from '@angular/common/http';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { BehaviorSubject, NEVER, Observable, of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { GlobalSecurityPageComponent } from './global-security-page.component';

afterEach(() => vi.unstubAllGlobals());

describe('Pestañas de la seguridad global', () => {
  function setup(tab?: string) {
    const query = new BehaviorSubject(convertToParamMap(tab ? { tab } : {}));
    const router = { navigate: vi.fn() };
    const api = {
      getGlobalSecurityPolicy: () => NEVER,
      listKeys: () => NEVER,
      coordinateCardPolicy: () => NEVER,
      rewrapExistingSigningKeys: vi.fn(() => NEVER as Observable<{ encrypted: number }>),
    };
    TestBed.configureTestingModule({
      providers: [
        { provide: ActivatedRoute, useValue: { queryParamMap: query } },
        { provide: Router, useValue: router },
        { provide: AdminApiService, useValue: api },
      ],
    });
    TestBed.overrideComponent(GlobalSecurityPageComponent, {
      set: { template: '', imports: [] },
    });
    const fixture = TestBed.createComponent(GlobalSecurityPageComponent);
    return { fixture, component: fixture.componentInstance, router, query, api };
  }

  it('abre bloqueos y caducidad por defecto y acepta una pestaña de la dirección', () => {
    const first = setup();
    expect(first.component.tab()).toBe('access');
    first.fixture.destroy();
    TestBed.resetTestingModule();
    const second = setup('keys');
    expect(second.component.tab()).toBe('keys');
    second.fixture.destroy();
  });

  it('ignora una pestaña desconocida', () => {
    const { component, fixture } = setup('inexistente');
    expect(component.tab()).toBe('access');
    fixture.destroy();
  });

  it('cada pestaña tiene su dirección y la inicial no deja parámetro', () => {
    const { component, router, fixture } = setup('coord');
    component.selectTab('password');
    expect(router.navigate).toHaveBeenLastCalledWith(
      [],
      expect.objectContaining({ queryParams: { tab: 'password' } }),
    );
    component.selectTab('access');
    expect(router.navigate).toHaveBeenLastCalledWith(
      [],
      expect.objectContaining({ queryParams: { tab: null } }),
    );
    fixture.destroy();
  });

  it('cancela el rewrap si no se confirma', () => {
    const { component, fixture, api } = setup('keys');
    component.busy.set(false);
    vi.stubGlobal(
      'confirm',
      vi.fn(() => false),
    );

    component.rewrapExistingSigningKeys();

    expect(api.rewrapExistingSigningKeys).not.toHaveBeenCalled();
    expect(component.rewrapBusy()).toBe(false);
    fixture.destroy();
  });

  it('el MFA tiene su propia pestaña y guardar los bloqueos no lo toca', () => {
    const { component, fixture, api } = setup('mfa');
    expect(component.tab()).toBe('mfa');
    const update = vi.fn(() => NEVER);
    (api as unknown as { updateGlobalSecurityPolicy: typeof update }).updateGlobalSecurityPolicy =
      update;
    component.model.set({
      maxPwdAttempts: 5,
      emailMfaEnabled: false,
      guardrails: {
        attemptsMin: 1,
        attemptsMax: 10,
        lockMinutesMin: 1,
        lockMinutesMax: 60,
        maxAgeDaysCap: 0,
        requireMfa: true,
      },
    } as never);
    component.save();
    const sent = (update.mock.calls[0] as unknown[])[0] as Record<string, unknown>;
    expect(sent['guardRequireMfa']).toBeUndefined();
    expect(sent['emailMfaEnabled']).toBeUndefined();
    expect(sent['maxPwdAttempts']).toBe(5);
    fixture.destroy();
  });

  it('informa cuántas claves se recifraron y recuerda conservar la KEK anterior', () => {
    const { component, fixture, api } = setup('keys');
    component.busy.set(false);
    api.rewrapExistingSigningKeys.mockReturnValue(of({ encrypted: 2 }));
    vi.stubGlobal(
      'confirm',
      vi.fn(() => true),
    );

    component.rewrapExistingSigningKeys();

    expect(api.rewrapExistingSigningKeys).toHaveBeenCalledOnce();
    expect(component.keysNotice()).toContain('2 claves recifradas');
    expect(component.keysNotice()).toContain('outbox quede vacío');
    expect(component.rewrapBusy()).toBe(false);
    fixture.destroy();
  });

  it('muestra errores de conflicto sin reintentar el rewrap', () => {
    const { component, fixture, api } = setup('keys');
    component.busy.set(false);
    api.rewrapExistingSigningKeys.mockReturnValue(
      throwError(
        () =>
          new HttpErrorResponse({
            status: 409,
            error: { detail: 'Signing key key-1 cannot be opened with the configured keys' },
          }),
      ),
    );
    vi.stubGlobal(
      'confirm',
      vi.fn(() => true),
    );

    component.rewrapExistingSigningKeys();

    expect(component.keysError()).toContain('key-1');
    expect(api.rewrapExistingSigningKeys).toHaveBeenCalledOnce();
    expect(component.rewrapBusy()).toBe(false);
    fixture.destroy();
  });

  it('lista las reglas de composición activadas para avisar de que bajan el nivel ASVS', () => {
    const { component } = setup('password');
    const off = {
      pwdRequireUpper: false,
      pwdRequireLower: false,
      pwdRequireDigit: false,
      pwdRequireSymbol: false,
    };
    expect(component.compositionRules(off as never)).toEqual([]);
    expect(
      component.compositionRules({
        ...off,
        pwdRequireUpper: true,
        pwdRequireSymbol: true,
      } as never),
    ).toEqual(['mayúscula', 'símbolo']);
  });
});
