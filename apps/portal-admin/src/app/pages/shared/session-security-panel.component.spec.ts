import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { vi } from 'vitest';
import { HttpErrorResponse } from '@angular/common/http';
import { AdminApiService, SessionSecurityResponse } from '../../services/admin-api.service';
import { SessionSecurityPanelComponent } from './session-security-panel.component';

const view = (over: Partial<SessionSecurityResponse> = {}): SessionSecurityResponse => ({
  scope: 'client:web',
  ownMaxSeconds: null,
  ownIdleSeconds: 600,
  effectiveMaxSeconds: 86400,
  enforcedMaxSeconds: 86400,
  maxSource: 'APP',
  effectiveIdleSeconds: 600,
  idleSource: 'CLIENT',
  level: 'L2',
  nextLevel: 'L3',
  improvements: ['Reduce la duración máxima de la sesión de 1 día a 12 h o menos.'],
  warnings: ['Este cliente queda en L2, por debajo de L3 que daría el nivel superior.'],
  ownAppMaxSeconds: null,
  ownAppIdleSeconds: null,
  ownAccessSeconds: null,
  appMaxSetting: 0,
  appMaxSource: 'GLOBAL',
  effectiveAppMaxSeconds: 86400,
  appIdleSetting: 0,
  appIdleSource: 'GLOBAL',
  effectiveAppIdleSeconds: 600,
  effectiveAccessSeconds: 300,
  accessSource: 'GLOBAL',
  enforcedAccessSeconds: 300,
  profile: 'CUSTOM',
  ownProfile: 'CUSTOM',
  legacyTokenLifetimes: false,
  machine: false,
  ...over,
});

function setup(api: Partial<AdminApiService>, scope: 'global' | 'client' = 'client') {
  TestBed.configureTestingModule({
    imports: [SessionSecurityPanelComponent],
    providers: [{ provide: AdminApiService, useValue: api }],
  });
  const fixture = TestBed.createComponent(SessionSecurityPanelComponent);
  fixture.componentRef.setInput('scope', scope);
  fixture.componentRef.setInput('key', 'web');
  fixture.detectChanges();
  return fixture;
}

describe('SessionSecurityPanelComponent', () => {
  it('shows the level, where each value comes from, the warning and what to change', async () => {
    const get = vi.fn().mockReturnValue(of(view({ enforcedMaxSeconds: 3600 })));
    const fixture = setup({ getSessionSecurity: get });
    await fixture.whenStable();
    fixture.detectChanges();
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(get).toHaveBeenCalledWith('client', 'web');
    expect(text).toContain('Nivel L2');
    // Effective value, where it comes from, and the server ceiling that clips it.
    expect(text).toContain('Se aplica 1 h');
    expect(text).toContain('Limitado por el tope global');
    expect(text).toContain('El servidor no admite más de 1 h');
    expect(text).toContain('Se aplica 10 min');
    expect(text).toContain('Definido aquí');
    expect(text).toContain('por debajo de L3');
    expect(text).toContain('Para subir a L3');
    expect(text).toContain('Reduce la duración máxima');
    expect(fixture.componentInstance.idleMinutes).toBe(10);
    expect(fixture.componentInstance.maxHours).toBeNull();
    expect(fixture.componentInstance.rank()).toBe(2);
  });

  it('saves hours and minutes as seconds and an empty field as inherited', async () => {
    const put = vi.fn().mockReturnValue(of(view({ level: 'L3', nextLevel: null, warnings: [] })));
    const fixture = setup({ getSessionSecurity: () => of(view()), updateSessionSecurity: put });
    const cmp = fixture.componentInstance;
    cmp.maxHours = 12;
    cmp.idleMinutes = null;
    cmp.save();
    expect(put).toHaveBeenCalledWith('client', 'web', {
      maxSeconds: 43200,
      idleSeconds: null,
      appMaxSeconds: null,
      appIdleSeconds: null,
      accessSeconds: null,
    });
    fixture.detectChanges();
    expect(cmp.view()?.level).toBe('L3');
    expect(cmp.busy()).toBe(false);
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('nivel más alto');
  });

  it('shows a readable error when loading or saving fails', () => {
    const denied = throwError(() => new HttpErrorResponse({ status: 403 }));
    const fixture = setup({
      getSessionSecurity: () => denied,
      updateSessionSecurity: () => denied,
    });
    expect(fixture.componentInstance.error()).toContain('permisos');
    fixture.componentInstance.view.set(view());
    fixture.componentInstance.save();
    expect(fixture.componentInstance.error()).toContain('permisos');
    expect(fixture.componentInstance.busy()).toBe(false);
  });

  it('uses the global address without a key and formats odd durations', () => {
    const get = vi.fn().mockReturnValue(of(view({ scope: 'global' })));
    const fixture = setup({ getSessionSecurity: get }, 'global');
    expect(get).toHaveBeenCalledWith('global', 'web');
    expect(fixture.componentInstance.hours(5400)).toBe('90 min');
    expect(fixture.componentInstance.minutes(90)).toBe('90 s');
    expect(fixture.componentInstance.label('GLOBAL')).toBe('el nivel global');
  });

  it('previews the level of the typed values before saving and flags out-of-range ones', async () => {
    const fixture = setup({ getSessionSecurity: () => of(view({ ownIdleSeconds: null })) });
    await fixture.whenStable();
    const cmp = fixture.componentInstance;
    expect(cmp.dirty()).toBe(false);
    cmp.maxHours = 12;
    cmp.idleMinutes = 15;
    expect(cmp.dirty()).toBe(true);
    expect(cmp.preview()).toEqual({ level: 'L3' });
    cmp.maxHours = 1000;
    expect(cmp.maxError()).toContain('entre 1 y 720 horas');
    expect(cmp.preview()).toBeNull();
    cmp.maxHours = 48;
    cmp.idleMinutes = 45;
    expect(cmp.preview()).toEqual({ level: 'L1' });
  });

  it('cannot preview a blank field when the saved value overrides the inherited one', async () => {
    const fixture = setup({ getSessionSecurity: () => of(view({ ownMaxSeconds: 3600 })) });
    await fixture.whenStable();
    fixture.componentInstance.maxHours = null;
    expect(fixture.componentInstance.preview()).toBeNull();
  });

  it('picks a profile, fills the five values and explains what applies', async () => {
    const put = vi.fn().mockReturnValue(of(view({ profile: 'MOBILE_APP' })));
    const fixture = setup({ getSessionSecurity: () => of(view()), updateSessionSecurity: put });
    await fixture.whenStable();
    fixture.detectChanges();
    const cmp = fixture.componentInstance;
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('Personalizado: hay que volver a identificarse tras 24 h o 10 min');
    expect(text).toContain('La aplicación sigue dentro lo mismo');
    expect(text).toContain('Equilibrado');
    cmp.choose('MOBILE_APP');
    expect(cmp.profileChoice()).toBe('MOBILE_APP');
    expect(cmp.appMode).toBe('own');
    cmp.save();
    expect(put).toHaveBeenCalledWith('client', 'web', {
      maxSeconds: 43200,
      idleSeconds: 900,
      appMaxSeconds: 7776000,
      appIdleSeconds: 2592000,
      accessSeconds: 300,
    });
    cmp.choose('BALANCED');
    expect(cmp.request()).toMatchObject({
      appMaxSeconds: 0,
      appIdleSeconds: 0,
      accessSeconds: 300,
    });
    expect(cmp.profileChoice()).toBe('BALANCED');
    cmp.accessMinutes = 10;
    expect(cmp.profileChoice()).toBe('CUSTOM');
    cmp.choose('inherit');
    expect(cmp.profileChoice()).toBe('inherit');
    expect(cmp.request().accessSeconds).toBeNull();
    cmp.choose('CUSTOM');
    expect(cmp.maxHours).toBe(24);
    expect(cmp.accessMinutes).toBe(5);
    expect(cmp.appMode).toBe('same');
  });

  it('checks the application session and access token ranges', async () => {
    const fixture = setup({ getSessionSecurity: () => of(view()) });
    await fixture.whenStable();
    const cmp = fixture.componentInstance;
    cmp.appMode = 'own';
    expect(cmp.appMaxError()).toContain('Indica');
    cmp.appMaxHours = 3000;
    expect(cmp.appMaxError()).toContain('2160 horas');
    cmp.appMaxHours = 48;
    cmp.appIdleMinutes = 0.5;
    expect(cmp.appIdleError()).toContain('minutos');
    cmp.appIdleMinutes = null;
    expect(cmp.request().appIdleSeconds).toBe(0);
    cmp.accessMinutes = 2000;
    expect(cmp.accessError()).toContain('1440 minutos');
    expect(cmp.invalid()).toBe(true);
  });

  it('keeps the lifetimes of a client from before the profiles and shows only the token for a machine', async () => {
    const legacy = view({
      legacyTokenLifetimes: true,
      appMaxSetting: 2592000,
      appIdleSetting: 2592000,
      effectiveAccessSeconds: 900,
      accessSource: 'CLIENT',
    });
    const fixture = setup({ getSessionSecurity: () => of(legacy) });
    await fixture.whenStable();
    const cmp = fixture.componentInstance;
    expect(cmp.dirty()).toBe(false);
    expect(cmp.request()).toMatchObject({ appMaxSeconds: 2592000, accessSeconds: 900 });
    expect(cmp.profileChoice()).toBe('CUSTOM');

    TestBed.resetTestingModule();
    const machine = setup({
      getSessionSecurity: () => of(view({ machine: true, enforcedAccessSeconds: 600 })),
    });
    await machine.whenStable();
    machine.detectChanges();
    const text = (machine.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('Cliente de máquina: no hay sesión. El token de acceso dura 10 min.');
    expect(text).not.toContain('Alta seguridad');
    expect(text).not.toContain('Inicio único');
  });

  it('starts the global level from the values in use', async () => {
    const fixture = setup(
      {
        getSessionSecurity: () =>
          of(
            view({
              scope: 'global',
              ownMaxSeconds: 86400,
              ownIdleSeconds: 1800,
              profile: 'BALANCED',
            }),
          ),
      },
      'global',
    );
    await fixture.whenStable();
    const cmp = fixture.componentInstance;
    expect(cmp.appMode).toBe('same');
    expect(cmp.accessMinutes).toBe(5);
    expect(cmp.profileChoice()).toBe('BALANCED');
    expect(cmp.dirty()).toBe(false);
  });
});
