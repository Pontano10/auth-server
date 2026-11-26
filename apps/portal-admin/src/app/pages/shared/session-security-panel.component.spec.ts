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
    expect(put).toHaveBeenCalledWith('client', 'web', { maxSeconds: 43200, idleSeconds: null });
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
});
