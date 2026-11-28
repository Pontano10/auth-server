import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { AppWebhookPanelComponent } from './app-webhook-panel.component';

describe('Webhook de eventos de usuario', () => {
  const api = { getAppWebhook: vi.fn(), setAppWebhook: vi.fn(), rotateAppWebhookSecret: vi.fn() };
  const off = { enabled: false, url: null, hasSecret: false, secretRotatedAt: null };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup() {
    const f = TestBed.createComponent(AppWebhookPanelComponent);
    f.componentRef.setInput('appCode', 'MARKETPLACE');
    f.detectChanges();
    return f;
  }
  const q = (f: { nativeElement: HTMLElement }, id: string) =>
    f.nativeElement.querySelector(`[data-testid=${id}]`) as HTMLElement | null;

  it('no se puede activar sin URL', () => {
    api.getAppWebhook.mockReturnValue(of(off));
    const f = setup();
    expect(api.getAppWebhook).toHaveBeenCalledWith('MARKETPLACE');
    expect(q(f, 'webhook-state')?.textContent).toContain('apagado');
    expect((q(f, 'webhook-save') as HTMLButtonElement).disabled).toBe(true);
    expect(q(f, 'webhook-rotate')).toBeNull();
  });

  it('al activar muestra el primer secreto una sola vez y deja de mostrarlo al cerrarlo', () => {
    api.getAppWebhook.mockReturnValue(of(off));
    api.setAppWebhook.mockReturnValue(
      of({
        enabled: true,
        url: 'https://h.example/in',
        hasSecret: true,
        secretRotatedAt: 'x',
        secret: 'whsec_abc',
      }),
    );
    const f = setup();
    f.componentInstance.url.set('https://h.example/in');
    f.detectChanges();
    q(f, 'webhook-save')!.click();
    f.detectChanges();
    expect(api.setAppWebhook).toHaveBeenCalledWith(
      'MARKETPLACE',
      true,
      'https://h.example/in',
      false,
    );
    expect(q(f, 'webhook-secret')?.textContent).toContain('whsec_abc');
    expect(q(f, 'webhook-state')?.textContent).toContain('activo');
    (f.nativeElement.querySelector('[data-testid=webhook-secret-dismiss]') as HTMLElement).click();
    f.detectChanges();
    expect(q(f, 'webhook-secret')).toBeNull();
    expect(f.componentInstance.state()?.secret).toBeNull();
  });

  it('conserva y envía la opción de eventos de roles', () => {
    const on = {
      enabled: true,
      url: 'https://h.example/in',
      hasSecret: true,
      secretRotatedAt: 'x',
      roleEvents: true,
    };
    api.getAppWebhook.mockReturnValue(of(on));
    api.setAppWebhook.mockReturnValue(of({ ...on, roleEvents: false }));
    const f = setup();
    f.detectChanges();
    const box = q(f, 'webhook-role-events') as HTMLInputElement;
    expect(f.componentInstance.roleEvents()).toBe(true);
    expect(box.getAttribute('aria-describedby')).toBe('webhook-role-events-hint');
    f.componentInstance.roleEvents.set(false);
    q(f, 'webhook-save')!.click();
    f.detectChanges();
    expect(api.setAppWebhook).toHaveBeenCalledWith(
      'MARKETPLACE',
      true,
      'https://h.example/in',
      false,
    );
    expect(f.componentInstance.roleEvents()).toBe(false);
  });

  it('rotar muestra el secreto nuevo y la vigencia del anterior', () => {
    api.getAppWebhook.mockReturnValue(
      of({ enabled: true, url: 'https://h.example/in', hasSecret: true, secretRotatedAt: 'x' }),
    );
    api.rotateAppWebhookSecret.mockReturnValue(
      of({ secret: 'whsec_new', previousValidUntil: '2026-11-19T10:00:00Z' }),
    );
    const f = setup();
    q(f, 'webhook-rotate')!.click();
    f.detectChanges();
    expect(q(f, 'webhook-secret')?.textContent).toContain('whsec_new');
    // Shown as a local date, not the raw ISO string.
    expect(f.nativeElement.textContent).toContain('19/11/2026');
    expect(f.nativeElement.textContent).not.toContain('2026-11-19T');
  });

  it('un destino no permitido se explica y no deja secreto en pantalla', () => {
    api.getAppWebhook.mockReturnValue(of(off));
    api.setAppWebhook.mockReturnValue(throwError(() => new Error('x')));
    const f = setup();
    f.componentInstance.url.set('http://no.example');
    f.detectChanges();
    q(f, 'webhook-save')!.click();
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
    expect(q(f, 'webhook-secret')).toBeNull();
    expect(f.componentInstance.busy()).toBe(false);
  });
});
