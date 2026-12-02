import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { AuthService } from '../auth/auth.service';
import { SessionTimeoutComponent } from './session-timeout.component';

describe('Aviso antes de que caduque la sesión', () => {
  const start = Date.parse('2026-12-02T10:00:00Z');
  function create(idleSeconds: number, absoluteAt: number, alive = true) {
    const auth = {
      isAuthenticated: signal(true),
      sessionLimits: signal({ idleSeconds }),
      sessionExpiresAt: signal(new Date(absoluteAt)),
      sharedActivity: () => start,
      reload: vi.fn().mockResolvedValue(alive),
      login: vi.fn(),
      sessionRevoked: vi.fn(),
    };
    TestBed.configureTestingModule({ providers: [{ provide: AuthService, useValue: auth }] });
    const fixture = TestBed.createComponent(SessionTimeoutComponent);
    fixture.detectChanges();
    return { fixture, auth, el: fixture.nativeElement as HTMLElement };
  }

  it('por inactividad avisa dos minutos antes y deja seguir con un clic', async () => {
    const { fixture, auth, el } = create(1800, start + 8 * 3600_000);
    fixture.componentInstance.tick(start + 27 * 60_000);
    fixture.detectChanges();
    expect(el.querySelector('[role=alert]')).toBeNull();

    fixture.componentInstance.tick(start + 29 * 60_000);
    fixture.detectChanges();
    expect(el.textContent).toContain('va a cerrarse por inactividad');
    el.querySelector<HTMLButtonElement>('button.primary')!.click();
    await fixture.whenStable();
    expect(auth.reload).toHaveBeenCalled();
  });

  it('por duración máxima solo informa y ofrece volver a entrar', () => {
    const { fixture, auth, el } = create(1800, start + 60_000);
    fixture.componentInstance.tick(start + 1_000);
    fixture.detectChanges();
    expect(el.textContent).toContain('duración máxima');
    el.querySelector<HTMLButtonElement>('button.primary')!.click();
    expect(auth.login).toHaveBeenCalled();
    el.querySelectorAll<HTMLButtonElement>('button')[1]!.click();
    fixture.detectChanges();
    expect(el.querySelector('[role=alert]')).toBeNull();
  });

  it('al llegar la hora pregunta al servidor antes de cerrar', async () => {
    const { fixture, auth } = create(60, start + 8 * 3600_000, false);
    fixture.componentInstance.tick(start + 61_000);
    await fixture.whenStable();
    await Promise.resolve();
    expect(auth.reload).toHaveBeenCalled();
    expect(auth.sessionRevoked).toHaveBeenCalled();
  });
});
