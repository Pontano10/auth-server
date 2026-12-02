import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import { UserMenuComponent } from './user-menu.component';

describe('Menú de usuario de la cabecera', () => {
  function render() {
    const auth = {
      username: signal('ana'),
      userId: signal('user-1'),
      logout: vi.fn(async () => undefined),
    };
    TestBed.configureTestingModule({
      providers: [provideRouter([]), { provide: AuthService, useValue: auth }],
    });
    const fixture = TestBed.createComponent(UserMenuComponent);
    return { fixture, auth, element: fixture.nativeElement as HTMLElement };
  }

  it('muestra el nombre y abre el perfil y el cierre de sesión', async () => {
    const { fixture, auth, element } = render();
    await fixture.whenStable();
    const trigger = element.querySelector<HTMLButtonElement>('button.trigger')!;
    expect(trigger.textContent).toContain('ana');
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    trigger.click();
    await fixture.whenStable();
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    const profile = element.querySelector<HTMLAnchorElement>('a.item')!;
    expect(profile.textContent).toContain('Mi perfil');
    expect(profile.getAttribute('href')).toBe('/app/self');
    [...element.querySelectorAll<HTMLButtonElement>('button.item')]
      .find((b) => b.textContent?.includes('Cerrar sesión'))!
      .click();
    expect(auth.logout).toHaveBeenCalledOnce();
  });

  it('se cierra con Escape y al pulsar fuera', async () => {
    const { fixture, element } = render();
    const trigger = element.querySelector<HTMLButtonElement>('button.trigger')!;
    trigger.click();
    await fixture.whenStable();
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await fixture.whenStable();
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    trigger.click();
    await fixture.whenStable();
    document.body.click();
    await fixture.whenStable();
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
  });
});
