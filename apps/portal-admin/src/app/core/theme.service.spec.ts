import { TestBed } from '@angular/core/testing';
import { ThemePickerComponent } from './theme-picker.component';
import { ThemeService } from './theme.service';

describe('ThemeService', () => {
  let systemChange: ((change: { matches: boolean }) => void) | undefined;
  const root = () => document.documentElement.dataset;
  const system = (dark: boolean) =>
    vi.stubGlobal(
      'matchMedia',
      vi.fn().mockReturnValue({
        matches: dark,
        addEventListener: (_: string, listener: (change: { matches: boolean }) => void) =>
          (systemChange = listener),
      }),
    );

  beforeEach(() => {
    localStorage.clear();
    delete root()['mode'];
    delete root()['theme'];
    systemChange = undefined;
    system(false);
  });
  afterEach(() => vi.unstubAllGlobals());

  it('follows the system by default and uses the construk theme', () => {
    const service = TestBed.inject(ThemeService);
    TestBed.tick();
    expect(service.mode()).toBe('auto');
    expect(root()['mode']).toBe('light');
    expect(root()['theme']).toBe('construk');

    systemChange!({ matches: true });
    TestBed.tick();
    expect(root()['mode']).toBe('dark');
  });

  it('remembers the choice and ignores unknown stored values', () => {
    localStorage.setItem('portal.mode', 'dark');
    localStorage.setItem('portal.theme', 'nope');
    const service = TestBed.inject(ThemeService);
    TestBed.tick();
    expect(root()['mode']).toBe('dark');
    expect(service.theme()).toBe('construk');

    service.setMode('light');
    service.setTheme('mar');
    TestBed.tick();
    expect(root()['mode']).toBe('light');
    expect(root()['theme']).toBe('mar');
    expect(localStorage.getItem('portal.mode')).toBe('light');
    expect(localStorage.getItem('portal.theme')).toBe('mar');
  });

  it('still works when storage is blocked', () => {
    const get = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    const set = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    const service = TestBed.inject(ThemeService);
    service.setMode('dark');
    service.setTheme('grafito');
    TestBed.tick();
    expect(root()['mode']).toBe('dark');
    expect(root()['theme']).toBe('grafito');
    get.mockRestore();
    set.mockRestore();
  });

  it('the picker opens from its button and switches mode and theme', async () => {
    const fixture = TestBed.createComponent(ThemePickerComponent);
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;
    const trigger = element.querySelector<HTMLButtonElement>(
      'button[aria-controls="theme-panel"]',
    )!;
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(element.querySelectorAll('input[type=radio]').length).toBe(0);
    trigger.click();
    await fixture.whenStable();
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    // Native radios: one Tab stop per group and arrow keys come from the browser.
    const radios = [...element.querySelectorAll<HTMLInputElement>('input[type=radio]')];
    expect(radios.length).toBe(7);
    expect(new Set(radios.map((radio) => radio.name)).size).toBe(2);

    const byLabel = (text: string) =>
      radios.find((radio) => radio.parentElement?.textContent?.trim() === text)!;
    byLabel('Noche').click();
    byLabel('Granado').click();
    await fixture.whenStable();
    expect(root()['mode']).toBe('dark');
    expect(root()['theme']).toBe('granado');
    expect(byLabel('Granado').checked).toBe(true);

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await fixture.whenStable();
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
  });
});
