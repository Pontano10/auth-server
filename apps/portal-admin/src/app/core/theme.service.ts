import { DOCUMENT } from '@angular/common';
import { Injectable, computed, effect, inject, signal } from '@angular/core';

export type Mode = 'auto' | 'light' | 'dark';

export const MODES: { id: Mode; label: string }[] = [
  { id: 'light', label: 'Día' },
  { id: 'dark', label: 'Noche' },
  { id: 'auto', label: 'Auto' },
];

/** Colour themes; each one has a light and a dark set of tokens in styles.css. */
export const THEMES = [
  { id: 'construk', label: 'Construk' },
  { id: 'mar', label: 'Mar' },
  { id: 'granado', label: 'Granado' },
  { id: 'grafito', label: 'Grafito' },
] as const;

export type Theme = (typeof THEMES)[number]['id'];

const MODE_KEY = 'portal.mode';
const THEME_KEY = 'portal.theme';

/**
 * The look this person chose in this browser: mode (day, night or the system's) and colour theme.
 * It only writes data-mode and data-theme on <html>; public/theme-init.js repeats the read
 * before the first paint.
 */
@Injectable({ providedIn: 'root' })
export class ThemeService {
  private readonly document = inject(DOCUMENT);
  private readonly system = this.document.defaultView?.matchMedia?.('(prefers-color-scheme: dark)');
  private readonly systemDark = signal(this.system?.matches ?? false);

  readonly mode = signal<Mode>(this.read(MODE_KEY, ['auto', 'light', 'dark'], 'auto'));
  readonly theme = signal<Theme>(
    this.read(
      THEME_KEY,
      THEMES.map((theme) => theme.id),
      'construk',
    ),
  );
  /** What is actually shown: `auto` follows the system. */
  readonly dark = computed(() =>
    this.mode() === 'auto' ? this.systemDark() : this.mode() === 'dark',
  );

  constructor() {
    this.system?.addEventListener?.('change', (change) => this.systemDark.set(change.matches));
    effect(() => {
      const root = this.document.documentElement;
      root.dataset['mode'] = this.dark() ? 'dark' : 'light';
      root.dataset['theme'] = this.theme();
    });
  }

  setMode(mode: Mode): void {
    this.mode.set(mode);
    this.write(MODE_KEY, mode);
  }

  setTheme(theme: Theme): void {
    this.theme.set(theme);
    this.write(THEME_KEY, theme);
  }

  private read<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
    try {
      const value = this.document.defaultView?.localStorage.getItem(key) as T | null;
      return value !== null && allowed.includes(value) ? value : fallback;
    } catch {
      return fallback;
    }
  }

  private write(key: string, value: string): void {
    try {
      this.document.defaultView?.localStorage.setItem(key, value);
    } catch {
      // Without storage the choice lasts for this tab only.
    }
  }
}
