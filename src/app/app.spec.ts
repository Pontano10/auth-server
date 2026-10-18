import { TestBed } from '@angular/core/testing';
import { signal } from '@angular/core';
import { provideRouter } from '@angular/router';
import { App } from './app';
import { AuthService } from './auth/auth.service';

describe('App', () => {
  const auth = {
    reauthenticationRequired: signal(false),
    busy: signal(false),
    login: vi.fn(async () => undefined),
  };
  beforeEach(async () => {
    auth.reauthenticationRequired.set(false);
    auth.login.mockClear();
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [provideRouter([]), { provide: AuthService, useValue: auth }],
    }).compileComponents();
  });

  it('should render router outlet', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    expect(compiled.querySelector('router-outlet')).toBeTruthy();
    expect(compiled.querySelector('.reauth-banner')).toBeNull();
  });

  it('ofrece reautenticación cuando el servidor la exige', () => {
    auth.reauthenticationRequired.set(true);
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    const banner = (fixture.nativeElement as HTMLElement).querySelector('.reauth-banner');
    expect(banner?.getAttribute('role')).toBe('status');
    banner?.querySelector('button')?.click();
    expect(auth.login).toHaveBeenCalledWith(true);
  });
});
