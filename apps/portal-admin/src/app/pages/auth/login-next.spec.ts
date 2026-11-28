import { LoginPageComponent } from './login-page.component';

describe('LoginPageComponent.nextFrom (P2.27)', () => {
  it('solo acepta rutas del portal', () => {
    expect(LoginPageComponent.nextFrom('?next=%2Fapp%2Fself%3Ftab%3Dsecurity')).toBe(
      '/app/self?tab=security',
    );
    expect(LoginPageComponent.nextFrom('?next=https%3A%2F%2Fevil.test')).toBeNull();
    expect(LoginPageComponent.nextFrom('?next=%2F%2Fevil.test')).toBeNull();
    expect(LoginPageComponent.nextFrom('?next=%2Fapp%2F%2Fevil.test')).toBeNull();
    expect(LoginPageComponent.nextFrom('')).toBeNull();
  });
});
