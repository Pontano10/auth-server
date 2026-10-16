import { createPortalConfig } from './portal-config';

describe('Configuración por despliegue', () => {
  const origin = 'https://identity.example';
  it('deriva las rutas del prefijo publicado en base href', () => {
    const config = createPortalConfig(origin, `${origin}/identity/portal-admin/`, false);
    expect(config.issuer).toBe(`${origin}/identity`);
    expect(config.redirectUri).toBe(`${origin}/identity/portal-admin/auth/callback`);
    expect(config.apiBase).toBe(`${origin}/identity/admin`);
  });
  it('acepta cliente, emisor y marca explícitos', () => {
    const config = createPortalConfig(origin, `${origin}/portal-admin/`, false, {
      clientId: 'custom-spa',
      issuer: origin,
      brandName: 'Mi organización',
    });
    expect(config.clientId).toBe('custom-spa');
    expect(config.issuer).toBe(origin);
    expect(config.brandName).toBe('Mi organización');
  });
  for (const field of [
    'apiBase',
    'redirectUri',
    'postLogoutRedirectUri',
    'transportOrigin',
  ] as const) {
    it(`rechaza un ${field} que pueda enviar datos a otro origen`, () => {
      expect(() =>
        createPortalConfig(origin, `${origin}/portal-admin/`, false, {
          [field]: 'https://other.example/steal',
        }),
      ).toThrow();
    });
  }
  it('requiere openid y una marca no vacía', () => {
    expect(() =>
      createPortalConfig(origin, `${origin}/portal-admin/`, false, { scope: 'profile' }),
    ).toThrow();
    expect(() =>
      createPortalConfig(origin, `${origin}/portal-admin/`, false, { brandName: ' ' }),
    ).toThrow();
  });
});
