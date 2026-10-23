import { createPortalConfig } from './portal-config';

describe('Configuración por despliegue', () => {
  const origin = 'https://identity.example';
  it('deriva el BFF y su API del prefijo publicado en base href', () => {
    const config = createPortalConfig(origin, `${origin}/identity/portal-admin/`);
    expect(config.portalPath).toBe('/identity/portal-admin');
    expect(config.bffBase).toBe(`${origin}/identity/bff/portal-admin`);
    expect(config.apiBase).toBe(`${origin}/identity/bff/portal-admin/api`);
  });
  it('acepta un BFF y una marca explícitos en el mismo origen', () => {
    const config = createPortalConfig(origin, `${origin}/portal-admin/`, {
      bffBase: `${origin}/bff`,
      brandName: 'Mi organización',
    });
    expect(config.apiBase).toBe(`${origin}/bff/api`);
    expect(config.brandName).toBe('Mi organización');
  });
  for (const field of ['bffBase', 'apiBase', 'transportOrigin'] as const) {
    it(`rechaza un ${field} que pueda enviar datos a otro origen`, () => {
      expect(() =>
        createPortalConfig(origin, `${origin}/portal-admin/`, {
          [field]: 'https://other.example/steal',
        }),
      ).toThrow();
    });
  }
  it('requiere una marca no vacía', () => {
    expect(() =>
      createPortalConfig(origin, `${origin}/portal-admin/`, { brandName: ' ' }),
    ).toThrow();
  });
});
