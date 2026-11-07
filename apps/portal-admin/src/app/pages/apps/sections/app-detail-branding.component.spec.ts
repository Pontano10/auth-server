import { brandingProblem } from './app-detail-branding.component';

describe('Marca por aplicación', () => {
  it('acepta una marca vacía o correcta', () => {
    expect(brandingProblem({})).toBeNull();
    expect(brandingProblem({ title: 'Acme', color: '#1d4f91', message: 'Hola' })).toBeNull();
  });

  it('rechaza color mal formado y textos demasiado largos', () => {
    expect(brandingProblem({ color: 'rojo' })).toContain('#rrggbb');
    expect(brandingProblem({ title: 'x'.repeat(81) })).toContain('80');
    expect(brandingProblem({ message: 'x'.repeat(281) })).toContain('280');
  });

  it('acepta es o en como idioma y rechaza otros', () => {
    expect(brandingProblem({ lang: 'en' })).toBeNull();
    expect(brandingProblem({ lang: '' })).toBeNull();
    expect(brandingProblem({ lang: 'fr' })).toContain('idioma');
  });
});
