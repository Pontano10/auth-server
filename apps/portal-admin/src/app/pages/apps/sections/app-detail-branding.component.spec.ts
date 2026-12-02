import { TestBed } from '@angular/core/testing';
import { of, Subject } from 'rxjs';
import { AdminApiService } from '../../../services/admin-api.service';
import { AppDetailBrandingComponent, brandingProblem } from './app-detail-branding.component';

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

  it('valida los colores de cada tema y el pie', () => {
    expect(
      brandingProblem({ palette: { light: { band: '#2b230d' } }, footer: '© 2026 Acme' }),
    ).toBeNull();
    expect(brandingProblem({ palette: { dark: { accent: 'oro' } } })).toContain(
      'Botones (tema oscuro)',
    );
    expect(brandingProblem({ footer: 'x'.repeat(81) })).toContain('pie');
  });

  it('acepta es o en como idioma y rechaza otros', () => {
    expect(brandingProblem({ lang: 'en' })).toBeNull();
    expect(brandingProblem({ lang: '' })).toBeNull();
    expect(brandingProblem({ lang: 'fr' })).toContain('idioma');
  });

  it('valida los textos por idioma con los mismos límites', () => {
    expect(brandingProblem({ texts: { en: { title: 'Shop', message: 'Sign in' } } })).toBeNull();
    expect(brandingProblem({ texts: { en: { title: 'x'.repeat(81) } } })).toContain('inglés');
    expect(brandingProblem({ texts: { es: { message: 'x'.repeat(281) } } })).toContain('español');
    expect(brandingProblem({ texts: { es: { title: null, message: null } } })).toBeNull();
  });

  describe('pantalla', () => {
    const api = { appBranding: vi.fn(), saveAppBranding: vi.fn() };

    beforeEach(() => {
      vi.resetAllMocks();
      TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
    });
    afterEach(() => TestBed.resetTestingModule());

    it('carga y guarda el título y el mensaje de cada idioma', () => {
      api.appBranding.mockReturnValue(
        of({ title: 'Tienda', texts: { en: { title: 'Shop', message: 'Sign in' } } }),
      );
      const fixture = TestBed.createComponent(AppDetailBrandingComponent);
      fixture.componentRef.setInput('appCode', 'COMPRAS');
      fixture.detectChanges();
      const c = fixture.componentInstance;
      expect(c.texts.en).toEqual({ title: 'Shop', message: 'Sign in' });
      expect(c.texts.es).toEqual({ title: '', message: '' });
      expect(fixture.nativeElement.textContent).toContain('Mensaje en inglés');

      c.texts.es.message = 'Entra';
      api.saveAppBranding.mockReturnValue(of({ title: 'Tienda' }));
      c.save();
      expect(api.saveAppBranding).toHaveBeenCalledWith(
        'COMPRAS',
        expect.objectContaining({
          texts: { es: { title: '', message: 'Entra' }, en: { title: 'Shop', message: 'Sign in' } },
        }),
      );
      expect(c.texts.en).toEqual({ title: '', message: '' });
    });

    it('muestra la marca guardada cuando la respuesta llega después de pintar', async () => {
      const answer = new Subject<Record<string, unknown>>();
      api.appBranding.mockReturnValue(answer);
      const fixture = TestBed.createComponent(AppDetailBrandingComponent);
      fixture.componentRef.setInput('appCode', 'COMPRAS');
      fixture.detectChanges();
      answer.next({ title: 'STARGOLD', color: '#172a45' });
      await fixture.whenStable();
      const inputs = fixture.nativeElement.querySelectorAll(
        'input.input',
      ) as NodeListOf<HTMLInputElement>;
      expect(inputs[0].value).toBe('STARGOLD');
      expect(inputs[1].value).toBe('#172a45');
    });

    it('carga y guarda la paleta y el pie, enviando solo los colores rellenos', () => {
      api.appBranding.mockReturnValue(
        of({ palette: { dark: { accent: '#d4a62f' } }, footer: '© 2026 Acme' }),
      );
      const fixture = TestBed.createComponent(AppDetailBrandingComponent);
      fixture.componentRef.setInput('appCode', 'COMPRAS');
      fixture.detectChanges();
      const c = fixture.componentInstance;
      expect(c.palette.dark.accent).toBe('#d4a62f');
      expect(c.palette.light.band).toBe('');
      expect(c.footer).toBe('© 2026 Acme');
      expect(fixture.nativeElement.textContent).toContain('Colores del tema oscuro');

      c.palette.light.band = ' #2b230d ';
      c.palette.dark.accent = '';
      c.footer = '';
      api.saveAppBranding.mockReturnValue(of({}));
      c.save();
      expect(api.saveAppBranding).toHaveBeenCalledWith(
        'COMPRAS',
        expect.objectContaining({ palette: { light: { band: '#2b230d' } }, footer: '' }),
      );
    });

    it('no envía un texto por idioma demasiado largo', () => {
      api.appBranding.mockReturnValue(of({}));
      const fixture = TestBed.createComponent(AppDetailBrandingComponent);
      fixture.componentRef.setInput('appCode', 'COMPRAS');
      fixture.detectChanges();
      fixture.componentInstance.texts.en.title = 'x'.repeat(81);
      fixture.componentInstance.save();
      expect(api.saveAppBranding).not.toHaveBeenCalled();
      expect(fixture.componentInstance.error()).toContain('inglés');
    });
  });
});
