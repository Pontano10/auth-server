import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { AdminApiService, ConfigDocument } from '../../services/admin-api.service';
import { ConfigTransferComponent } from './config-transfer.component';

const document_: ConfigDocument = {
  formato: 1,
  apps: [
    {
      code: 'BILLING',
      name: 'Facturación',
      clients: [
        { clientId: 'billing-spa', confidential: false },
        {
          clientId: 'billing-srv',
          confidential: true,
          tokenEndpointAuthMethod: 'client_secret_basic',
        },
      ],
    },
  ],
};

describe('Importar y exportar configuración', () => {
  function setup(importConfig: (...args: never[]) => unknown) {
    TestBed.configureTestingModule({
      providers: [{ provide: AdminApiService, useValue: { importConfig } }],
    });
    const fixture = TestBed.createComponent(ConfigTransferComponent);
    fixture.detectChanges();
    const file = new File([JSON.stringify(document_)], 'configuracion.json', {
      type: 'application/json',
    });
    return { fixture, file };
  }

  async function choose(fixture: ReturnType<typeof setup>['fixture'], file: File) {
    const input = (fixture.nativeElement as HTMLElement).querySelector('input[type=file]')!;
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    input.dispatchEvent(new Event('change'));
    await fixture.whenStable();
    fixture.detectChanges();
  }

  it('muestra la vista previa sin aplicar y pide secreto solo a los clientes confidenciales', async () => {
    const importConfig = vi.fn(() =>
      of({
        aplicado: false,
        ok: true,
        acciones: [
          { tipo: 'APP', clave: 'BILLING', accion: 'CREAR' },
          { tipo: 'ROL', clave: 'BILLING/reader', accion: 'SIN_CAMBIOS' },
        ],
      }),
    );
    const { fixture, file } = setup(importConfig);
    await choose(fixture, file);

    expect(importConfig).toHaveBeenCalledTimes(1);
    expect((importConfig.mock.calls as unknown[][])[0][2]).toBe(false);
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('1 por crear, 0 por actualizar, 1 sin cambios');
    expect(text).toContain('Secreto de billing-srv');
    expect(text).not.toContain('Secreto de billing-spa');
  });

  it('no deja aplicar cuando el servidor rechaza el documento', async () => {
    const importConfig = vi.fn(() =>
      of({ aplicado: false, ok: false, acciones: [], error: 'El secreto es obligatorio' }),
    );
    const { fixture, file } = setup(importConfig);
    await choose(fixture, file);

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('No se puede importar: El secreto es obligatorio');
    const apply = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('button'),
    ).find((b) => b.textContent?.includes('Aplicar cambios')) as HTMLButtonElement;
    expect(apply.disabled).toBe(true);
  });

  it('rechaza un fichero que no es una exportación', async () => {
    const importConfig = vi.fn(() => of());
    const { fixture } = setup(importConfig);
    await choose(fixture, new File(['no es json'], 'x.json'));
    expect(importConfig).not.toHaveBeenCalled();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('no es una exportación');
  });
});
