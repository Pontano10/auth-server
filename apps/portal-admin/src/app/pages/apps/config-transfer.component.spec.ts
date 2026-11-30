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

  it('enseña las cuentas que se quedarían fuera y solo aplica aceptando ese número', async () => {
    const importConfig = vi.fn((...args: unknown[]) =>
      of({
        aplicado: !!args[2],
        ok: true,
        acciones: [{ tipo: 'MFA', clave: 'client:billing-spa', accion: 'ACTUALIZAR' }],
        mfa: {
          afectadas: 2,
          yaBloqueadas: 0,
          incluyeTuCuenta: false,
          teDejaFuera: false,
          dejaSinSuperadmin: false,
          cuentasRevisadas: 5,
          cuentas: ['ana', 'luis'],
          huella: 'abc',
        },
      }),
    );
    const { fixture, file } = setup(importConfig as never);
    await choose(fixture, file);
    const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('2 cuentas no podrán entrar');
    expect(root.textContent).toContain('Verificación en dos pasos');
    expect(Array.from(root.querySelectorAll('.accounts li')).map((li) => li.textContent)).toEqual([
      'ana',
      'luis',
    ]);
    const apply = Array.from(root.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Aplicar cambios'),
    ) as HTMLButtonElement;
    expect(apply.disabled).toBe(true);
    // The warning is announced and the disabled button says what is missing.
    expect(root.querySelector('#mfa-affected-title')?.getAttribute('role')).toBe('alert');
    expect(apply.getAttribute('aria-describedby')).toBe('apply-help');
    expect(root.querySelector('#apply-help')?.textContent).toContain('Importar igualmente');

    const accept = root.querySelector('#mfa-accept') as HTMLInputElement;
    expect(root.querySelector('label[for="mfa-accept"]')?.textContent).toContain('(2)');
    accept.click();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(apply.disabled).toBe(false);
    expect(apply.getAttribute('aria-describedby')).toBeNull();
    // A new preview clears the acceptance and says so.
    fixture.componentInstance.preview();
    fixture.detectChanges();
    expect(fixture.componentInstance.accepted()).toBe(false);
    expect(root.querySelector('.affected [role="status"]')?.textContent).toContain(
      'vuelve a marcar',
    );
    fixture.componentInstance.accept(true);
    fixture.detectChanges();
    expect(root.querySelector('.affected [role="status"]')).toBeNull();
    apply.click();
    const call = (importConfig.mock.calls as unknown[][])[2];
    expect(call[2]).toBe(true);
    expect(call[3]).toBe(2);
    // The exact reviewed list travels too: a different set is refused (P2.28).
    expect(call[4]).toBe('abc');
  });

  it('rechaza un fichero que no es una exportación', async () => {
    const importConfig = vi.fn(() => of());
    const { fixture } = setup(importConfig);
    await choose(fixture, new File(['no es json'], 'x.json'));
    expect(importConfig).not.toHaveBeenCalled();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('no es una exportación');
  });
});
