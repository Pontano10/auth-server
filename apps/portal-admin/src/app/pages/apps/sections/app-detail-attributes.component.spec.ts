import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService, AttributeDefinition } from '../../../services/admin-api.service';
import { AppDetailAttributesComponent } from './app-detail-attributes.component';

describe('Atributos de una aplicación', () => {
  const def: AttributeDefinition = {
    id: 1,
    appCode: 'COMPRAS',
    key: 'department',
    label: 'Departamento',
    type: 'STRING',
  };
  const api = {
    attributeDefinitions: vi.fn(),
    createAttribute: vi.fn(),
    renameAttribute: vi.fn(),
    deleteAttribute: vi.fn(),
    setAttributeDefault: vi.fn(),
    listClients: vi.fn(),
    clientAttributes: vi.fn(),
    setClientAttribute: vi.fn(),
  };

  beforeEach(() => {
    vi.resetAllMocks();
    api.attributeDefinitions.mockReturnValue(of([def]));
    api.listClients.mockReturnValue(of([]));
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });

  function setup() {
    const fixture = TestBed.createComponent(AppDetailAttributesComponent);
    fixture.componentRef.setInput('appCode', 'COMPRAS');
    fixture.detectChanges();
    return fixture;
  }

  it('lista los atributos con su tipo y clave', () => {
    const f = setup();
    expect(api.attributeDefinitions).toHaveBeenCalledWith('COMPRAS');
    expect(f.nativeElement.textContent).toContain('Departamento');
    expect(f.nativeElement.textContent).toContain('Texto');
    expect(f.nativeElement.textContent).toContain('department');
  });

  it('crea, renombra y elimina', () => {
    api.createAttribute.mockReturnValue(of(def));
    api.renameAttribute.mockReturnValue(of(def));
    api.deleteAttribute.mockReturnValue(of(undefined));
    const f = setup();
    const c = f.componentInstance;
    c.label = 'Nº';
    c.key = 'employee_number';
    c.type = 'NUMBER';
    c.save();
    expect(api.createAttribute).toHaveBeenCalledWith('COMPRAS', {
      key: 'employee_number',
      label: 'Nº',
      type: 'NUMBER',
    });
    expect(c.label).toBe('');
    expect(api.setAttributeDefault).not.toHaveBeenCalled();
    c.startRename(def);
    expect(c.editing()).toBe(def);
    c.label = 'Área';
    c.save();
    expect(api.renameAttribute).toHaveBeenCalledWith('COMPRAS', 1, 'Área');
    expect(api.setAttributeDefault).not.toHaveBeenCalled();
    api.setAttributeDefault.mockReturnValue(of({ ...def, defaultValue: 'Compras' }));
    c.startRename(def);
    c.defaultValue = ' Compras ';
    c.save();
    expect(api.setAttributeDefault).toHaveBeenCalledWith('COMPRAS', 1, 'Compras');
    vi.spyOn(window, 'confirm').mockReturnValueOnce(false);
    c.remove(def);
    expect(api.deleteAttribute).not.toHaveBeenCalled();
    vi.spyOn(window, 'confirm').mockReturnValueOnce(true);
    c.remove(def);
    expect(api.deleteAttribute).toHaveBeenCalledWith('COMPRAS', 1);
  });

  it('muestra el error del servidor y avisa si no hay atributos', () => {
    api.attributeDefinitions.mockReturnValue(of([]));
    const f = setup();
    expect(f.nativeElement.textContent).toContain('Sin atributos');
    api.createAttribute.mockReturnValue(throwError(() => new Error('x')));
    f.componentInstance.label = 'x';
    f.componentInstance.key = 'x';
    f.componentInstance.save();
    expect(f.componentInstance.error()).toBeTruthy();
    expect(f.componentInstance.busy()).toBe(false);
    api.attributeDefinitions.mockReturnValue(throwError(() => new Error('x')));
    f.componentInstance.load();
    expect(f.componentInstance.error()).toBeTruthy();
  });

  it('muestra el valor por defecto y edita los valores por cliente', () => {
    api.attributeDefinitions.mockReturnValue(of([{ ...def, defaultValue: 'General' }]));
    api.listClients.mockReturnValue(of([{ clientId: 'compras-web' }]));
    api.clientAttributes.mockReturnValue(
      of([
        {
          defId: 1,
          appCode: 'COMPRAS',
          key: 'department',
          label: 'Departamento',
          type: 'STRING',
          value: null,
        },
      ]),
    );
    api.setClientAttribute.mockReturnValue(
      of({
        defId: 1,
        appCode: 'COMPRAS',
        key: 'department',
        label: 'Departamento',
        type: 'STRING',
        value: 'Web',
      }),
    );
    const f = setup();
    const c = f.componentInstance;
    expect(f.nativeElement.textContent).toContain('Por defecto: General');
    expect(f.nativeElement.textContent).toContain('Valores por cliente');
    c.selectClient('compras-web');
    expect(api.clientAttributes).toHaveBeenCalledWith('COMPRAS', 'compras-web');
    expect(c.placeholderFor(1)).toBe('Hereda: General');
    expect(c.placeholderFor(99)).toBe('Sin valor');
    c.drafts[1] = 'Web';
    c.saveClientValue(c.clientValues()[0]);
    expect(api.setClientAttribute).toHaveBeenCalledWith('COMPRAS', 'compras-web', 1, 'Web');
    expect(c.drafts[1]).toBe('Web');
    c.selectClient('');
    expect(c.clientValues()).toEqual([]);
  });
});
