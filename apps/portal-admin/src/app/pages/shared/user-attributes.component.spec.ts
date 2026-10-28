import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService, UserAttributeValue } from '../../services/admin-api.service';
import { UserAttributesComponent } from './user-attributes.component';

describe('Atributos de un usuario', () => {
  const text: UserAttributeValue = {
    defId: 1,
    appCode: 'COMPRAS',
    key: 'department',
    label: 'Departamento',
    type: 'STRING',
    value: 'Compras',
  };
  const flag: UserAttributeValue = {
    ...text,
    defId: 2,
    key: 'contractor',
    label: 'Externo',
    type: 'BOOLEAN',
    value: null,
  };
  const num: UserAttributeValue = {
    ...text,
    defId: 3,
    key: 'n',
    label: 'Nº',
    type: 'NUMBER',
    value: '4',
  };
  const api = { userAttributes: vi.fn(), setUserAttribute: vi.fn() };

  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup() {
    const fixture = TestBed.createComponent(UserAttributesComponent);
    fixture.componentRef.setInput('userId', 'u-1');
    fixture.detectChanges();
    return fixture;
  }

  it('muestra cada atributo y avisa si no hay ninguno', () => {
    api.userAttributes.mockReturnValue(of([text, flag, num]));
    const f = setup();
    expect(f.nativeElement.textContent).toContain('Departamento');
    expect(f.nativeElement.querySelectorAll('select').length).toBe(1);
    expect(f.nativeElement.querySelector('input[type=number]')).toBeTruthy();
    api.userAttributes.mockReturnValue(of([]));
    expect(setup().nativeElement.textContent).toContain('define atributos');
  });

  it('solo guarda lo que ha cambiado y actualiza la fila', () => {
    api.userAttributes.mockReturnValue(of([text]));
    api.setUserAttribute.mockReturnValue(of({ ...text, value: 'Ventas' }));
    const f = setup();
    const c = f.componentInstance;
    expect(c.dirty(text)).toBe(false);
    c.draft(text, 'Ventas');
    expect(c.dirty(text)).toBe(true);
    c.save(text);
    expect(api.setUserAttribute).toHaveBeenCalledWith('u-1', 1, 'Ventas');
    expect(c.rows()[0].value).toBe('Ventas');
    c.draft(text, null);
    expect(c.dirty(c.rows()[0])).toBe(true);
    c.save(c.rows()[0]);
    expect(api.setUserAttribute).toHaveBeenLastCalledWith('u-1', 1, '');
  });

  it('enseña el error al fallar la carga o el guardado', () => {
    api.userAttributes.mockReturnValue(throwError(() => new Error('x')));
    const f = setup();
    expect(f.componentInstance.error()).toBeTruthy();
    api.userAttributes.mockReturnValue(of([text]));
    api.setUserAttribute.mockReturnValue(throwError(() => new Error('x')));
    const g = setup();
    g.componentInstance.save(text);
    expect(g.componentInstance.error()).toBeTruthy();
    expect(g.componentInstance.busy()).toBe(false);
  });
});
