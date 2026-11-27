import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { EmailLoginScopesComponent } from './email-login-scopes.component';

describe('Código por correo por ámbito', () => {
  const api = {
    emailLoginScopes: vi.fn(),
    saveEmailLoginScope: vi.fn(),
    clearEmailLoginScope: vi.fn(),
    emailMfaScopes: vi.fn(),
    saveEmailMfaScope: vi.fn(),
    clearEmailMfaScope: vi.fn(),
  };

  beforeEach(() => {
    vi.resetAllMocks();
    api.emailLoginScopes.mockReturnValue(of([{ scope: 'app', code: 'SOPORTE', enabled: false }]));
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  it('lista las excepciones y las quita', () => {
    api.clearEmailLoginScope.mockReturnValue(of(undefined));
    const f = TestBed.createComponent(EmailLoginScopesComponent);
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('SOPORTE');
    expect(f.nativeElement.textContent).toContain('apagado');
    f.componentInstance.clear({ scope: 'app', code: 'SOPORTE', enabled: false });
    expect(api.clearEmailLoginScope).toHaveBeenCalledWith('app', 'SOPORTE');
  });

  it('añade una excepción con lo elegido y no hace nada sin código', () => {
    api.saveEmailLoginScope.mockReturnValue(of({}));
    const f = TestBed.createComponent(EmailLoginScopesComponent);
    f.detectChanges();
    const c = f.componentInstance;
    c.add();
    expect(api.saveEmailLoginScope).not.toHaveBeenCalled();
    const el = f.nativeElement as HTMLElement;
    const [scope, , value] = Array.from(el.querySelectorAll('select, input')) as (
      HTMLSelectElement | HTMLInputElement
    )[];
    scope.value = 'client';
    scope.dispatchEvent(new Event('change'));
    const code = el.querySelector('input') as HTMLInputElement;
    code.value = ' mi-cliente ';
    code.dispatchEvent(new Event('input'));
    value.value = 'on';
    value.dispatchEvent(new Event('change'));
    c.add();
    expect(api.saveEmailLoginScope).toHaveBeenCalledWith({
      scope: 'client',
      code: 'mi-cliente',
      enabled: true,
    });
  });

  it('muestra el error del servidor', () => {
    api.emailLoginScopes.mockReturnValue(throwError(() => new Error('fallo')));
    const f = TestBed.createComponent(EmailLoginScopesComponent);
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).not.toBeNull();
  });

  it('con kind="mfa" gestiona las excepciones del correo como segundo paso', () => {
    api.emailMfaScopes.mockReturnValue(of([{ scope: 'client', code: 'erp', enabled: false }]));
    api.clearEmailMfaScope.mockReturnValue(of(undefined));
    const f = TestBed.createComponent(EmailLoginScopesComponent);
    f.componentRef.setInput('kind', 'mfa');
    f.detectChanges();
    expect(api.emailLoginScopes).not.toHaveBeenCalled();
    expect(f.nativeElement.textContent).toContain('erp');
    f.componentInstance.clear({ scope: 'client', code: 'erp', enabled: false });
    expect(api.clearEmailMfaScope).toHaveBeenCalledWith('client', 'erp');
    expect(api.clearEmailLoginScope).not.toHaveBeenCalled();
  });

  it('sin excepciones lo dice y en el segundo factor habla de aceptado o no aceptado', () => {
    api.emailMfaScopes.mockReturnValue(of([]));
    const empty = TestBed.createComponent(EmailLoginScopesComponent);
    empty.componentInstance.kind = 'mfa';
    empty.detectChanges();
    expect(empty.nativeElement.querySelector('[data-testid="no-exceptions"]')).not.toBeNull();
    expect(empty.nativeElement.textContent).toContain('No aceptado');
    api.emailMfaScopes.mockReturnValue(of([{ scope: 'client', code: 'web', enabled: false }]));
    const one = TestBed.createComponent(EmailLoginScopesComponent);
    one.componentInstance.kind = 'mfa';
    one.detectChanges();
    expect(one.nativeElement.textContent).toContain('no aceptado');
    expect(one.nativeElement.querySelector('[data-testid="no-exceptions"]')).toBeNull();
  });
});
