import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { MfaMethodsComponent } from './mfa-methods.component';

describe('Métodos de verificación en dos pasos de la propia cuenta', () => {
  const api = { totpStatus: vi.fn() };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup(emailVerified: boolean) {
    const fixture = TestBed.createComponent(MfaMethodsComponent);
    fixture.componentRef.setInput('userId', 'u1');
    fixture.componentRef.setInput('emailVerified', emailVerified);
    fixture.detectChanges();
    return fixture;
  }

  it('muestra cada método con su nivel y si está listo', () => {
    api.totpStatus.mockReturnValue(of({ enabled: true, pending: false }));
    const f = setup(true);
    const text = (f.nativeElement as HTMLElement).textContent ?? '';
    expect(api.totpStatus).toHaveBeenCalledWith('u1');
    expect(text).toContain('Nivel alto');
    expect(text).toContain('Configurada');
    expect(text).toContain('Próximamente');
    const email = f.componentInstance.methods().find((m) => m.id === 'email')!;
    expect(email.ready).toBe(true);
    expect(email.action).toBeUndefined();
  });

  it('lleva a donde se configura cada método', () => {
    api.totpStatus.mockReturnValue(throwError(() => new Error('x')));
    const f = setup(false);
    const seen: string[] = [];
    f.componentInstance.goto.subscribe((t) => seen.push(t));
    const methods = f.componentInstance.methods();
    methods.find((m) => m.id === 'webauthn')!.action!.run();
    methods.find((m) => m.id === 'email')!.action!.run();
    expect(seen).toEqual(['passkeys', 'email']);
    expect(methods.find((m) => m.id === 'totp')!.status).toBe('Comprobando…');
  });
});
