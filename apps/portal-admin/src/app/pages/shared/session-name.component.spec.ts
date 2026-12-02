import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AdminApiService, OpSessionResponse } from '../../services/admin-api.service';
import { SessionNameComponent } from './session-name.component';

describe('Nombre de una sesión', () => {
  const session = {
    id: 'op-1',
    deviceLabel: 'Chrome en Windows',
    description: null,
  } as unknown as OpSessionResponse;

  it('muestra el navegador, deja ponerle nombre y avisa de los errores', async () => {
    const api = {
      describeOpSession: vi
        .fn()
        .mockReturnValueOnce(throwError(() => ({ status: 400 })))
        .mockReturnValue(of({ description: 'Portátil de casa' })),
    };
    TestBed.configureTestingModule({ providers: [{ provide: AdminApiService, useValue: api }] });
    const fixture = TestBed.createComponent(SessionNameComponent);
    fixture.componentInstance.session = session;
    fixture.componentInstance.userId = 'u-1';
    const renamed = vi.fn();
    fixture.componentInstance.renamed.subscribe(renamed);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Chrome en Windows');
    const button = el.querySelector('button')!;
    expect(button.getAttribute('aria-label')).toBe('Poner nombre a Chrome en Windows');
    button.click();
    fixture.detectChanges();

    const input = el.querySelector<HTMLInputElement>('input')!;
    expect(input.maxLength).toBe(80);
    input.value = 'Portátil de casa';
    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    fixture.detectChanges();
    expect(el.querySelector('[role=alert]')).not.toBeNull();

    el.querySelector('form')!.dispatchEvent(new Event('submit'));
    fixture.detectChanges();
    expect(api.describeOpSession).toHaveBeenLastCalledWith('u-1', 'op-1', 'Portátil de casa');
    expect(renamed).toHaveBeenCalledWith('Portátil de casa');
    expect(el.querySelector('form')).toBeNull();
  });
});
