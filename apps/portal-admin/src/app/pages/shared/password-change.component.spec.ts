import { TestBed } from '@angular/core/testing';
import { PasswordChangeComponent } from './password-change.component';

describe('Contraseñas del portal', () => {
  it('preserva los espacios, oculta el valor y lo borra después de guardar', async () => {
    const fixture = TestBed.createComponent(PasswordChangeComponent);
    fixture.componentInstance.password = ' Exact password 123! ';
    const output = vi.fn();
    fixture.componentInstance.submitChange.subscribe(output);
    fixture.componentInstance.submit();
    expect(output.mock.calls[0][0].password).toBe(' Exact password 123! ');
    fixture.detectChanges();
    await fixture.whenStable();
    const input: HTMLInputElement = fixture.nativeElement.querySelector('input[name=password]');
    expect(input.type).toBe('password');
    expect(input.autocomplete).toBe('new-password');
    fixture.componentInstance.reset();
    expect(fixture.componentInstance.password).toBe('');
  });
});
