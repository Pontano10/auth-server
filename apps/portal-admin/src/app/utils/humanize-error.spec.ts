import { HttpErrorResponse } from '@angular/common/http';
import { humanizeError, recoveryError } from './humanize-error';

describe('Errores de la API', () => {
  it('no revela respuestas internas ni URLs con datos de sesión', () => {
    const error = new HttpErrorResponse({ status: 500, error: { detail: 'password=SECRET' } });
    expect(humanizeError(error)).not.toContain('SECRET');
    expect(humanizeError(new Error('access_token=SECRET'))).not.toContain('SECRET');
  });
  it('explica los límites de solicitudes y los permisos', () => {
    expect(humanizeError(new HttpErrorResponse({ status: 429 }))).toContain('Espera');
    expect(humanizeError(new HttpErrorResponse({ status: 403 }))).toContain('permisos');
  });
  it('acota el detalle de errores de validación', () => {
    expect(
      humanizeError(new HttpErrorResponse({ status: 400, error: { detail: 'x'.repeat(1000) } }))
        .length,
    ).toBe(400);
  });
  it('distingue reautenticación de permisos sin usar detalles internos', () => {
    expect(
      humanizeError(
        new HttpErrorResponse({ status: 403, error: { error: 'reauthentication_required' } }),
      ),
    ).toContain('Vuelve a autenticarte');
    expect(
      humanizeError(new HttpErrorResponse({ status: 403, error: { error: 'access_denied' } })),
    ).toContain('permisos');
  });
  it('una respuesta perdida no promete rollback ni reenvía una operación de recuperación', () => {
    for (const status of [0, 503]) {
      const message = recoveryError(new HttpErrorResponse({ status, error: { detail: 'SECRET' } }));
      expect(message).toContain('Comprueba el estado');
      expect(message).not.toContain('SECRET');
    }
  });
});
