import { TestBed } from '@angular/core/testing';
import { HttpErrorResponse } from '@angular/common/http';
import { of, Subject, throwError } from 'rxjs';
import { FactorRecoveryComponent } from './factor-recovery.component';
import { AdminApiService, CoordinateCardGenerateResponse } from '../../services/admin-api.service';
import { AuthService } from '../../auth/auth.service';
function setup() {
  const api = {
    generateRecoveryCodes: vi.fn(() => of({ codes: ['secret'], expiresAt: '2030-01-01' })),
    recoveryStatus: vi.fn(() => of({ remaining: 2 })),
    replaceOwnCard: vi.fn(() =>
      of({
        userId: 'owner',
        version: 2,
        rows: 1,
        cols: 1,
        rowLabels: 'A',
        colStart: 1,
        valueLength: 7,
        cells: { A1: 'private' },
        sessionsRevoked: true,
        generatedAt: '2030-01-01',
      } satisfies CoordinateCardGenerateResponse),
    ),
    requestFactorRecovery: vi.fn(() => of({ requestId: 'request', expiresAt: 'soon' })),
    pendingFactorRecovery: vi.fn(() =>
      of({
        requestId: 'request',
        requesterId: 'actor',
        evidenceReference: 'TICKET-42',
        replacementEmail: null,
        expiresAt: 'soon',
      }),
    ),
    approveFactorRecovery: vi.fn<AdminApiService['approveFactorRecovery']>(() =>
      of({
        card: {
          userId: 'owner',
          version: 2,
          rows: 1,
          cols: 1,
          rowLabels: 'A',
          colStart: 1,
          valueLength: 7,
          cells: { A1: 'private' },
          sessionsRevoked: true,
          generatedAt: '2030-01-01',
        } satisfies CoordinateCardGenerateResponse,
        emailChanged: false,
        sessionsRevoked: true,
      }),
    ),
  };
  const auth = { sessionRevoked: vi.fn(), login: vi.fn() };
  TestBed.configureTestingModule({
    providers: [
      { provide: AdminApiService, useValue: api },
      { provide: AuthService, useValue: auth },
    ],
  });
  TestBed.overrideComponent(FactorRecoveryComponent, { set: { template: '', imports: [] } });
  const fixture = TestBed.createComponent(FactorRecoveryComponent);
  fixture.componentRef.setInput('userId', 'owner');
  fixture.detectChanges();
  return { fixture, c: fixture.componentInstance, api, auth };
}
it('solo genera tras confirmación y borra los secretos al cerrar y destruir', () => {
  const { fixture, c, api } = setup();
  c.generate();
  expect(api.generateRecoveryCodes).not.toHaveBeenCalled();
  c.confirmed = true;
  c.generate();
  expect(c.codes()).toEqual(['secret']);
  c.clear();
  expect(c.codes()).toEqual([]);
  c.confirmed = true;
  c.generate();
  fixture.destroy();
  expect(c.codes()).toEqual([]);
});
it('descarta secretos recibidos después de cambiar de identidad', () => {
  const { fixture, c, api } = setup();
  const delayed = new Subject<{ codes: string[]; expiresAt: string }>();
  api.generateRecoveryCodes.mockReturnValue(delayed);
  c.confirmed = true;
  c.generate();
  fixture.componentRef.setInput('userId', 'other');
  fixture.detectChanges();
  delayed.next({ codes: ['late-secret'], expiresAt: 'soon' });
  expect(c.codes()).toEqual([]);
  expect(c.busy()).toBe(false);
  fixture.destroy();
});
it('repone con confirmación y cierra la sesión local después de guardar la tarjeta', () => {
  const { fixture, c, auth } = setup();
  c.confirmed = true;
  c.replace();
  expect(c.cardCells()).toEqual([['A1', 'private']]);
  expect(auth.sessionRevoked).not.toHaveBeenCalled();
  c.closeCard();
  expect(auth.sessionRevoked).toHaveBeenCalledOnce();
  expect(c.card()).toBeNull();
  fixture.destroy();
});
it('muestra la referencia administrativa sin publicar secretos y limpia una aprobación', () => {
  const { fixture, c, api, auth } = setup();
  c.admin = true;
  c.reference = 'TICKET-42';
  c.request();
  expect(c.requestInfo()).toContain('request');
  c.pending();
  c.approve();
  expect(api.approveFactorRecovery).toHaveBeenCalledWith('owner', 'request');
  expect(c.requestId).toBe('');
  c.closeCard();
  expect(auth.sessionRevoked).not.toHaveBeenCalled();
  fixture.destroy();
});
it('un rechazo conserva la pantalla y elimina el estado ocupado', () => {
  const { fixture, c, api } = setup();
  api.generateRecoveryCodes.mockReturnValue(throwError(() => ({ status: 403 })));
  c.confirmed = true;
  c.generate();
  expect(c.error()).toBeTruthy();
  expect(c.codes()).toEqual([]);
  expect(c.busy()).toBe(false);
  fixture.destroy();
});

it('no aprueba una solicitud sin revisarla y detecta cambios posteriores del identificador', () => {
  const { fixture, c, api } = setup();
  c.admin = true;
  c.requestId = 'blind';
  c.approve();
  expect(api.approveFactorRecovery).not.toHaveBeenCalled();
  c.pending();
  c.requestId = 'other';
  c.approve();
  expect(api.approveFactorRecovery).not.toHaveBeenCalled();
  fixture.destroy();
});
it('la reposición del correo no muestra una tarjeta y conserva el mensaje sin secretos', () => {
  const { fixture, c, api } = setup();
  c.admin = true;
  c.pending();
  api.approveFactorRecovery.mockReturnValue(
    of({ card: null, emailChanged: true, sessionsRevoked: true }),
  );
  c.approve();
  expect(c.card()).toBeNull();
  expect(c.requestInfo()).toContain('sin desactivar MFA');
  expect(c.requestId).toBe('');
  fixture.destroy();
});
it('una aprobación sin respuesta exige consultar otra vez antes de repetirla', () => {
  const { fixture, c, api } = setup();
  c.admin = true;
  c.pending();
  api.approveFactorRecovery.mockReturnValue(
    throwError(() => new HttpErrorResponse({ status: 503 })),
  );
  c.approve();
  expect(c.error()).toContain('Comprueba el estado');
  expect(c.reviewedRequestId).toBe('');
  c.approve();
  expect(api.approveFactorRecovery).toHaveBeenCalledTimes(1);
  expect(c.card()).toBeNull();
  fixture.destroy();
});
it('salir descarta respuestas tardías y borra los secretos sin reenviar operaciones', () => {
  const { fixture, c, api } = setup();
  const delayed = new Subject<{ codes: string[]; expiresAt: string }>();
  api.generateRecoveryCodes.mockReturnValue(delayed);
  c.confirmed = true;
  c.generate();
  c.reviewedRequestId = 'old-review';
  c.pageHidden();
  expect(c.reviewedRequestId).toBe('');
  delayed.next({ codes: ['late-secret'], expiresAt: 'soon' });
  expect(c.codes()).toEqual([]);
  expect(c.busy()).toBe(false);
  expect(c.error()).toContain('Comprueba el estado');
  expect(api.generateRecoveryCodes).toHaveBeenCalledTimes(1);
  fixture.destroy();
});
it('una segunda petición ocupada no borra ni duplica una operación sensible', () => {
  const { fixture, c, api } = setup();
  api.generateRecoveryCodes.mockReturnValue(new Subject());
  c.confirmed = true;
  c.generate();
  c.confirmed = true;
  c.generate();
  expect(api.generateRecoveryCodes).toHaveBeenCalledTimes(1);
  expect(c.busy()).toBe(true);
  fixture.destroy();
});
it('Escape borra los respaldos y cierra la sesión local al descartar la tarjeta propia', () => {
  const { fixture, c, auth } = setup();
  c.confirmed = true;
  c.generate();
  c.dismissSecrets();
  expect(c.codes()).toEqual([]);
  c.confirmed = true;
  c.replace();
  c.dismissSecrets();
  expect(c.card()).toBeNull();
  expect(auth.sessionRevoked).toHaveBeenCalledOnce();
  fixture.destroy();
});
