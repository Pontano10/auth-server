import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AuthService } from '../../auth/auth.service';
import { AdminApiService } from '../../services/admin-api.service';
import { PrivacyActionsComponent } from './privacy-actions.component';

describe('Privacidad', () => {
  const api = { dataExport: vi.fn(), eraseAccount: vi.fn() };
  const auth = { sessionRevoked: vi.fn() };
  beforeEach(() => {
    vi.resetAllMocks();
    TestBed.configureTestingModule({
      providers: [
        { provide: AdminApiService, useValue: api },
        { provide: AuthService, useValue: auth },
      ],
    });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup() {
    const fixture = TestBed.createComponent(PrivacyActionsComponent);
    fixture.componentRef.setInput('userId', 'u-1');
    fixture.detectChanges();
    return fixture;
  }

  it('no elimina la cuenta sin escribir la palabra de confirmación', () => {
    const f = setup();
    f.componentInstance.erase();
    expect(api.eraseAccount).not.toHaveBeenCalled();
  });

  it('elimina la cuenta, cierra la sesión local y avisa si hay rol de administración', () => {
    api.eraseAccount.mockReturnValue(of({ erased: true }));
    const f = setup();
    f.componentInstance.confirmation = ' ELIMINAR ';
    f.componentInstance.erase();
    expect(api.eraseAccount).toHaveBeenCalledWith('u-1');
    expect(auth.sessionRevoked).toHaveBeenCalledOnce();

    api.eraseAccount.mockReturnValue(throwError(() => ({ status: 409 })));
    f.componentInstance.erase();
    expect(f.componentInstance.error()).toContain('rol de administración');
  });

  it('descarga la copia de los datos', () => {
    api.dataExport.mockReturnValue(of({ formato: 1 }));
    const create = vi.fn(() => 'blob:x');
    const revoke = vi.fn();
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke });
    const click = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(() => undefined);
    const f = setup();
    f.componentInstance.download();
    expect(create).toHaveBeenCalled();
    expect(click).toHaveBeenCalled();
    expect(revoke).toHaveBeenCalledWith('blob:x');
  });
});
