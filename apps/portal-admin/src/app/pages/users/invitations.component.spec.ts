import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { PermissionsService } from '../../core/permissions.service';
import { AdminApiService, InvitationSummary } from '../../services/admin-api.service';
import { InvitationsComponent } from './invitations.component';

describe('Invitaciones', () => {
  const pending: InvitationSummary = {
    id: 'i-1',
    email: 'ana@example.test',
    appCode: 'COMPRAS',
    roleName: 'buyer',
    createdAt: '2026-10-28T10:00:00Z',
    expiresAt: '2026-11-04T10:00:00Z',
  };
  const api = {
    listApps: vi.fn(),
    listRoles: vi.fn(),
    pendingInvitations: vi.fn(),
    invite: vi.fn(),
    revokeInvitation: vi.fn(),
  };
  let superadmin = true;

  beforeEach(() => {
    vi.resetAllMocks();
    superadmin = true;
    api.listApps.mockReturnValue(
      of([
        { code: 'GLOBAL', name: 'Global' },
        { code: 'COMPRAS', name: 'Compras' },
      ]),
    );
    api.listRoles.mockReturnValue(of([{ id: 1, name: 'buyer' }]));
    api.pendingInvitations.mockReturnValue(of([pending]));
    TestBed.configureTestingModule({
      providers: [
        { provide: AdminApiService, useValue: api },
        { provide: PermissionsService, useValue: { isSuperadmin: () => superadmin } },
      ],
    });
  });
  afterEach(() => TestBed.resetTestingModule());

  function setup() {
    const fixture = TestBed.createComponent(InvitationsComponent);
    fixture.detectChanges();
    return fixture;
  }

  it('lista las pendientes y no ofrece la aplicación global', () => {
    const f = setup();
    expect(f.nativeElement.textContent).toContain('ana@example.test');
    expect(f.nativeElement.textContent).toContain('COMPRAS · buyer');
    expect(f.componentInstance.apps().map((a) => a.code)).toEqual(['COMPRAS']);
  });

  it('un superadmin puede invitar sin rol y con rol', () => {
    api.invite.mockReturnValue(of(pending));
    const f = setup();
    const c = f.componentInstance;
    c.email = ' ana@example.test ';
    c.send();
    expect(api.invite).toHaveBeenCalledWith({
      email: 'ana@example.test',
      appCode: null,
      roleName: null,
    });
    expect(c.sent()).toBe('ana@example.test');
    expect(c.email).toBe('');
    c.selectApp('COMPRAS');
    expect(c.role).toBe('buyer');
    c.email = 'b@example.test';
    c.send();
    expect(api.invite).toHaveBeenLastCalledWith({
      email: 'b@example.test',
      appCode: 'COMPRAS',
      roleName: 'buyer',
    });
    c.selectApp('');
    expect(c.roles()).toEqual([]);
  });

  it('un administrador de aplicación empieza con su primera aplicación', () => {
    superadmin = false;
    const f = setup();
    expect(f.componentInstance.app()).toBe('COMPRAS');
    expect(api.listRoles).toHaveBeenCalledWith('COMPRAS');
  });

  it('anula una invitación y enseña los errores', () => {
    api.revokeInvitation.mockReturnValue(of(undefined));
    const f = setup();
    const c = f.componentInstance;
    c.revoke(pending);
    expect(api.revokeInvitation).toHaveBeenCalledWith('i-1');
    api.invite.mockReturnValue(throwError(() => new Error('x')));
    c.email = 'x@example.test';
    c.send();
    expect(c.error()).toBeTruthy();
    expect(c.busy()).toBe(false);
    api.revokeInvitation.mockReturnValue(throwError(() => new Error('x')));
    c.revoke(pending);
    expect(c.error()).toBeTruthy();
    api.pendingInvitations.mockReturnValue(of([]));
    c.loadPending();
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('No hay invitaciones pendientes');
    api.pendingInvitations.mockReturnValue(throwError(() => new Error('x')));
    c.loadPending();
    api.listRoles.mockReturnValue(throwError(() => new Error('x')));
    c.selectApp('COMPRAS');
    api.listApps.mockReturnValue(throwError(() => new Error('x')));
    setup();
  });
});
