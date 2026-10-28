import { TestBed } from '@angular/core/testing';
import { of, Subject, throwError } from 'rxjs';
import { AuthService } from '../../auth/auth.service';
import { AdminApiService, PagedResponse, SessionResponse } from '../../services/admin-api.service';
import { UserSessionsComponent } from './user-sessions.component';

const empty = { items: [], total: 0, page: 0, size: 5 };
describe('Sesiones compartidas', () => {
  const api = {
    sessions: vi.fn(),
    opSessions: vi.fn(),
    revokeSession: vi.fn(),
    revokeOpSession: vi.fn(),
    revokeAllSessions: vi.fn(),
  };
  const auth = { sessionRevoked: vi.fn() };
  beforeEach(() => {
    vi.resetAllMocks();
    api.sessions.mockReturnValue(of(empty));
    api.opSessions.mockReturnValue(of(empty));
    api.revokeAllSessions.mockReturnValue(of({ currentSessionRevoked: true }));
    api.revokeOpSession.mockReturnValue(of({ currentSessionRevoked: false }));
    TestBed.configureTestingModule({
      providers: [
        { provide: AdminApiService, useValue: api },
        { provide: AuthService, useValue: auth },
      ],
    });
    TestBed.overrideComponent(UserSessionsComponent, { set: { template: '', imports: [] } });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });
  function setup() {
    const fixture = TestBed.createComponent(UserSessionsComponent);
    fixture.componentRef.setInput('userId', 'owner');
    fixture.detectChanges();
    return fixture;
  }
  it('cancelar no ejecuta ninguna revocación', () => {
    const f = setup();
    vi.spyOn(globalThis, 'confirm').mockReturnValue(false);
    f.componentInstance.revokeAll();
    expect(api.revokeAllSessions).not.toHaveBeenCalled();
    expect(auth.sessionRevoked).not.toHaveBeenCalled();
    f.destroy();
  });
  it('el cierre global limpia la sesión local sin releer con el bearer revocado', () => {
    const f = setup();
    vi.spyOn(globalThis, 'confirm').mockReturnValue(true);
    f.componentInstance.revokeAll();
    expect(api.revokeAllSessions).toHaveBeenCalledWith('owner');
    expect(auth.sessionRevoked).toHaveBeenCalledOnce();
    expect(api.sessions).toHaveBeenCalledOnce();
    f.destroy();
  });
  it('cerrar otro navegador recarga ambas páginas y muestra los errores', () => {
    const f = setup();
    vi.spyOn(globalThis, 'confirm').mockReturnValue(true);
    f.componentInstance.revokeDevice({ id: 'browser' } as Parameters<
      UserSessionsComponent['revokeDevice']
    >[0]);
    expect(api.revokeOpSession).toHaveBeenCalledWith('owner', 'browser');
    expect(api.sessions).toHaveBeenCalledTimes(2);
    expect(auth.sessionRevoked).not.toHaveBeenCalled();
    api.revokeAllSessions.mockReturnValue(throwError(() => new Error('failure')));
    f.componentInstance.revokeAll();
    expect(f.componentInstance.busy()).toBe(false);
    expect(f.componentInstance.error()).toBeTruthy();
    f.destroy();
  });
  it('cambiar de usuario cancela las lecturas anteriores', () => {
    const pending = new Subject<PagedResponse<SessionResponse>>();
    api.sessions.mockReturnValueOnce(pending);
    const f = setup();
    f.componentRef.setInput('userId', 'another');
    f.detectChanges();
    pending.next({ ...empty, total: 999 });
    pending.complete();
    expect(f.componentInstance.grants().total).toBe(0);
    expect(api.sessions).toHaveBeenLastCalledWith('another', 0, 5);
    f.destroy();
  });
  it('vuelve a la página válida cuando se elimina el último elemento', () => {
    const f = setup();
    api.sessions.mockReturnValueOnce(of({ ...empty, page: 1, total: 5 }));
    f.componentInstance.grantPage(1);
    expect(api.sessions).toHaveBeenLastCalledWith('owner', 0, 5);
    expect(f.componentInstance.busy()).toBe(false);
    f.destroy();
  });
  it('en la vista sencilla muestra los navegadores abiertos y solo los últimos cerrados', () => {
    const device = (id: string, state: string, deviceLabel = id) => ({ id, state, deviceLabel });
    api.opSessions.mockReturnValue(
      of({
        ...empty,
        items: [
          device('a', 'REVOKED'),
          device('b', 'ACTIVE'),
          device('c', 'EXPIRED'),
          device('d', 'REVOKED'),
          device('e', 'REVOKED'),
          device('f', 'REVOKED', 'a'),
        ],
      }),
    );
    const f = TestBed.createComponent(UserSessionsComponent);
    f.componentRef.setInput('userId', 'owner');
    f.componentRef.setInput('simple', true);
    f.detectChanges();
    expect(api.opSessions).toHaveBeenCalledWith('owner', 0, 100);
    expect(f.componentInstance.visibleDevices().map((d) => d.id)).toEqual(['a', 'b', 'c', 'd']);
    f.destroy();
  });
  it('agrupa los accesos por aplicación y los revoca todos a la vez', () => {
    const grant = (id: string, clientId: string, lastUsedAt: string, current = false) => ({
      id,
      clientId,
      lastUsedAt,
      current,
    });
    api.sessions.mockReturnValue(
      of({
        ...empty,
        items: [
          grant('1', 'gestion', '2026-10-28T10:00:00Z'),
          grant('2', 'gestion', '2026-10-28T12:00:00Z', true),
          grant('3', 'portal', '2026-10-27T10:00:00Z'),
        ],
      }),
    );
    api.revokeSession.mockReturnValue(of({ currentSessionRevoked: false }));
    vi.spyOn(globalThis, 'confirm').mockReturnValue(true);
    const f = TestBed.createComponent(UserSessionsComponent);
    f.componentRef.setInput('userId', 'owner');
    f.componentRef.setInput('simple', true);
    f.detectChanges();
    const groups = f.componentInstance.clientGroups();
    expect(groups.map((g) => g.clientId)).toEqual(['gestion', 'portal']);
    expect(groups[0].grants.length).toBe(2);
    expect(groups[0].lastUsedAt).toBe('2026-10-28T12:00:00Z');
    expect(groups[0].current).toBe(true);
    f.componentInstance.revokeClient(groups[0]);
    expect(api.revokeSession).toHaveBeenCalledTimes(2);
    f.destroy();
  });
});
