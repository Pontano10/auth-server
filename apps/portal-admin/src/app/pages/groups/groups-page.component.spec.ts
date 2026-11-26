import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { PermissionsService } from '../../core/permissions.service';
import { AdminApiService, GroupDetail } from '../../services/admin-api.service';
import { GroupsPageComponent } from './groups-page.component';

describe('Grupos', () => {
  const detail: GroupDetail = {
    id: 1,
    slug: 'acme',
    name: 'Acme',
    enabled: true,
    members: [{ userId: 'u1', username: 'ana', email: 'ana@x.test', groupAdmin: false }],
    roles: [{ appCode: 'SOPORTE', name: 'agente' }],
    attributes: [
      {
        defId: 5,
        appCode: 'SOPORTE',
        key: 'db_schema',
        label: 'Esquema',
        type: 'STRING',
        value: null,
      },
    ],
  };
  const api = {
    groups: vi.fn(),
    group: vi.fn(),
    createGroup: vi.fn(),
    setGroupAttribute: vi.fn(),
  };

  beforeEach(() => {
    vi.resetAllMocks();
    api.groups.mockReturnValue(
      of([{ id: 1, slug: 'acme', name: 'Acme', enabled: true, members: 1 }]),
    );
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: AdminApiService, useValue: api },
        { provide: PermissionsService, useValue: { isSuperadmin: () => true } },
      ],
    });
  });
  afterEach(() => TestBed.resetTestingModule());

  it('lista los grupos y abre el detalle con miembros, roles y atributos', () => {
    api.group.mockReturnValue(of(detail));
    const f = TestBed.createComponent(GroupsPageComponent);
    f.detectChanges();
    expect(f.nativeElement.textContent).toContain('acme');
    f.componentInstance.open(1);
    f.detectChanges();
    const text = f.nativeElement.textContent;
    expect(text).toContain('ana');
    expect(text).toContain('SOPORTE · agente');
    expect(text).toContain('Esquema');
  });

  it('solo guarda un atributo cuando ha cambiado', () => {
    api.group.mockReturnValue(of(detail));
    api.setGroupAttribute.mockReturnValue(
      of({ ...detail, attributes: [{ ...detail.attributes[0], value: 'acme_db' }] }),
    );
    const f = TestBed.createComponent(GroupsPageComponent);
    f.detectChanges();
    const c = f.componentInstance;
    c.open(1);
    expect(c.dirty(detail.attributes[0])).toBe(false);
    c.draft(detail.attributes[0], 'acme_db');
    expect(c.dirty(detail.attributes[0])).toBe(true);
    c.saveAttribute(detail, detail.attributes[0]);
    expect(api.setGroupAttribute).toHaveBeenCalledWith(1, 5, 'acme_db');
    expect(c.detail()?.attributes[0].value).toBe('acme_db');
  });

  it('muestra el error cuando falla una operación', () => {
    api.createGroup.mockReturnValue(throwError(() => new Error('x')));
    const f = TestBed.createComponent(GroupsPageComponent);
    f.detectChanges();
    f.componentInstance.newSlug = 'acme';
    f.componentInstance.newName = 'Acme';
    f.componentInstance.create();
    f.detectChanges();
    expect(f.nativeElement.querySelector('[role=alert]')).toBeTruthy();
  });
});
