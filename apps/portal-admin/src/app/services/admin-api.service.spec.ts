import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { AdminApiService } from './admin-api.service';

describe('Contrato de administración', () => {
  let api: AdminApiService;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    api = TestBed.inject(AdminApiService);
    http = TestBed.inject(HttpTestingController);
  });
  afterEach(() => http.verify());

  it('envía la creación de audiencias al endpoint de superadmin', () => {
    api.createAudience('APP', { aud: 'API' }).subscribe();
    const request = http.expectOne('/superadmin/apps/APP/audiences');
    expect(request.request.method).toBe('POST');
    request.flush({ id: 1, appCode: 'APP', aud: 'API' });
  });
  it('envía la modificación y borrado de audiencias a superadmin', () => {
    api.updateAudience('APP', 3, { aud: 'API' }).subscribe();
    const update = http.expectOne('/superadmin/apps/APP/audiences/3');
    expect(update.request.method).toBe('PUT');
    update.flush({ id: 3, appCode: 'APP', aud: 'API' });
    api.deleteAudience('APP', 3).subscribe();
    const removal = http.expectOne('/superadmin/apps/APP/audiences/3');
    expect(removal.request.method).toBe('DELETE');
    removal.flush(null);
  });
  it('codifica el identificador del usuario como un único segmento', () => {
    api.profile('a/b?c#d').subscribe();
    const request = http.expectOne('/user/a%2Fb%3Fc%23d/profile');
    request.flush({});
  });
  it('codifica los nombres de roles y aplicaciones', () => {
    api.updateRole('app one', 'admin?all', { name: 'reader' }).subscribe();
    const request = http.expectOne('/superadmin/apps/app%20one/roles/admin%3Fall');
    request.flush({});
  });
  it('solicita el rewrap por la ruta canónica de superadmin', () => {
    api.rewrapExistingSigningKeys().subscribe((result) => expect(result.encrypted).toBe(2));
    const request = http.expectOne('/superadmin/keys/encrypt-existing');
    expect(request.request.method).toBe('POST');
    request.flush({ encrypted: 2 });
  });
  it('manda la búsqueda en parámetros y conserva las contraseñas exactas', () => {
    api.listUsersPage('a&enabled=true', 0, 20).subscribe();
    const search = http.expectOne((request) => request.url === '/users/page');
    expect(search.request.params.get('q')).toBe('a&enabled=true');
    search.flush({ items: [], total: 0, page: 0, size: 20 });
    api.changePassword('APP', 'user', ' exact password ', true).subscribe();
    const password = http.expectOne('/apps/APP/users/user/password');
    expect(password.request.body.password).toBe(' exact password ');
    password.flush(null);
  });
});
