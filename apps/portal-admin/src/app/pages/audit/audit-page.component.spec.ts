import { HttpErrorResponse } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { Observable, throwError } from 'rxjs';
import { AdminApiService, AuditEntry } from '../../services/admin-api.service';
import { UserNamesService } from '../../services/user-names.service';
import { AuditPageComponent } from './audit-page.component';

describe('Visor de auditoría', () => {
  it('muestra el error de permisos y no repite la consulta', () => {
    const api = {
      audit: vi.fn((): Observable<AuditEntry[]> =>
        throwError(() => new HttpErrorResponse({ status: 403 })),
      ),
    };
    TestBed.configureTestingModule({
      providers: [
        { provide: AdminApiService, useValue: api },
        { provide: UserNamesService, useValue: { ensure: vi.fn(), name: vi.fn() } },
      ],
    });
    TestBed.overrideComponent(AuditPageComponent, {
      set: {
        template: '@if (error()) { <p role="alert">{{ error() }}</p> }',
        imports: [],
      },
    });
    const fixture = TestBed.createComponent(AuditPageComponent);
    fixture.componentInstance.load();
    fixture.detectChanges();

    expect(api.audit).toHaveBeenCalledOnce();
    expect(fixture.nativeElement.querySelector('[role="alert"]')?.textContent).toContain(
      'No tienes permisos',
    );
    fixture.destroy();
  });
});
