import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, Router, convertToParamMap, ParamMap } from '@angular/router';
import { BehaviorSubject, Subject } from 'rxjs';
import { PermissionsService } from '../../core/permissions.service';
import { AdminApiService, AppResponse } from '../../services/admin-api.service';
import { AppDetailPageComponent } from './app-detail-page.component';

describe('Navegación entre aplicaciones', () => {
  it('cancela la lectura anterior y no mezcla aplicaciones al cambiar el parámetro', () => {
    const params = new BehaviorSubject<ParamMap>(convertToParamMap({ code: 'FIRST' }));
    const first = new Subject<AppResponse>();
    const second = new Subject<AppResponse>();
    const api = { getApp: vi.fn((code: string) => (code === 'FIRST' ? first : second)) };
    TestBed.configureTestingModule({
      providers: [
        {
          provide: ActivatedRoute,
          useValue: { paramMap: params, queryParamMap: new BehaviorSubject(convertToParamMap({})) },
        },
        { provide: Router, useValue: { navigateByUrl: vi.fn() } },
        { provide: AdminApiService, useValue: api },
        { provide: PermissionsService, useValue: { isSuperadmin: () => false } },
      ],
    });
    TestBed.overrideComponent(AppDetailPageComponent, { set: { template: '', imports: [] } });
    const fixture = TestBed.createComponent(AppDetailPageComponent);
    fixture.detectChanges();
    params.next(convertToParamMap({ code: 'SECOND' }));
    fixture.detectChanges();
    first.next({ id: 1, code: 'FIRST', name: 'Primera' });
    expect(fixture.componentInstance.app()).toBeNull();
    second.next({ id: 2, code: 'SECOND', name: 'Segunda' });
    expect(fixture.componentInstance.app()?.code).toBe('SECOND');
    expect(api.getApp).toHaveBeenCalledTimes(2);
    fixture.destroy();
  });
});
