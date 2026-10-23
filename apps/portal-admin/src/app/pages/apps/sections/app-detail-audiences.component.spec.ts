import { TestBed } from '@angular/core/testing';
import { Subject } from 'rxjs';
import { PermissionsService } from '../../../core/permissions.service';
import { AdminApiService, EndpointPolicyResponse } from '../../../services/admin-api.service';
import { AppDetailAudiencesComponent } from './app-detail-audiences.component';

it('no asocia policies de una respuesta antigua a la audiencia recién seleccionada', () => {
  const first = new Subject<EndpointPolicyResponse[]>();
  const second = new Subject<EndpointPolicyResponse[]>();
  TestBed.configureTestingModule({
    providers: [
      {
        provide: AdminApiService,
        useValue: {
          listEndpointPolicies: (_app: string, id: number) => (id === 1 ? first : second),
        },
      },
      { provide: PermissionsService, useValue: { isSuperadmin: () => true } },
    ],
  });
  TestBed.overrideComponent(AppDetailAudiencesComponent, { set: { template: '', imports: [] } });
  const fixture = TestBed.createComponent(AppDetailAudiencesComponent);
  const component = fixture.componentInstance;
  component.appCode = 'APP';
  component.selectAudience({ id: 1, appCode: 'APP', aud: 'FIRST' });
  component.selectAudience({ id: 2, appCode: 'APP', aud: 'SECOND' });
  first.next([
    { id: 1, audienceId: 1, httpMethod: 'GET', pathPattern: '/first', enabled: true, roles: [] },
  ]);
  expect(component.endpointPolicies()).toEqual([]);
  second.next([
    { id: 2, audienceId: 2, httpMethod: 'GET', pathPattern: '/second', enabled: true, roles: [] },
  ]);
  expect(component.endpointPolicies()[0].audienceId).toBe(2);
  fixture.destroy();
});
