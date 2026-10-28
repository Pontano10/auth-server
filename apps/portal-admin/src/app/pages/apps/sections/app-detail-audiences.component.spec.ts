import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { BehaviorSubject, Subject, of } from 'rxjs';
import { PermissionsService } from '../../../core/permissions.service';
import {
  AdminApiService,
  AudienceResponse,
  EndpointPolicyResponse,
} from '../../../services/admin-api.service';
import { AppDetailAudiencesComponent } from './app-detail-audiences.component';

function setup(
  audiences: AudienceResponse[],
  policies: Record<number, Subject<EndpointPolicyResponse[]>>,
) {
  const params = new BehaviorSubject(convertToParamMap({}));
  const navigate = vi.fn((_c: unknown[], extras: { queryParams: { audience: string | null } }) => {
    params.next(
      convertToParamMap(
        extras.queryParams.audience ? { audience: extras.queryParams.audience } : {},
      ),
    );
    return Promise.resolve(true);
  });
  TestBed.configureTestingModule({
    providers: [
      {
        provide: AdminApiService,
        useValue: {
          listAudiences: () => of(audiences),
          listRoles: () => of([]),
          listEndpointPolicies: (_app: string, id: number) => policies[id],
        },
      },
      { provide: PermissionsService, useValue: { isSuperadmin: () => true } },
      { provide: ActivatedRoute, useValue: { queryParamMap: params } },
      { provide: Router, useValue: { navigate } },
    ],
  });
  TestBed.overrideComponent(AppDetailAudiencesComponent, { set: { template: '', imports: [] } });
  const fixture = TestBed.createComponent(AppDetailAudiencesComponent);
  fixture.componentInstance.appCode = 'APP';
  fixture.componentInstance.loadAudiences();
  fixture.detectChanges();
  return { fixture, component: fixture.componentInstance, navigate };
}

const first: AudienceResponse = { id: 1, appCode: 'APP', aud: 'FIRST' };
const second: AudienceResponse = { id: 2, appCode: 'APP', aud: 'SECOND' };

it('no asocia policies de una respuesta antigua a la audiencia recién seleccionada', () => {
  const p1 = new Subject<EndpointPolicyResponse[]>();
  const p2 = new Subject<EndpointPolicyResponse[]>();
  const { fixture, component } = setup([first, second], { 1: p1, 2: p2 });
  component.openAudience(first);
  fixture.detectChanges();
  component.openAudience(second);
  fixture.detectChanges();
  p1.next([
    { id: 1, audienceId: 1, httpMethod: 'GET', pathPattern: '/first', enabled: true, roles: [] },
  ]);
  expect(component.endpointPolicies()).toEqual([]);
  p2.next([
    { id: 2, audienceId: 2, httpMethod: 'GET', pathPattern: '/second', enabled: true, roles: [] },
  ]);
  expect(component.endpointPolicies()[0].audienceId).toBe(2);
  fixture.destroy();
});

it('abre y cierra el detalle de una audiencia con el parámetro de la URL', () => {
  const { fixture, component, navigate } = setup([first], { 1: new Subject() });
  component.openAudience(first);
  fixture.detectChanges();
  expect(navigate).toHaveBeenCalled();
  expect(component.selectedAudience()?.aud).toBe('FIRST');
  component.closeAudience();
  fixture.detectChanges();
  expect(component.selectedAudience()).toBeNull();
  fixture.destroy();
});

it('pagina las audiencias a partir de 15', () => {
  const many = Array.from({ length: 16 }, (_, i) => ({ id: i + 1, appCode: 'APP', aud: `A${i}` }));
  const { fixture, component } = setup(many, {});
  expect(component.pageCount()).toBe(2);
  expect(component.pageItems().length).toBe(15);
  component.goToPage(1);
  expect(component.pageItems().length).toBe(1);
  component.goToPage(1);
  expect(component.page()).toBe(1);
  fixture.destroy();
});
