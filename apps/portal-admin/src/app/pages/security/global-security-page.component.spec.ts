import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { BehaviorSubject, NEVER } from 'rxjs';
import { AdminApiService } from '../../services/admin-api.service';
import { GlobalSecurityPageComponent } from './global-security-page.component';

describe('Pestañas de la seguridad global', () => {
  function setup(tab?: string) {
    const query = new BehaviorSubject(convertToParamMap(tab ? { tab } : {}));
    const router = { navigate: vi.fn() };
    const api = {
      getGlobalSecurityPolicy: () => NEVER,
      listKeys: () => NEVER,
      coordinateCardPolicy: () => NEVER,
    };
    TestBed.configureTestingModule({
      providers: [
        { provide: ActivatedRoute, useValue: { queryParamMap: query } },
        { provide: Router, useValue: router },
        { provide: AdminApiService, useValue: api },
      ],
    });
    TestBed.overrideComponent(GlobalSecurityPageComponent, {
      set: { template: '', imports: [] },
    });
    const fixture = TestBed.createComponent(GlobalSecurityPageComponent);
    return { fixture, component: fixture.componentInstance, router, query };
  }

  it('abre bloqueos y caducidad por defecto y acepta una pestaña de la dirección', () => {
    const first = setup();
    expect(first.component.tab()).toBe('access');
    first.fixture.destroy();
    TestBed.resetTestingModule();
    const second = setup('keys');
    expect(second.component.tab()).toBe('keys');
    second.fixture.destroy();
  });

  it('ignora una pestaña desconocida', () => {
    const { component, fixture } = setup('inexistente');
    expect(component.tab()).toBe('access');
    fixture.destroy();
  });

  it('cada pestaña tiene su dirección y la inicial no deja parámetro', () => {
    const { component, router, fixture } = setup('coord');
    component.selectTab('password');
    expect(router.navigate).toHaveBeenLastCalledWith(
      [],
      expect.objectContaining({ queryParams: { tab: 'password' } }),
    );
    component.selectTab('access');
    expect(router.navigate).toHaveBeenLastCalledWith(
      [],
      expect.objectContaining({ queryParams: { tab: null } }),
    );
    fixture.destroy();
  });
});
