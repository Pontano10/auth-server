import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, Router, convertToParamMap } from '@angular/router';
import { of, throwError } from 'rxjs';
import { HttpErrorResponse } from '@angular/common/http';
import { PermissionsService } from '../../core/permissions.service';
import { AdminApiService, AppResponse } from '../../services/admin-api.service';
import { AppsPageComponent } from './apps-page.component';

const apps: AppResponse[] = [
  { id: 1, code: 'GEST', name: 'Gestión', description: 'ERP', accessTokenFormat: 'JWT' },
  { id: 2, code: 'SHOP', name: 'Marketplace', description: null, accessTokenFormat: 'INHERIT' },
];

function setup(edit: string | null, api: Partial<AdminApiService>, superadmin = true) {
  const router = { navigate: vi.fn().mockResolvedValue(true) };
  TestBed.configureTestingModule({
    providers: [
      {
        provide: ActivatedRoute,
        useValue: { snapshot: { queryParamMap: convertToParamMap(edit ? { edit } : {}) } },
      },
      { provide: Router, useValue: router },
      { provide: AdminApiService, useValue: { listApps: () => of(apps), ...api } },
      { provide: PermissionsService, useValue: { isSuperadmin: () => superadmin } },
    ],
  });
  TestBed.overrideComponent(AppsPageComponent, { set: { template: '', imports: [] } });
  const fixture = TestBed.createComponent(AppsPageComponent);
  return { component: fixture.componentInstance, router };
}

describe('AppsPageComponent', () => {
  it('filters by text and token format', () => {
    const { component } = setup(null, {});
    expect(component.filtered()).toHaveLength(2);
    component.text.set('market');
    expect(component.filtered().map((a) => a.code)).toEqual(['SHOP']);
    component.text.set('');
    component.format.set('JWT');
    expect(component.filtered().map((a) => a.code)).toEqual(['GEST']);
    expect(component.formatLabel('OPAQUE')).toBe('Opaco');
    expect(component.formatLabel(null)).toBe('Hereda el global');
  });

  it('creates an application in a dialog and opens its page', () => {
    const createApp = vi.fn().mockReturnValue(of({ id: 3, code: 'NEW', name: 'Nueva' }));
    const { component, router } = setup(null, { createApp });
    component.newApp();
    expect(component.creating()).toBe(true);
    component.formModel = { ...component.formModel, code: 'NEW', name: 'Nueva' };
    component.save();
    expect(createApp).toHaveBeenCalledWith(expect.objectContaining({ code: 'NEW' }));
    expect(component.creating()).toBe(false);
    expect(router.navigate).toHaveBeenCalledWith(['/app/apps', 'NEW']);
  });

  it('keeps the dialog open with the error when creation fails', () => {
    const createApp = vi
      .fn()
      .mockReturnValue(throwError(() => new HttpErrorResponse({ status: 409, error: {} })));
    const { component } = setup(null, { createApp });
    component.newApp();
    component.save();
    expect(component.creating()).toBe(true);
    expect(component.error()).toBeTruthy();
  });

  it('only superadmins can create', () => {
    const createApp = vi.fn();
    const { component } = setup(null, { createApp }, false);
    component.newApp();
    component.save();
    expect(component.creating()).toBe(false);
    expect(createApp).not.toHaveBeenCalled();
  });

  it('old ?edit= links open the dialog or the app settings', () => {
    expect(setup('new', {}).component.creating()).toBe(true);
    TestBed.resetTestingModule();
    const { router } = setup('GEST', {});
    expect(router.navigate).toHaveBeenCalledWith(['/app/apps', 'GEST'], {
      queryParams: { tab: 'settings' },
    });
  });
});
