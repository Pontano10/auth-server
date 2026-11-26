import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { of, throwError } from 'rxjs';
import { HttpErrorResponse } from '@angular/common/http';
import { AdminApiService, AppResponse } from '../../../services/admin-api.service';
import { AppDetailSettingsComponent } from './app-detail-settings.component';

const app: AppResponse = { id: 1, code: 'GEST', name: 'Gestión', description: null };

function setup(api: Partial<AdminApiService>) {
  const router = { navigateByUrl: vi.fn().mockResolvedValue(true) };
  TestBed.configureTestingModule({
    imports: [AppDetailSettingsComponent],
    providers: [
      { provide: AdminApiService, useValue: api },
      { provide: Router, useValue: router },
    ],
  });
  const fixture = TestBed.createComponent(AppDetailSettingsComponent);
  fixture.componentRef.setInput('app', app);
  fixture.detectChanges();
  return { fixture, component: fixture.componentInstance, router };
}

describe('AppDetailSettingsComponent', () => {
  it('loads the app data and shows that the format is inherited', () => {
    const { fixture, component } = setup({});
    expect(component.name).toBe('Gestión');
    expect(component.format).toBe('INHERIT');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Heredado de Global');
  });

  it('saves and tells the parent', () => {
    const saved = { ...app, name: 'Gestión 2', accessTokenFormat: 'JWT' as const };
    const updateApp = vi.fn().mockReturnValue(of(saved));
    const { component } = setup({ updateApp });
    const changed = vi.fn();
    component.changed.subscribe(changed);
    component.name = 'Gestión 2';
    component.format = 'JWT';
    component.save();
    expect(updateApp).toHaveBeenCalledWith('GEST', {
      name: 'Gestión 2',
      description: '',
      accessTokenFormat: 'JWT',
    });
    expect(component.saved()).toBe(true);
    expect(changed).toHaveBeenCalledWith(saved);
  });

  it('shows the error when saving fails', () => {
    const updateApp = vi
      .fn()
      .mockReturnValue(throwError(() => new HttpErrorResponse({ status: 422, error: {} })));
    const { component } = setup({ updateApp });
    component.save();
    expect(component.error()).toBeTruthy();
    expect(component.busy()).toBe(false);
  });

  it('deletes only after typing the code, then goes back to the list', () => {
    const deleteApp = vi.fn().mockReturnValue(of(undefined));
    const { component, router } = setup({ deleteApp });
    component.remove();
    expect(deleteApp).not.toHaveBeenCalled();
    component.confirmCode = 'GEST';
    component.remove();
    expect(deleteApp).toHaveBeenCalledWith('GEST');
    expect(router.navigateByUrl).toHaveBeenCalledWith('/app/apps');
  });

  it('keeps the page and shows the error when delete fails', () => {
    const deleteApp = vi
      .fn()
      .mockReturnValue(throwError(() => new HttpErrorResponse({ status: 409, error: {} })));
    const { component, router } = setup({ deleteApp });
    component.confirmCode = 'GEST';
    component.remove();
    expect(component.error()).toBeTruthy();
    expect(component.confirming()).toBe(false);
    expect(router.navigateByUrl).not.toHaveBeenCalled();
  });
});
