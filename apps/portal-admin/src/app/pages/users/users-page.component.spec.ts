import { AuthService } from '../../auth/auth.service';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, Subject } from 'rxjs';
import { AdminApiService, AdminUserDetailsResponse } from '../../services/admin-api.service';
import { UsersPageComponent } from './users-page.component';

it('no restaura la ficha de una identidad después de cerrar su selección', () => {
  const detail = new Subject<AdminUserDetailsResponse>();
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      {
        provide: AuthService,
        useValue: { userId: () => 'actor', login: vi.fn(), sessionRevoked: vi.fn() },
      },
      {
        provide: AdminApiService,
        useValue: {
          listUsersPage: () => of({ items: [], total: 0, page: 0, size: 20 }),
          listApps: () => of([]),
          getUserAdmin: () => detail,
          sessions: () => of([]),
        },
      },
    ],
  });
  TestBed.overrideComponent(UsersPageComponent, { set: { template: '', imports: [] } });
  const fixture = TestBed.createComponent(UsersPageComponent);
  const profile = {
    userId: 'first',
    username: 'Primero',
    email: '',
    enabled: true,
    requireMfa: false,
  };
  fixture.componentInstance.selected.set({ profile, rolesByApp: [], appStates: [] });
  fixture.componentInstance.selectUser({ ...profile, userId: 'second' });
  expect(fixture.componentInstance.selected()).toBeNull();
  fixture.componentInstance.clearSelection();
  detail.next({ profile, rolesByApp: [], appStates: [] });
  detail.complete();
  expect(fixture.componentInstance.selected()).toBeNull();
  fixture.destroy();
});
