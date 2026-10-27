import { Component, inject } from '@angular/core';
import { Router } from '@angular/router';
import { PermissionsService } from '../../core/permissions.service';

@Component({
  standalone: true,
  template: ``,
})
export class HomeRedirectComponent {
  private readonly perms = inject(PermissionsService);
  private readonly router = inject(Router);

  constructor() {
    void this.redirect();
  }

  private async redirect(): Promise<void> {
    await this.perms.ensureLoaded();
    const target = this.perms.isSuperadmin()
      ? '/app/overview'
      : this.perms.isAdmin()
        ? '/app/apps'
        : '/app/self';
    await this.router.navigateByUrl(target);
  }
}
