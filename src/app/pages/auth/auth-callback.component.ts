import { Component, OnInit, inject } from '@angular/core';

import { Router } from '@angular/router';
import { AuthService } from '../../auth/auth.service';

@Component({
  standalone: true,
  selector: 'app-auth-callback',
  imports: [],
  template: `
    <div class="page">
      <p>Procesando autenticacion...</p>
    </div>
  `,
  styles: [
    `
      .page {
        height: 100%;
        display: grid;
        place-items: center;
        font-family:
          'Inter',
          'Segoe UI',
          system-ui,
          -apple-system,
          sans-serif;
        background: #0d1117;
        color: #e6edf7;
      }
    `,
  ],
})
export class AuthCallbackComponent implements OnInit {
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);

  async ngOnInit(): Promise<void> {
    try {
      await this.auth.handleAuthCallback(window.location.href);
    } catch {
      this.auth.invalidate();
      this.router.navigateByUrl('/login');
    }
  }
}
