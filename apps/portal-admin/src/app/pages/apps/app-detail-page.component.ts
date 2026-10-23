import { CommonModule } from '@angular/common';
import { Component, computed, effect, inject, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router } from '@angular/router';
import { map } from 'rxjs';
import { PermissionsService } from '../../core/permissions.service';
import { AdminApiService, AppResponse } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { AppDetailAudiencesComponent } from './sections/app-detail-audiences.component';
import { AppDetailClientsComponent } from './sections/app-detail-clients.component';
import { AppDetailRolesComponent } from './sections/app-detail-roles.component';
import { AppDetailSecurityComponent } from './sections/app-detail-security.component';
import { AppDetailUsersComponent } from './sections/app-detail-users.component';

type Tab = 'clients' | 'roles' | 'audiences' | 'security' | 'users';

@Component({
  standalone: true,
  selector: 'app-detail-page',
  imports: [
    CommonModule,
    AppDetailAudiencesComponent,
    AppDetailClientsComponent,
    AppDetailRolesComponent,
    AppDetailSecurityComponent,
    AppDetailUsersComponent,
  ],
  template: `
    @if (error()) {
      <section class="card-surface">
        <p role="alert">{{ error() }}</p>
        <button type="button" (click)="loadApp()">Volver a intentar</button>
        <button type="button" (click)="goBack()">Volver</button>
      </section>
    } @else if (app(); as current) {
      <section class="wrapper">
        <header class="header">
          <div>
            <p class="eyebrow">Aplicación</p>
            <h1>{{ current.name }}</h1>
            <p class="muted">{{ current.description || 'Sin descripción' }}</p>
          </div>
          <button class="btn secondary ghost" type="button" (click)="goBack()">⟵ Volver</button>
          <nav class="tabs" aria-label="Secciones de la aplicación">
            <button
              class="btn secondary tab-btn"
              [class.active]="tab() === 'clients'"
              (click)="tab.set('clients')"
            >
              Clientes
            </button>
            <button
              class="btn secondary tab-btn"
              [class.active]="tab() === 'roles'"
              (click)="tab.set('roles')"
            >
              Roles
            </button>
            <button
              class="btn secondary tab-btn"
              [class.active]="tab() === 'audiences'"
              (click)="tab.set('audiences')"
            >
              Audiencias
            </button>
            @if (isSuperadmin()) {
              <button
                class="btn secondary tab-btn"
                [class.active]="tab() === 'security'"
                (click)="tab.set('security')"
              >
                Seguridad
              </button>
            }
            <button
              class="btn secondary tab-btn"
              [class.active]="tab() === 'users'"
              (click)="tab.set('users')"
            >
              Usuarios
            </button>
          </nav>
        </header>
        @switch (tab()) {
          @case ('clients') {
            <app-detail-clients [appCode]="appCode()" />
          }
          @case ('roles') {
            <app-detail-roles [appCode]="appCode()" />
          }
          @case ('audiences') {
            <app-detail-audiences [appCode]="appCode()" />
          }
          @case ('security') {
            @if (isSuperadmin()) {
              <app-detail-security [appCode]="appCode()" />
            }
          }
          @case ('users') {
            <app-detail-users [appCode]="appCode()" />
          }
        }
      </section>
    } @else {
      <p role="status">Cargando aplicación...</p>
    }
  `,
  styleUrls: ['./app-detail-shared.css'],
})
export class AppDetailPageComponent {
  private readonly route = inject(ActivatedRoute);
  private readonly api = inject(AdminApiService);
  private readonly router = inject(Router);
  private readonly perms = inject(PermissionsService);
  private readonly reload = signal(0);
  readonly app = signal<AppResponse | null>(null);
  readonly error = signal<string | null>(null);
  readonly tab = signal<Tab>('clients');
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());
  readonly appCode = toSignal(this.route.paramMap.pipe(map((params) => params.get('code') ?? '')), {
    initialValue: '',
  });

  constructor() {
    effect((onCleanup) => {
      const code = this.appCode();
      this.reload();
      this.app.set(null);
      this.error.set(null);
      this.tab.set('clients');
      if (!code) {
        void this.router.navigateByUrl('/app/apps');
        return;
      }
      const subscription = this.api.getApp(code).subscribe({
        next: (app) => this.app.set(app),
        error: (error: unknown) => this.error.set(humanizeError(error)),
      });
      onCleanup(() => subscription.unsubscribe());
    });
  }
  loadApp(): void {
    this.reload.update((value) => value + 1);
  }
  goBack(): void {
    void this.router.navigateByUrl('/app/apps');
  }
}
