import { CommonModule } from '@angular/common';
import { Component, computed, effect, inject, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router } from '@angular/router';
import { map } from 'rxjs';
import { PermissionsService } from '../../core/permissions.service';
import { AdminApiService, AppResponse } from '../../services/admin-api.service';
import { humanizeError } from '../../utils/humanize-error';
import { AppDetailAttributesComponent } from './sections/app-detail-attributes.component';
import { AppDetailBrandingComponent } from './sections/app-detail-branding.component';
import { AppDetailAudiencesComponent } from './sections/app-detail-audiences.component';
import { AppDetailClientsComponent } from './sections/app-detail-clients.component';
import { AppDetailRolesComponent } from './sections/app-detail-roles.component';
import { AppDetailSecurityComponent } from './sections/app-detail-security.component';
import { AppDetailUsersComponent } from './sections/app-detail-users.component';

interface TabItem {
  id: Tab;
  label: string;
}
type Tab = 'clients' | 'roles' | 'audiences' | 'attributes' | 'branding' | 'security' | 'users';
const TABS: readonly Tab[] = [
  'clients',
  'roles',
  'audiences',
  'attributes',
  'branding',
  'security',
  'users',
];
function toTab(value: string | null): Tab {
  return TABS.includes(value as Tab) ? (value as Tab) : 'clients';
}

@Component({
  standalone: true,
  selector: 'app-detail-page',
  imports: [
    CommonModule,
    AppDetailAttributesComponent,
    AppDetailBrandingComponent,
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
        </header>
        <nav class="subtabs" aria-label="Secciones de la aplicación">
          @for (t of tabList(); track t.id) {
            <button
              type="button"
              class="subtab"
              [class.active]="tab() === t.id"
              [attr.aria-current]="tab() === t.id ? 'page' : null"
              (click)="selectTab(t.id)"
            >
              {{ t.label }}
            </button>
          }
        </nav>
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
          @case ('attributes') {
            <app-detail-attributes [appCode]="appCode()" />
          }
          @case ('branding') {
            @if (isSuperadmin()) {
              <app-detail-branding [appCode]="appCode()" />
            }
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
  readonly tab = toSignal(
    this.route.queryParamMap.pipe(map((params) => toTab(params.get('tab')))),
    { initialValue: 'clients' as Tab },
  );
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());
  readonly tabList = computed<TabItem[]>(() => [
    { id: 'clients', label: 'Clientes' },
    { id: 'roles', label: 'Roles' },
    { id: 'audiences', label: 'Audiencias' },
    { id: 'attributes', label: 'Atributos' },
    ...(this.isSuperadmin() ? [{ id: 'branding' as Tab, label: 'Marca' }] : []),
    ...(this.isSuperadmin() ? [{ id: 'security' as Tab, label: 'Seguridad' }] : []),
    { id: 'users', label: 'Usuarios' },
  ]);
  readonly appCode = toSignal(this.route.paramMap.pipe(map((params) => params.get('code') ?? '')), {
    initialValue: '',
  });

  constructor() {
    effect((onCleanup) => {
      const code = this.appCode();
      this.reload();
      this.app.set(null);
      this.error.set(null);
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
  /** Each tab has its own address so it can be shared, bookmarked and reached with "back". */
  selectTab(tab: Tab): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { tab: tab === 'clients' ? null : tab, client: null },
      queryParamsHandling: 'merge',
    });
  }
  goBack(): void {
    void this.router.navigateByUrl('/app/apps');
  }
}
