import { CommonModule } from '@angular/common';
import { Component, computed, effect, inject, signal } from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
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
import { AppDetailSettingsComponent } from './sections/app-detail-settings.component';
import { AppDetailErasureComponent } from './sections/app-detail-erasure.component';
import { ScopeLadderComponent } from '../shared/scope-ladder.component';

interface TabItem {
  id: Tab;
  label: string;
}
type Tab =
  | 'clients'
  | 'roles'
  | 'audiences'
  | 'attributes'
  | 'branding'
  | 'security'
  | 'users'
  | 'erasure'
  | 'settings';
const TABS: readonly Tab[] = [
  'clients',
  'roles',
  'audiences',
  'attributes',
  'branding',
  'security',
  'users',
  'erasure',
  'settings',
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
    AppDetailSettingsComponent,
    AppDetailErasureComponent,
    RouterLink,
    ScopeLadderComponent,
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
        @if (clientView()) {
          <!-- A client is its own page: the app's tabs give way to the client's sections. -->
          <a
            class="eyebrow-link"
            [routerLink]="['/app/apps', current.code]"
            [queryParams]="{ tab: 'clients' }"
          >
            ← {{ current.name }} · Clientes
          </a>
          <app-detail-clients [appCode]="appCode()" />
        } @else {
          <a class="eyebrow-link" routerLink="/app/apps">← Aplicaciones</a>
          <header class="page-header">
            <div>
              <h1>
                {{ current.name }} <span class="code-tag">{{ current.code }}</span>
              </h1>
              <p class="lead">{{ current.description || 'Sin descripción' }}</p>
            </div>
          </header>
          <nav class="subtabs" aria-label="Secciones de la aplicación">
            @for (t of tabList(); track t.id) {
              <a
                class="subtab"
                [routerLink]="[]"
                [queryParams]="{
                  tab: t.id === 'clients' ? null : t.id,
                  client: null,
                  section: null,
                }"
                queryParamsHandling="merge"
                [attr.aria-current]="tab() === t.id ? 'page' : null"
                >{{ t.label }}</a
              >
            }
          </nav>
          <div class="tab-body">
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
                  <app-scope-ladder here="APP" [names]="{ APP: current.code }" />
                  <app-detail-security [appCode]="appCode()" />
                }
              }
              @case ('users') {
                <app-detail-users [appCode]="appCode()" />
              }
              @case ('erasure') {
                <app-detail-erasure [appCode]="appCode()" />
              }
              @case ('settings') {
                @if (isSuperadmin()) {
                  <app-detail-settings [app]="current" (changed)="app.set($event)" />
                }
              }
            }
          </div>
        }
      </section>
    } @else {
      <p role="status" class="muted">Cargando aplicación…</p>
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
    { id: 'erasure', label: 'Bajas y rastro' },
    ...(this.isSuperadmin() ? [{ id: 'settings' as Tab, label: 'Ajustes' }] : []),
  ]);
  /** ?client=<id|new> shows that client as its own page. */
  readonly clientView = toSignal(
    this.route.queryParamMap.pipe(map((params) => !!params.get('client'))),
    { initialValue: false },
  );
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
  goBack(): void {
    void this.router.navigateByUrl('/app/apps');
  }
}
