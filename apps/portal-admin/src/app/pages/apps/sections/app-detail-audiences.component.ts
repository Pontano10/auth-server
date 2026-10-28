import { computed } from '@angular/core';
import { PermissionsService } from '../../../core/permissions.service';
import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { humanizeError } from '../../../utils/humanize-error';

import {
  Component,
  Input,
  OnChanges,
  SimpleChanges,
  effect,
  inject,
  signal,
  untracked,
} from '@angular/core';
import { toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router } from '@angular/router';
import { FormsModule } from '@angular/forms';
import { Subscription, map, of, switchMap } from 'rxjs';
import { ModalDialogComponent } from '../../shared/modal-dialog.component';
import {
  AdminApiService,
  AudienceCreateRequest,
  AudienceResponse,
  EndpointPolicyResponse,
  EndpointPolicyUpsertRequest,
  RoleResponse,
} from '../../../services/admin-api.service';

@Component({
  standalone: true,
  selector: 'app-detail-audiences',
  imports: [FormsModule, ModalDialogComponent],
  template: `
    <section class="stack">
      @if (!selectedAudience()) {
        <div class="card-surface section-box">
          <div class="row space">
            <div>
              <h3>Audiencias</h3>
              <p class="muted">Las APIs que los clientes de esta aplicación pueden llamar.</p>
            </div>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="loadAudiences()"
                [disabled]="busy()"
              >
                Recargar
              </button>
              @if (isSuperadmin()) {
                <button
                  class="btn primary"
                  type="button"
                  (click)="openAudienceDialog()"
                  [disabled]="busy()"
                >
                  Nueva audiencia
                </button>
              }
            </div>
          </div>
          @if (errorAudiences()) {
            <p class="muted" role="alert">{{ errorAudiences() }}</p>
          }
          <div class="table-scroll">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Audiencia</th>
                  <th scope="col">Descripción</th>
                  <th scope="col"><span class="sr-only">Acciones</span></th>
                </tr>
              </thead>
              <tbody>
                @for (a of pageItems(); track a.id) {
                  <tr
                    class="aud-row"
                    tabindex="0"
                    (click)="openAudience(a)"
                    (keydown.enter)="$event.target === $event.currentTarget && openAudience(a)"
                    (keydown.space)="
                      $event.target === $event.currentTarget && $event.preventDefault();
                      $event.target === $event.currentTarget && openAudience(a)
                    "
                  >
                    <td>
                      <strong>{{ a.aud }}</strong>
                    </td>
                    <td class="muted">{{ a.description || 'Sin descripción' }}</td>
                    <td class="actions-cell">
                      <button
                        class="btn secondary"
                        type="button"
                        (click)="openAudience(a); $event.stopPropagation()"
                      >
                        Configurar
                      </button>
                      @if (isSuperadmin()) {
                        <button
                          class="btn secondary"
                          type="button"
                          (click)="openAudienceDialog(a); $event.stopPropagation()"
                          [disabled]="busy()"
                        >
                          Editar
                        </button>
                        <button
                          class="btn danger"
                          type="button"
                          (click)="deleteAudience(a); $event.stopPropagation()"
                          [disabled]="busy()"
                        >
                          Eliminar
                        </button>
                      }
                    </td>
                  </tr>
                } @empty {
                  @if (!busy()) {
                    <tr>
                      <td colspan="3" class="muted">Sin audiencias.</td>
                    </tr>
                  }
                }
              </tbody>
            </table>
          </div>
          @if (audiences().length > pageSize) {
            <nav class="pager" aria-label="Páginas de audiencias">
              <button
                class="btn secondary sm"
                type="button"
                (click)="goToPage(-1)"
                [disabled]="page() === 0"
              >
                Anterior
              </button>
              <span class="muted"
                >Página {{ page() + 1 }} de {{ pageCount() }} ·
                {{ audiences().length }} audiencias</span
              >
              <button
                class="btn secondary sm"
                type="button"
                (click)="goToPage(1)"
                [disabled]="page() + 1 >= pageCount()"
              >
                Siguiente
              </button>
            </nav>
          }
        </div>
      } @else if (selectedAudience(); as a) {
        <div class="card-surface section-box">
          <div class="row space">
            <div>
              <p class="eyebrow">Audiencia</p>
              <h3>{{ a.aud }}</h3>
              <p class="muted">{{ a.description || 'Sin descripción' }}</p>
            </div>
            <div class="row gap">
              <button class="btn secondary" type="button" (click)="closeAudience()">
                Volver a audiencias
              </button>
              @if (isSuperadmin()) {
                <button
                  class="btn secondary"
                  type="button"
                  (click)="openAudienceDialog(a)"
                  [disabled]="busy()"
                >
                  Editar audiencia
                </button>
              }
            </div>
          </div>
        </div>

        <div class="card-surface section-box">
          <div class="row space">
            <div>
              <h3>Endpoint policies</h3>
              <p class="muted">Qué rutas de la API permite esta audiencia y a qué roles.</p>
            </div>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="reloadEndpointPolicies()"
                [disabled]="busy()"
              >
                Recargar
              </button>
              @if (isSuperadmin()) {
                <button
                  class="btn primary"
                  type="button"
                  (click)="openPolicyDialog()"
                  [disabled]="busy()"
                >
                  Nueva policy
                </button>
              }
            </div>
          </div>
          @if (errorEndpointPolicies()) {
            <p class="muted" role="alert">{{ errorEndpointPolicies() }}</p>
          }
          <div class="table-scroll">
            <table class="data-table">
              <thead>
                <tr>
                  <th scope="col">Estado</th>
                  <th scope="col">Método</th>
                  <th scope="col">Ruta</th>
                  <th scope="col">Roles</th>
                  <th scope="col">Descripción</th>
                  <th scope="col"><span class="sr-only">Acciones</span></th>
                </tr>
              </thead>
              <tbody>
                @for (ep of endpointPolicies(); track ep.id) {
                  <tr class="policy-item">
                    <td>
                      <span class="badge" [class.ok]="ep.enabled" [class.warn]="!ep.enabled">{{
                        ep.enabled ? 'Activa' : 'Desactivada'
                      }}</span>
                    </td>
                    <td>
                      <span
                        class="method-pill"
                        [class.get]="ep.httpMethod === 'GET'"
                        [class.post]="ep.httpMethod === 'POST'"
                        [class.put]="ep.httpMethod === 'PUT'"
                        [class.delete]="ep.httpMethod === 'DELETE'"
                        [class.patch]="ep.httpMethod === 'PATCH'"
                        [class.options]="ep.httpMethod === 'OPTIONS'"
                        >{{ ep.httpMethod }}</span
                      >
                    </td>
                    <td>
                      <code class="path-pill">{{ ep.pathPattern }}</code>
                    </td>
                    <td>
                      @for (role of ep.roles; track role) {
                        <span class="role-chip">{{ role }}</span>
                      } @empty {
                        <span class="muted small">Sin roles</span>
                      }
                    </td>
                    <td class="muted">{{ ep.description || '—' }}</td>
                    <td class="actions-cell">
                      @if (isSuperadmin()) {
                        <button
                          class="btn secondary"
                          type="button"
                          (click)="openPolicyDialog(ep)"
                          [disabled]="busy()"
                        >
                          Editar
                        </button>
                        <button
                          class="btn danger"
                          type="button"
                          (click)="deleteEndpointPolicy(ep)"
                          [disabled]="busy()"
                        >
                          Eliminar
                        </button>
                      }
                    </td>
                  </tr>
                } @empty {
                  @if (!busy()) {
                    <tr>
                      <td colspan="6" class="muted">Sin policies.</td>
                    </tr>
                  }
                }
              </tbody>
            </table>
          </div>
        </div>
      }

      @if (audienceDialogOpen()) {
        <app-modal
          [heading]="editingAudienceId ? 'Editar audiencia' : 'Nueva audiencia'"
          (closed)="closeAudienceDialog()"
        >
          <form class="form" (ngSubmit)="saveAudience()" #audForm="ngForm">
            <fieldset class="form-fields" [disabled]="busy()">
              <label class="field">
                <span>aud</span>
                <input class="input" name="aud" [(ngModel)]="audienceModel.aud" required />
              </label>
              <label class="field">
                <span>Descripción</span>
                <input
                  class="input"
                  name="audDescription"
                  [(ngModel)]="audienceModel.description"
                />
              </label>
              @if (errorAudiences()) {
                <p class="muted" role="alert">{{ errorAudiences() }}</p>
              }
              <div class="row gap">
                <button class="btn primary" type="submit" [disabled]="audForm.invalid || busy()">
                  {{ editingAudienceId ? 'Guardar' : 'Crear' }}
                </button>
                <button class="btn secondary" type="button" (click)="closeAudienceDialog()">
                  Cancelar
                </button>
              </div>
            </fieldset>
          </form>
        </app-modal>
      }

      @if (policyDialogOpen()) {
        <app-modal
          [heading]="editingEndpointPolicyId ? 'Editar policy' : 'Nueva policy'"
          (closed)="closePolicyDialog()"
        >
          <form class="form" (ngSubmit)="saveEndpointPolicy()" #policyForm="ngForm">
            <fieldset class="form-fields" [disabled]="busy()">
              <div class="grid-two">
                <label class="field">
                  <span>Método HTTP</span>
                  <select
                    class="select"
                    name="policyMethod"
                    [(ngModel)]="endpointPolicyModel.httpMethod"
                    required
                  >
                    <option value="GET">GET</option>
                    <option value="POST">POST</option>
                    <option value="PUT">PUT</option>
                    <option value="DELETE">DELETE</option>
                    <option value="PATCH">PATCH</option>
                    <option value="OPTIONS">OPTIONS</option>
                  </select>
                </label>
                <label class="row gap small toggle-label">
                  <span>Activa</span>
                  <span class="toggle">
                    <input
                      type="checkbox"
                      [(ngModel)]="endpointPolicyModel.enabled"
                      name="policyEnabled"
                    />
                    <span class="toggle-slider"></span>
                  </span>
                </label>
              </div>
              <label class="field">
                <span>Ruta</span>
                <input
                  class="input"
                  name="policyPath"
                  [(ngModel)]="endpointPolicyModel.pathPattern"
                  placeholder="/api/**"
                  required
                />
              </label>
              <label class="field">
                <span>Descripción</span>
                <input
                  class="input"
                  name="policyDescription"
                  [(ngModel)]="endpointPolicyModel.description"
                  maxlength="512"
                  placeholder="Ej: Listar compañías (solo admin)"
                />
              </label>
              <div class="field">
                <span>Roles permitidos</span>
                <div class="pill-box">
                  @for (r of roles(); track r.id) {
                    <label class="row gap small">
                      <input
                        type="checkbox"
                        [checked]="policyRoles.includes(r.name)"
                        (change)="togglePolicyRole(r.name, $event)"
                      />
                      <span>{{ r.name }}</span>
                    </label>
                  } @empty {
                    <span class="muted small">Esta aplicación aún no tiene roles.</span>
                  }
                </div>
              </div>
              @if (errorEndpointPolicies()) {
                <p class="muted" role="alert">{{ errorEndpointPolicies() }}</p>
              }
              <div class="row gap">
                <button class="btn primary" type="submit" [disabled]="policyForm.invalid || busy()">
                  {{ editingEndpointPolicyId ? 'Guardar' : 'Crear' }}
                </button>
                <button class="btn secondary" type="button" (click)="closePolicyDialog()">
                  Cancelar
                </button>
              </div>
            </fieldset>
          </form>
        </app-modal>
      }
    </section>
  `,
  styleUrls: ['../app-detail-shared.css'],
  styles: [
    `
      .aud-row {
        cursor: pointer;
      }
      .aud-row:hover,
      .aud-row:focus-visible {
        background: var(--accent-soft);
      }
      .actions-cell {
        white-space: nowrap;
        text-align: right;
      }
      .actions-cell .btn + .btn {
        margin-left: 6px;
      }
      .pager {
        display: flex;
        align-items: center;
        gap: 12px;
        margin: 10px 0 0;
      }
    `,
  ],
})
export class AppDetailAudiencesComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);
  private readonly route = inject(ActivatedRoute);
  private readonly router = inject(Router);
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());

  @Input({ required: true }) appCode = '';

  readonly pageSize = 15;
  readonly page = signal(0);
  readonly busy = signal(false);
  readonly audiences = signal<AudienceResponse[]>([]);
  readonly selectedAudience = signal<AudienceResponse | null>(null);
  readonly errorAudiences = signal<string | null>(null);
  readonly endpointPolicies = signal<EndpointPolicyResponse[]>([]);
  readonly errorEndpointPolicies = signal<string | null>(null);
  readonly roles = signal<RoleResponse[]>([]);
  readonly audienceDialogOpen = signal(false);
  readonly policyDialogOpen = signal(false);

  readonly pageCount = computed(() =>
    Math.max(1, Math.ceil(this.audiences().length / this.pageSize)),
  );
  readonly pageItems = computed(() => {
    const start = Math.min(this.page(), this.pageCount() - 1) * this.pageSize;
    return this.audiences().slice(start, start + this.pageSize);
  });

  /** The audience open in the detail view is kept in the URL (`?audience=`) so breadcrumbs and back work. */
  private readonly audienceParam = toSignal(
    this.route.queryParamMap.pipe(map((params) => params.get('audience'))),
    { initialValue: null },
  );

  audienceModel: AudienceCreateRequest = {
    aud: '',
    description: '',
  };
  editingAudienceId: number | null = null;

  endpointPolicyModel: EndpointPolicyUpsertRequest = {
    httpMethod: 'GET',
    pathPattern: '',
    description: '',
    enabled: true,
  };
  editingEndpointPolicyId: number | null = null;
  policyRoles: string[] = [];

  constructor() {
    effect(() => {
      const aud = this.audienceParam();
      const list = this.audiences();
      untracked(() => {
        const found = aud ? (list.find((a) => a.aud === aud) ?? null) : null;
        const current = this.selectedAudience();
        if (found?.id === current?.id) {
          if (found && current !== found) this.selectedAudience.set(found);
          return;
        }
        this.selectedAudience.set(found);
        this.endpointPolicies.set([]);
        this.closePolicyDialog();
        if (found) this.loadEndpointPolicies(found.id);
      });
    });
  }

  ngOnChanges(changes: SimpleChanges): void {
    const change = changes['appCode'];
    if (!change || change.currentValue === change.previousValue) return;
    if (!this.appCode) return;
    this.page.set(0);
    this.closeAudienceDialog();
    this.closePolicyDialog();
    this.loadAudiences();
    this.loadRoles();
  }

  loadAudiences(): void {
    if (!this.appCode) return;
    this.api
      .listAudiences(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => this.audiences.set(list),
        error: (err) => this.errorAudiences.set(this.humanize(err)),
      });
  }

  loadRoles(): void {
    if (!this.appCode) return;
    this.api
      .listRoles(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => this.roles.set(list),
        error: (err) => this.errorAudiences.set(this.humanize(err)),
      });
  }

  goToPage(delta: number): void {
    this.page.set(Math.min(Math.max(0, this.page() + delta), this.pageCount() - 1));
  }

  openAudience(a: AudienceResponse): void {
    this.setAudienceParam(a.aud);
  }

  closeAudience(): void {
    this.setAudienceParam(null);
  }

  private setAudienceParam(aud: string | null): void {
    void this.router.navigate([], {
      relativeTo: this.route,
      queryParams: { audience: aud },
      queryParamsHandling: 'merge',
    });
  }

  openAudienceDialog(a?: AudienceResponse): void {
    if (this.busy()) return;
    this.errorAudiences.set(null);
    this.editingAudienceId = a?.id ?? null;
    this.audienceModel = { aud: a?.aud ?? '', description: a?.description ?? '' };
    this.audienceDialogOpen.set(true);
  }

  closeAudienceDialog(): void {
    this.audienceDialogOpen.set(false);
    this.editingAudienceId = null;
    this.audienceModel = { aud: '', description: '' };
  }

  saveAudience(): void {
    if (!this.isSuperadmin() || this.busy()) return;
    if (!this.appCode) return;
    const aud = this.audienceModel.aud.trim();
    if (!aud) return;
    this.busy.set(true);
    this.errorAudiences.set(null);

    const payload: AudienceCreateRequest = {
      aud,
      description: this.audienceModel.description?.trim() ?? '',
    };
    const wasEditing = this.editingAudienceId !== null;
    const previous = this.selectedAudience();

    const request$ = this.editingAudienceId
      ? this.api.updateAudience(this.appCode, this.editingAudienceId, payload)
      : this.api.createAudience(this.appCode, payload);

    request$.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (saved) => {
        const nextList = [...this.audiences().filter((a) => a.id !== saved.id), saved].sort(
          (x, y) => x.aud.localeCompare(y.aud),
        );
        this.audiences.set(nextList);
        this.busy.set(false);
        this.closeAudienceDialog();
        if (wasEditing && previous?.id === saved.id) {
          this.setAudienceParam(saved.aud);
        } else if (!wasEditing) {
          this.openAudience(saved);
        }
      },
      error: (err) => {
        this.errorAudiences.set(this.humanize(err));
        this.busy.set(false);
      },
    });
  }

  deleteAudience(a: AudienceResponse): void {
    if (!this.isSuperadmin() || this.busy()) return;
    if (!this.appCode) return;
    if (!confirm(`Eliminar audience ${a.aud}?`)) return;
    this.busy.set(true);
    this.errorAudiences.set(null);
    this.api
      .deleteAudience(this.appCode, a.id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.audiences.set(this.audiences().filter((x) => x.id !== a.id));
          this.busy.set(false);
        },
        error: (err) => {
          this.errorAudiences.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  reloadEndpointPolicies(): void {
    const selected = this.selectedAudience();
    if (!selected) return;
    this.loadEndpointPolicies(selected.id);
  }

  private policiesRequest?: Subscription;

  private loadEndpointPolicies(audienceId: number): void {
    if (!this.appCode) return;
    this.policiesRequest?.unsubscribe();
    this.errorEndpointPolicies.set(null);
    this.policiesRequest = this.api
      .listEndpointPolicies(this.appCode, audienceId)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => this.endpointPolicies.set(list),
        error: (err) => this.errorEndpointPolicies.set(this.humanize(err)),
      });
  }

  openPolicyDialog(ep?: EndpointPolicyResponse): void {
    if (this.busy()) return;
    this.errorEndpointPolicies.set(null);
    this.editingEndpointPolicyId = ep?.id ?? null;
    this.endpointPolicyModel = ep
      ? {
          httpMethod: ep.httpMethod,
          pathPattern: ep.pathPattern,
          description: ep.description ?? '',
          enabled: ep.enabled,
        }
      : { httpMethod: 'GET', pathPattern: '', description: '', enabled: true };
    this.policyRoles = ep ? [...ep.roles] : [];
    this.policyDialogOpen.set(true);
  }

  closePolicyDialog(): void {
    this.policyDialogOpen.set(false);
    this.editingEndpointPolicyId = null;
    this.endpointPolicyModel = {
      httpMethod: 'GET',
      pathPattern: '',
      description: '',
      enabled: true,
    };
    this.policyRoles = [];
  }

  saveEndpointPolicy(): void {
    if (!this.isSuperadmin() || this.busy()) return;
    if (!this.appCode) return;
    const audience = this.selectedAudience();
    if (!audience) return;
    const pathPattern = this.endpointPolicyModel.pathPattern.trim();
    if (!pathPattern) return;
    const description = (this.endpointPolicyModel.description ?? '').trim();
    this.busy.set(true);
    this.errorEndpointPolicies.set(null);

    const payload: EndpointPolicyUpsertRequest = {
      httpMethod: this.endpointPolicyModel.httpMethod,
      pathPattern,
      description: description || null,
      enabled: this.endpointPolicyModel.enabled ?? true,
    };
    const roles = [...this.policyRoles];

    const request$ = this.editingEndpointPolicyId
      ? this.api.updateEndpointPolicy(
          this.appCode,
          audience.id,
          this.editingEndpointPolicyId,
          payload,
        )
      : this.api.createEndpointPolicy(this.appCode, audience.id, payload);

    request$
      .pipe(
        switchMap((saved) =>
          this.sameRoles(saved.roles, roles)
            ? of(saved)
            : this.api.setEndpointPolicyRoles(this.appCode, saved.id, { roles }),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe({
        next: (saved) => {
          const nextList = [
            ...this.endpointPolicies().filter((p) => p.id !== saved.id),
            saved,
          ].sort((x, y) =>
            (x.httpMethod + x.pathPattern).localeCompare(y.httpMethod + y.pathPattern),
          );
          this.endpointPolicies.set(nextList);
          this.busy.set(false);
          this.closePolicyDialog();
        },
        error: (err) => {
          this.errorEndpointPolicies.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  deleteEndpointPolicy(ep: EndpointPolicyResponse): void {
    if (!this.isSuperadmin() || this.busy()) return;
    if (!this.appCode) return;
    if (!confirm(`Eliminar policy ${ep.httpMethod} ${ep.pathPattern}?`)) return;
    const audience = this.selectedAudience();
    if (!audience) return;
    this.busy.set(true);
    this.errorEndpointPolicies.set(null);
    this.api
      .deleteEndpointPolicy(this.appCode, audience.id, ep.id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.endpointPolicies.set(this.endpointPolicies().filter((p) => p.id !== ep.id));
          this.busy.set(false);
        },
        error: (err) => {
          this.errorEndpointPolicies.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  togglePolicyRole(role: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    if (checked) {
      if (!this.policyRoles.includes(role)) {
        this.policyRoles.push(role);
      }
      return;
    }
    this.policyRoles = this.policyRoles.filter((r) => r !== role);
  }

  private sameRoles(a: string[], b: string[]): boolean {
    return a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n');
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
