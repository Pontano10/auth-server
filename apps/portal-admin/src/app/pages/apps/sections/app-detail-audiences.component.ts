import { computed } from '@angular/core';
import { PermissionsService } from '../../../core/permissions.service';
import { DestroyRef } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { humanizeError } from '../../../utils/humanize-error';

import { Component, Input, OnChanges, SimpleChanges, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Subscription } from 'rxjs';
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
  imports: [FormsModule],
  template: `
    <section class="stack">
      <div class="card-surface section-box">
        <div class="row space">
          <h3>Audiencias</h3>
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
                (click)="resetAudienceForm()"
                [disabled]="busy()"
              >
                Nuevo
              </button>
            }
          </div>
        </div>
        @if (errorAudiences()) {
          <p class="muted">{{ errorAudiences() }}</p>
        }
        <ul class="role-list">
          @for (a of audiences(); track a.id) {
            <li
              tabindex="0"
              (click)="selectAudience(a)"
              (keydown.enter)="$event.target === $event.currentTarget && selectAudience(a)"
              (keydown.space)="
                $event.target === $event.currentTarget && $event.preventDefault();
                $event.target === $event.currentTarget && selectAudience(a)
              "
              [class.selected]="selectedAudience()?.id === a.id"
            >
              <div>
                <strong>{{ a.aud }}</strong>
                <p class="muted">{{ a.description || 'Sin descripcion' }}</p>
              </div>
              <div class="row gap">
                @if (isSuperadmin()) {
                  <button
                    class="btn secondary"
                    type="button"
                    (click)="startEditAudience(a); $event.stopPropagation()"
                    [disabled]="busy()"
                  >
                    Editar
                  </button>
                }
                @if (isSuperadmin()) {
                  <button
                    class="btn danger"
                    type="button"
                    (click)="deleteAudience(a); $event.stopPropagation()"
                    [disabled]="busy()"
                  >
                    Eliminar
                  </button>
                }
              </div>
            </li>
          }
          @if (!audiences().length && !busy()) {
            <p>Sin audiencias.</p>
          }
        </ul>
      </div>

      @if (isSuperadmin()) {
        <form class="card-surface form" (ngSubmit)="saveAudience()" #audForm="ngForm">
          <fieldset class="form-fields" [disabled]="busy()">
            <h3>{{ editingAudienceId ? 'Editar audience' : 'Nueva audience' }}</h3>
            <label class="field">
              <span>aud</span>
              <input class="input" name="aud" [(ngModel)]="audienceModel.aud" required />
            </label>
            <label class="field">
              <span>Descripcion</span>
              <input class="input" name="audDescription" [(ngModel)]="audienceModel.description" />
            </label>
            <div class="row gap">
              <button class="btn primary" type="submit" [disabled]="audForm.invalid || busy()">
                {{ editingAudienceId ? 'Actualizar' : 'Crear' }}
              </button>
              @if (isSuperadmin()) {
                <button class="btn secondary" type="button" (click)="resetAudienceForm()">
                  Limpiar
                </button>
              }
            </div>
          </fieldset>
        </form>
      }

      <div class="card-surface section-box">
        <div class="row space">
          <h3>Endpoint policies</h3>
          <div class="row gap">
            <button
              class="btn secondary"
              type="button"
              (click)="reloadEndpointPolicies()"
              [disabled]="busy() || !selectedAudience()"
            >
              Recargar
            </button>
            @if (isSuperadmin()) {
              <button
                class="btn primary"
                type="button"
                (click)="resetEndpointPolicyForm()"
                [disabled]="busy() || !selectedAudience()"
              >
                Nuevo
              </button>
            }
          </div>
        </div>
        @if (selectedAudience(); as a) {
          <p class="muted">Audience: {{ a.aud }}</p>
        } @else {
          <p class="muted">Selecciona una audiencia para ver y gestionar sus policies.</p>
        }
        @if (errorEndpointPolicies()) {
          <p class="muted">{{ errorEndpointPolicies() }}</p>
        }
        @if (selectedAudience()) {
          <ul class="role-list">
            @for (ep of endpointPolicies(); track ep.id) {
              <li
                class="policy-item"
                tabindex="0"
                (click)="selectEndpointPolicy(ep)"
                (keydown.enter)="$event.target === $event.currentTarget && selectEndpointPolicy(ep)"
                (keydown.space)="
                  $event.target === $event.currentTarget && $event.preventDefault();
                  $event.target === $event.currentTarget && selectEndpointPolicy(ep)
                "
                [class.selected]="selectedEndpointPolicy()?.id === ep.id"
              >
                <div>
                  <div class="policy-head">
                    <span
                      class="status-dot"
                      [class.enabled]="ep.enabled"
                      [class.disabled]="!ep.enabled"
                    ></span>
                    <span
                      class="method-pill"
                      [class.get]="ep.httpMethod === 'GET'"
                      [class.post]="ep.httpMethod === 'POST'"
                      [class.put]="ep.httpMethod === 'PUT'"
                      [class.delete]="ep.httpMethod === 'DELETE'"
                      [class.patch]="ep.httpMethod === 'PATCH'"
                      [class.options]="ep.httpMethod === 'OPTIONS'"
                    >
                      {{ ep.httpMethod }}
                    </span>
                    <code class="path-pill">{{ ep.pathPattern }}</code>
                  </div>
                  <div class="policy-roles">
                    <span class="roles-label">Roles</span>
                    @if (ep.roles.length) {
                      @for (role of ep.roles; track role) {
                        <span class="role-chip">{{ role }}</span>
                      }
                    } @else {
                      <span class="muted small">Sin roles</span>
                    }
                    @if (ep.description) {
                      <span class="policy-desc">{{ ep.description }}</span>
                    }
                  </div>
                  <p class="muted policy-legacy">
                    Enabled: {{ ep.enabled ? 'Si' : 'No' }} ú Roles:
                    {{ ep.roles.join(', ') || 'N/A' }}
                  </p>
                </div>
                <div class="row gap">
                  @if (isSuperadmin()) {
                    <button
                      class="btn secondary"
                      type="button"
                      (click)="startEditEndpointPolicy(ep); $event.stopPropagation()"
                      [disabled]="busy()"
                    >
                      Editar
                    </button>
                  }
                  @if (isSuperadmin()) {
                    <button
                      class="btn danger"
                      type="button"
                      (click)="deleteEndpointPolicy(ep); $event.stopPropagation()"
                      [disabled]="busy()"
                    >
                      Eliminar
                    </button>
                  }
                </div>
              </li>
            }
            @if (!endpointPolicies().length && !busy()) {
              <p>Sin policies.</p>
            }
          </ul>
        }
      </div>

      @if (selectedAudience()) {
        @if (isSuperadmin()) {
          <form class="card-surface form" (ngSubmit)="saveEndpointPolicy()" #policyForm="ngForm">
            <fieldset class="form-fields" [disabled]="busy()">
              <h3>{{ editingEndpointPolicyId ? 'Editar policy' : 'Nueva policy' }}</h3>
              <div class="grid-two">
                <label class="field">
                  <span>HTTP method</span>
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
                  <span>Enabled</span>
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
                <span>Path pattern</span>
                <input
                  class="input"
                  name="policyPath"
                  [(ngModel)]="endpointPolicyModel.pathPattern"
                  required
                />
              </label>
              <label class="field">
                <span>Descripcion</span>
                <input
                  class="input"
                  name="policyDescription"
                  [(ngModel)]="endpointPolicyModel.description"
                  maxlength="512"
                  placeholder="Ej: Listar compañías (solo admin)"
                />
              </label>

              @if (selectedEndpointPolicy()) {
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
                    }
                  </div>
                  <div class="row gap">
                    @if (isSuperadmin()) {
                      <button
                        class="btn secondary"
                        type="button"
                        (click)="saveEndpointPolicyRoles()"
                        [disabled]="busy()"
                      >
                        Guardar roles
                      </button>
                    }
                  </div>
                </div>
              }

              <div class="row gap">
                <button class="btn primary" type="submit" [disabled]="policyForm.invalid || busy()">
                  {{ editingEndpointPolicyId ? 'Actualizar' : 'Crear' }}
                </button>
                @if (isSuperadmin()) {
                  <button class="btn secondary" type="button" (click)="resetEndpointPolicyForm()">
                    Limpiar
                  </button>
                }
              </div>
            </fieldset>
          </form>
        }
      }
    </section>
  `,
  styleUrls: ['../app-detail-shared.css'],
})
export class AppDetailAudiencesComponent implements OnChanges {
  private readonly destroyRef = inject(DestroyRef);
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());

  @Input({ required: true }) appCode = '';

  readonly busy = signal(false);
  readonly audiences = signal<AudienceResponse[]>([]);
  readonly selectedAudience = signal<AudienceResponse | null>(null);
  readonly errorAudiences = signal<string | null>(null);
  readonly endpointPolicies = signal<EndpointPolicyResponse[]>([]);
  readonly selectedEndpointPolicy = signal<EndpointPolicyResponse | null>(null);
  readonly errorEndpointPolicies = signal<string | null>(null);
  readonly roles = signal<RoleResponse[]>([]);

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

  ngOnChanges(changes: SimpleChanges): void {
    const change = changes['appCode'];
    if (!change || change.currentValue === change.previousValue) return;
    if (!this.appCode) return;
    this.resetAudienceForm();
    this.resetEndpointPolicyForm();
    this.loadAudiences();
    this.loadRoles();
  }

  loadAudiences(): void {
    if (!this.appCode) return;
    this.api
      .listAudiences(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (list) => {
          this.audiences.set(list);
          const selected = this.selectedAudience();
          if (selected) {
            this.selectedAudience.set(list.find((a) => a.id === selected.id) ?? null);
          }
        },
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

  selectAudience(a: AudienceResponse): void {
    if (this.busy()) return;
    this.selectedAudience.set(a);
    this.endpointPolicies.set([]);
    this.resetEndpointPolicyForm();
    this.loadEndpointPolicies(a.id);
  }

  startEditAudience(a: AudienceResponse): void {
    if (this.busy()) return;
    this.editingAudienceId = a.id;
    this.audienceModel = {
      aud: a.aud,
      description: a.description ?? '',
    };
    this.selectAudience(a);
  }

  resetAudienceForm(): void {
    this.editingAudienceId = null;
    this.audienceModel = {
      aud: '',
      description: '',
    };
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
        this.selectAudience(saved);
        this.resetAudienceForm();
        this.busy.set(false);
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
          if (this.selectedAudience()?.id === a.id) {
            this.selectedAudience.set(null);
            this.endpointPolicies.set([]);
            this.resetEndpointPolicyForm();
          }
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
        next: (list) => {
          this.endpointPolicies.set(list);
          const selected = this.selectedEndpointPolicy();
          if (selected) {
            const updated = list.find((p) => p.id === selected.id) ?? null;
            this.selectedEndpointPolicy.set(updated);
            this.policyRoles = updated?.roles ? [...updated.roles] : [];
          }
        },
        error: (err) => this.errorEndpointPolicies.set(this.humanize(err)),
      });
  }

  selectEndpointPolicy(ep: EndpointPolicyResponse): void {
    this.startEditEndpointPolicy(ep);
  }

  startEditEndpointPolicy(ep: EndpointPolicyResponse): void {
    if (this.busy()) return;
    this.editingEndpointPolicyId = ep.id;
    this.endpointPolicyModel = {
      httpMethod: ep.httpMethod,
      pathPattern: ep.pathPattern,
      description: ep.description ?? '',
      enabled: ep.enabled,
    };
    this.selectedEndpointPolicy.set(ep);
    this.policyRoles = [...ep.roles];
  }

  resetEndpointPolicyForm(): void {
    this.editingEndpointPolicyId = null;
    this.endpointPolicyModel = {
      httpMethod: 'GET',
      pathPattern: '',
      description: '',
      enabled: true,
    };
    this.selectedEndpointPolicy.set(null);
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

    const request$ = this.editingEndpointPolicyId
      ? this.api.updateEndpointPolicy(
          this.appCode,
          audience.id,
          this.editingEndpointPolicyId,
          payload,
        )
      : this.api.createEndpointPolicy(this.appCode, audience.id, payload);

    request$.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (saved) => {
        const nextList = [...this.endpointPolicies().filter((p) => p.id !== saved.id), saved].sort(
          (x, y) => (x.httpMethod + x.pathPattern).localeCompare(y.httpMethod + y.pathPattern),
        );
        this.endpointPolicies.set(nextList);
        this.busy.set(false);
        this.startEditEndpointPolicy(saved);
        this.busy.set(false);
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
          if (this.selectedEndpointPolicy()?.id === ep.id) {
            this.resetEndpointPolicyForm();
          }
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

  saveEndpointPolicyRoles(): void {
    if (!this.isSuperadmin() || this.busy()) return;
    if (!this.appCode) return;
    const policy = this.selectedEndpointPolicy();
    if (!policy) return;
    this.busy.set(true);
    this.errorEndpointPolicies.set(null);
    this.api
      .setEndpointPolicyRoles(this.appCode, policy.id, { roles: this.policyRoles })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (updated) => {
          this.endpointPolicies.set(
            this.endpointPolicies().map((p) => (p.id === updated.id ? updated : p)),
          );
          this.selectedEndpointPolicy.set(updated);
          this.policyRoles = [...updated.roles];
          this.busy.set(false);
        },
        error: (err) => {
          this.errorEndpointPolicies.set(this.humanize(err));
          this.busy.set(false);
        },
      });
  }

  private humanize(err: unknown): string {
    return humanizeError(err);
  }
}
