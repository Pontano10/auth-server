import { Component, DestroyRef, Input, OnChanges, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormsModule } from '@angular/forms';
import { Observable, firstValueFrom } from 'rxjs';
import { AppDatePipe } from '../../../core/app-date.pipe';
import { PermissionsService } from '../../../core/permissions.service';
import {
  AdminApiService,
  ErasedAccount,
  ErasurePolicy,
  ErasureRequestRow,
  TrailDetail,
  TrailExport,
  TrailHold,
} from '../../../services/admin-api.service';
import { humanizeError } from '../../../utils/humanize-error';

const PAGE = 100;
/** Partes como mucho en una descarga (100 accesos cada una). */
const MAX_PARTS = 50;

/**
 * AR-8 «Bajas y rastro»: lo que la aplicación conserva de sus cuentas borradas (identificación
 * mínima y accesos con IP, navegador y sid), retenciones por incidente y peticiones de borrado.
 * Cada consulta y exportación queda en la auditoría; la política solo la cambia la
 * superadministración.
 */
@Component({
  standalone: true,
  selector: 'app-detail-erasure',
  imports: [FormsModule, AppDatePipe],
  template: `
    <section class="stack">
      @if (error()) {
        <p class="alert" role="alert">{{ error() }}</p>
      }
      <p class="sr-only" aria-live="polite">{{ status() }}</p>

      <div class="card-surface section-box">
        <h3>Política al borrar una cuenta</h3>
        <p class="muted small">
          Apagada por defecto. Si la activas, al borrar una cuenta vinculada se guardan aparte su
          nombre, usuario, último correo y sus accesos por los clientes de esta aplicación (IP,
          navegador y sesión), solo visibles para quien la administra, y se borran al vencer el
          plazo. El plazo lo fija vuestra gestoría o asesor de protección de datos.
        </p>
        @if (policy(); as p) {
          @if (isSuperadmin()) {
            <form class="form-fields" (ngSubmit)="savePolicy()">
              <label class="row gap">
                <input type="checkbox" name="keepTrail" [(ngModel)]="keepTrail" />
                <span>Conservar el rastro de las cuentas borradas</span>
              </label>
              <label class="field">
                <span>Plazo en días (vacío = el global, {{ p.globalDays }} días)</span>
                <input
                  class="input"
                  type="number"
                  name="trailDays"
                  min="30"
                  max="3650"
                  [(ngModel)]="trailDays"
                  [disabled]="!keepTrail"
                />
              </label>
              <label class="field">
                <span>«Eliminar mi cuenta» en una cuenta de esta aplicación</span>
                <select class="select" name="selfEraseMode" [(ngModel)]="selfEraseMode">
                  <option value="ERASE">Borra la cuenta (como siempre)</option>
                  <option value="REQUEST">Queda como petición a la administración</option>
                </select>
              </label>
              <button class="btn primary" type="submit" [disabled]="busy()">
                Guardar política
              </button>
            </form>
          } @else {
            <ul class="list">
              <li>
                Conservar el rastro:
                <strong>{{ p.keepTrail ? 'sí, ' + p.effectiveDays + ' días' : 'no' }}</strong>
              </li>
              <li>
                «Eliminar mi cuenta»:
                <strong>{{
                  p.selfEraseMode === 'REQUEST' ? 'petición a la administración' : 'borra la cuenta'
                }}</strong>
              </li>
            </ul>
          }
        } @else {
          <p class="muted" role="status">Cargando…</p>
        }
      </div>

      @if (requests().length) {
        <div class="card-surface section-box">
          <h3>Peticiones de borrado</h3>
          <div class="table-scroll" tabindex="0" role="region" aria-labelledby="erasure-req-cap">
            <table class="data-table">
              <caption id="erasure-req-cap" class="sr-only">
                Peticiones de borrado
              </caption>
              <thead>
                <tr>
                  <th scope="col">Persona</th>
                  <th scope="col">Pedida</th>
                  <th scope="col">Estado</th>
                  <th scope="col"><span class="sr-only">Acciones</span></th>
                </tr>
              </thead>
              <tbody>
                @for (r of requests(); track r.id) {
                  <tr>
                    <th scope="row">
                      {{ r.usuario || r.userId }}
                      <span class="muted small">{{ r.correo }}</span>
                    </th>
                    <td>{{ r.creada | appDate: 'dd/MM/yyyy HH:mm' }}</td>
                    <td>{{ requestState(r) }}</td>
                    <td class="row gap">
                      @if (r.estado === 'PENDING') {
                        <button
                          class="btn secondary"
                          type="button"
                          (click)="resolve(r, 'DONE')"
                          [disabled]="busy()"
                        >
                          Atendida
                        </button>
                        <button
                          class="btn secondary"
                          type="button"
                          (click)="resolve(r, 'CANCELLED')"
                          [disabled]="busy()"
                        >
                          Descartar
                        </button>
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        </div>
      }

      <div class="card-surface section-box">
        <div class="row space">
          <h3>Cuentas borradas que se conservan</h3>
          <button class="btn secondary" type="button" (click)="load()" [disabled]="busy()">
            Recargar
          </button>
        </div>
        <p class="muted small">Abrir una ficha o descargarla queda anotado en la auditoría.</p>
        @if (erased().length === 0) {
          <p class="muted">No hay cuentas borradas conservadas.</p>
        } @else {
          <div class="table-scroll" tabindex="0" role="region" aria-labelledby="erased-cap">
            <table class="data-table">
              <caption id="erased-cap" class="sr-only">
                Cuentas borradas que se conservan
              </caption>
              <thead>
                <tr>
                  <th scope="col">Persona</th>
                  <th scope="col">Último correo</th>
                  <th scope="col">Borrada</th>
                  <th scope="col">Se conserva hasta</th>
                  <th scope="col"><span class="sr-only">Acciones</span></th>
                </tr>
              </thead>
              <tbody>
                @for (e of erased(); track e.userId) {
                  <tr>
                    <th scope="row">
                      {{ e.nombre || e.usuario || e.userId }}
                      <span class="muted small mono">{{ e.userId }}</span>
                    </th>
                    <td>{{ e.ultimoCorreo || '—' }}</td>
                    <td>
                      {{ e.borrada | appDate: 'dd/MM/yyyy' }}
                      <span class="muted small">{{
                        e.origen === 'SELF' ? 'por la persona' : 'por la administración'
                      }}</span>
                    </td>
                    <td>
                      {{
                        e.retenida
                          ? 'Retenida por incidente'
                          : (e.conservarHasta | appDate: 'dd/MM/yyyy')
                      }}
                    </td>
                    <td>
                      <button
                        class="btn secondary"
                        type="button"
                        (click)="open(e.userId, 0)"
                        [disabled]="busy()"
                      >
                        Ver rastro
                      </button>
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        }
      </div>

      @if (detail(); as d) {
        <div class="card-surface section-box" id="trail-detail" tabindex="-1">
          <div class="row space">
            <h3>Rastro de {{ d.cuentaBorrada?.nombre || d.cuentaBorrada?.usuario || d.userId }}</h3>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="download(d.userId)"
                [disabled]="busy()"
              >
                Descargar con huella
              </button>
              <button class="btn secondary" type="button" (click)="detail.set(null)">Cerrar</button>
            </div>
          </div>
          @if (d.cuentaBorrada; as c) {
            <p class="muted small">
              Usuario {{ c.usuario }} · último correo {{ c.ultimoCorreo || '—' }} · borrada el
              {{ c.borrada | appDate: 'dd/MM/yyyy HH:mm' }}
            </p>
          }
          @if (d.accesos.length === 0) {
            <p class="muted">Sin accesos conservados.</p>
          } @else {
            <div class="table-scroll" tabindex="0" role="region" aria-labelledby="trail-cap">
              <table class="data-table">
                <caption id="trail-cap" class="sr-only">
                  Accesos conservados
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Cuándo</th>
                    <th scope="col">Qué</th>
                    <th scope="col">Cliente</th>
                    <th scope="col">IP</th>
                    <th scope="col">Navegador</th>
                    <th scope="col">Sesión (sid)</th>
                  </tr>
                </thead>
                <tbody>
                  @for (a of d.accesos; track $index) {
                    <tr>
                      <td>{{ a.cuando | appDate: 'dd/MM/yyyy HH:mm:ss' }}</td>
                      <td>{{ accessLabel(a.origen, a.paso, a.correcto) }}</td>
                      <td>{{ a.cliente || '—' }}</td>
                      <td class="mono">{{ a.ip || '—' }}</td>
                      <td class="ua">{{ a.navegador || '—' }}</td>
                      <td class="mono">{{ a.sid || '—' }}</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
            <div class="row gap">
              <button
                class="btn secondary"
                type="button"
                (click)="open(d.userId, d.desde - page)"
                [disabled]="busy() || d.desde === 0"
              >
                Más recientes
              </button>
              <span class="muted small"
                >{{ d.desde + 1 }}–{{ d.desde + d.accesos.length }} de {{ d.accesosTotal }}</span
              >
              <button
                class="btn secondary"
                type="button"
                (click)="open(d.userId, d.desde + page)"
                [disabled]="busy() || d.desde + d.accesos.length >= d.accesosTotal"
              >
                Más antiguos
              </button>
            </div>
          }
        </div>
      }

      <div class="card-surface section-box">
        <h3>Retención por incidente</h3>
        <p class="muted small">
          Mientras dure, no se borra el rastro de la persona (o solo el de las fechas indicadas): ni
          sus accesos ni su registro de actividad. Si se borra la cuenta, se aparta aunque la
          política esté apagada. Libérala cuando el caso se cierre.
        </p>
        <form class="form-fields grid-two" (ngSubmit)="hold()">
          <label class="field">
            <span>Identificador de la persona</span>
            <input
              class="input mono"
              name="holdUser"
              required
              [(ngModel)]="holdUser"
              autocomplete="off"
            />
          </label>
          <label class="field">
            <span>Motivo</span>
            <input
              class="input"
              name="holdReason"
              required
              maxlength="500"
              [(ngModel)]="holdReason"
            />
          </label>
          <label class="field">
            <span>Hechos desde (opcional)</span>
            <input class="input" type="datetime-local" name="holdFrom" [(ngModel)]="holdFrom" />
          </label>
          <label class="field">
            <span>Hechos hasta (opcional)</span>
            <input class="input" type="datetime-local" name="holdUntil" [(ngModel)]="holdUntil" />
          </label>
          <button
            class="btn primary"
            type="submit"
            [disabled]="busy() || !holdUser.trim() || !holdReason.trim()"
          >
            Retener
          </button>
        </form>
        @if (holds().length) {
          <div class="table-scroll" tabindex="0" role="region" aria-labelledby="holds-cap">
            <table class="data-table">
              <caption id="holds-cap" class="sr-only">
                Retenciones
              </caption>
              <thead>
                <tr>
                  <th scope="col">Persona</th>
                  <th scope="col">Motivo</th>
                  <th scope="col">Desde</th>
                  <th scope="col">Estado</th>
                  <th scope="col"><span class="sr-only">Acciones</span></th>
                </tr>
              </thead>
              <tbody>
                @for (h of holds(); track h.id) {
                  <tr>
                    <th scope="row" class="mono">{{ h.userId }}</th>
                    <td>{{ h.motivo }}</td>
                    <td>{{ h.creada | appDate: 'dd/MM/yyyy' }}</td>
                    <td>
                      {{ h.liberada ? 'Liberada el ' : 'Activa'
                      }}{{ h.liberada ? (h.liberada | appDate: 'dd/MM/yyyy') : '' }}
                    </td>
                    <td>
                      @if (!h.liberada) {
                        <button
                          class="btn secondary"
                          type="button"
                          (click)="releasing.set(h.id)"
                          [disabled]="busy()"
                        >
                          Liberar
                        </button>
                      }
                    </td>
                  </tr>
                  @if (releasing() === h.id) {
                    <tr>
                      <td colspan="5">
                        <form class="row gap" (ngSubmit)="release(h)">
                          <label class="field grow">
                            <span>Motivo de la liberación</span>
                            <input
                              class="input"
                              name="releaseReason"
                              required
                              maxlength="500"
                              [(ngModel)]="releaseReason"
                            />
                          </label>
                          <button
                            class="btn primary"
                            type="submit"
                            [disabled]="busy() || !releaseReason.trim()"
                          >
                            Liberar
                          </button>
                          <button class="btn secondary" type="button" (click)="releasing.set(null)">
                            Cancelar
                          </button>
                        </form>
                      </td>
                    </tr>
                  }
                }
              </tbody>
            </table>
          </div>
        }
      </div>
    </section>
  `,
  styles: [
    `
      .list {
        margin: 0;
        padding-left: 20px;
      }
      .ua {
        max-inline-size: 28ch;
        overflow-wrap: anywhere;
      }
      .grow {
        flex: 1;
      }
      th[scope='row'] .small {
        display: block;
        font-weight: normal;
      }
    `,
  ],
})
export class AppDetailErasureComponent implements OnChanges {
  private readonly api = inject(AdminApiService);
  private readonly perms = inject(PermissionsService);
  private readonly destroyRef = inject(DestroyRef);

  @Input({ required: true }) appCode = '';

  readonly page = PAGE;
  readonly isSuperadmin = computed(() => this.perms.isSuperadmin());
  readonly busy = signal(false);
  readonly error = signal<string | null>(null);
  readonly status = signal('');
  readonly policy = signal<ErasurePolicy | null>(null);
  readonly erased = signal<ErasedAccount[]>([]);
  readonly requests = signal<ErasureRequestRow[]>([]);
  readonly holds = signal<TrailHold[]>([]);
  readonly detail = signal<TrailDetail | null>(null);
  readonly releasing = signal<string | null>(null);

  keepTrail = false;
  trailDays: number | null = null;
  selfEraseMode: 'ERASE' | 'REQUEST' = 'ERASE';
  holdUser = '';
  holdReason = '';
  holdFrom = '';
  holdUntil = '';
  releaseReason = '';

  ngOnChanges(): void {
    this.detail.set(null);
    this.load();
  }

  load(): void {
    this.error.set(null);
    const fail = (err: unknown) => this.error.set(humanizeError(err));
    this.api
      .erasurePolicy(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({ next: (p) => this.showPolicy(p), error: fail });
    this.api
      .erasedAccounts(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({ next: (rows) => this.erased.set(rows), error: fail });
    this.api
      .erasureRequests(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({ next: (rows) => this.requests.set(rows), error: fail });
    this.api
      .trailHolds(this.appCode)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({ next: (rows) => this.holds.set(rows), error: fail });
  }

  private showPolicy(p: ErasurePolicy): void {
    this.policy.set(p);
    this.keepTrail = p.keepTrail;
    this.trailDays = p.trailDays;
    this.selfEraseMode = p.selfEraseMode;
  }

  savePolicy(): void {
    this.run(
      this.api.setErasurePolicy(this.appCode, {
        keepTrail: this.keepTrail,
        trailDays: this.keepTrail && this.trailDays ? Number(this.trailDays) : null,
        selfEraseMode: this.selfEraseMode,
      }),
      (p) => {
        this.showPolicy(p);
        this.status.set('Política guardada.');
      },
    );
  }

  open(userId: string, offset: number): void {
    this.run(this.api.trailDetail(this.appCode, userId, Math.max(0, offset), PAGE), (d) => {
      this.detail.set(d);
      queueMicrotask(() => document.getElementById('trail-detail')?.focus());
    });
  }

  /** Descarga todas las partes en un fichero; cada parte conserva su texto exacto y su huella. */
  async download(userId: string): Promise<void> {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set(null);
    try {
      const parts: TrailExport[] = [];
      let offset = 0;
      for (let i = 0; i < MAX_PARTS; i++) {
        const part = await firstValueFrom(this.api.trailExport(this.appCode, userId, offset, PAGE));
        parts.push(part);
        const doc = JSON.parse(part.content) as { accesosTotal: number; accesos: unknown[] };
        offset += doc.accesos.length;
        if (doc.accesos.length === 0 || offset >= doc.accesosTotal) break;
      }
      const file = {
        formato: 1,
        verificar:
          'Cada parte: SHA-256 del texto de "content" en UTF-8 = "sha256"; la huella también está en la auditoría del servidor.',
        partes: parts,
      };
      const blob = new Blob([JSON.stringify(file, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `rastro-${this.appCode}-${userId.slice(0, 8)}-${new Date().toISOString().slice(0, 10)}.json`;
      link.click();
      URL.revokeObjectURL(url);
      this.status.set(`Descargado en ${parts.length} parte(s).`);
    } catch (err) {
      this.error.set(humanizeError(err));
    } finally {
      this.busy.set(false);
    }
  }

  hold(): void {
    this.run(
      this.api.holdTrail(this.appCode, {
        userId: this.holdUser.trim(),
        reason: this.holdReason.trim(),
        factsFrom: this.holdFrom ? new Date(this.holdFrom).toISOString() : null,
        factsUntil: this.holdUntil ? new Date(this.holdUntil).toISOString() : null,
      }),
      () => {
        this.holdUser = '';
        this.holdReason = '';
        this.holdFrom = '';
        this.holdUntil = '';
        this.status.set('Rastro retenido.');
        this.load();
      },
    );
  }

  release(h: TrailHold): void {
    this.run(this.api.releaseTrailHold(this.appCode, h.id, this.releaseReason.trim()), () => {
      this.releasing.set(null);
      this.releaseReason = '';
      this.status.set('Retención liberada.');
      this.load();
    });
  }

  resolve(r: ErasureRequestRow, status: 'DONE' | 'CANCELLED'): void {
    this.run(this.api.resolveErasureRequest(this.appCode, r.id, status, null), () => {
      this.status.set(status === 'DONE' ? 'Petición atendida.' : 'Petición descartada.');
      this.load();
    });
  }

  requestState(r: ErasureRequestRow): string {
    if (r.estado === 'PENDING') return 'Pendiente';
    return r.estado === 'DONE' ? 'Atendida' : 'Descartada';
  }

  accessLabel(origin: string, step: string | null, ok: boolean): string {
    if (origin === 'SIGN_IN') return 'Inicio de sesión completo';
    const what =
      step === 'MFA' ? 'Segundo factor' : step === 'PASSWORD' ? 'Contraseña' : step || 'Paso';
    return `${what}: ${ok ? 'correcto' : 'fallido'}`;
  }

  private run<T>(call: Observable<T>, done: (value: T) => void): void {
    if (this.busy()) return;
    this.busy.set(true);
    this.error.set(null);
    call.pipe(takeUntilDestroyed(this.destroyRef)).subscribe({
      next: (value) => {
        this.busy.set(false);
        done(value);
      },
      error: (err) => {
        this.busy.set(false);
        this.error.set(humanizeError(err));
      },
    });
  }
}
