import { TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { HttpErrorResponse } from '@angular/common/http';
import { PermissionsService } from '../../../core/permissions.service';
import { AdminApiService, ErasurePolicy } from '../../../services/admin-api.service';
import { AppDetailErasureComponent } from './app-detail-erasure.component';

const policy: ErasurePolicy = {
  app: 'RES',
  keepTrail: false,
  trailDays: null,
  effectiveDays: 365,
  selfEraseMode: 'ERASE',
  globalTrail: false,
  globalDays: 365,
};

function api(overrides: Record<string, unknown> = {}) {
  return {
    erasurePolicy: vi.fn().mockReturnValue(of(policy)),
    erasedAccounts: vi.fn().mockReturnValue(
      of([
        {
          userId: 'u-1',
          usuario: 'ana',
          nombre: 'Ana',
          ultimoCorreo: 'ana@example.test',
          origen: 'SELF',
          borradaPor: 'u-1',
          borrada: '2026-12-04T10:00:00Z',
          conservarHasta: '2027-12-04T10:00:00Z',
          retenida: false,
        },
      ]),
    ),
    erasureRequests: vi.fn().mockReturnValue(of([])),
    trailHolds: vi.fn().mockReturnValue(of([])),
    setErasurePolicy: vi.fn(),
    trailDetail: vi.fn(),
    trailExport: vi.fn(),
    holdTrail: vi.fn(),
    releaseTrailHold: vi.fn(),
    resolveErasureRequest: vi.fn(),
    ...overrides,
  };
}

function setup(mock: ReturnType<typeof api>, superadmin = false) {
  TestBed.configureTestingModule({
    imports: [AppDetailErasureComponent],
    providers: [
      { provide: AdminApiService, useValue: mock },
      { provide: PermissionsService, useValue: { isSuperadmin: () => superadmin } },
    ],
  });
  const fixture = TestBed.createComponent(AppDetailErasureComponent);
  fixture.componentRef.setInput('appCode', 'RES');
  fixture.detectChanges();
  return { fixture, component: fixture.componentInstance };
}

describe('AppDetailErasureComponent', () => {
  afterEach(() => TestBed.resetTestingModule());

  it('lists the erased accounts the app keeps and shows the policy read-only to an app admin', () => {
    const mock = api();
    const { fixture } = setup(mock);
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(mock.erasedAccounts).toHaveBeenCalledWith('RES');
    expect(text).toContain('Ana');
    expect(text).toContain('ana@example.test');
    expect(text).toContain('por la persona');
    expect(
      (fixture.nativeElement as HTMLElement).querySelector('select[name=selfEraseMode]'),
    ).toBeNull();
  });

  it('lets a superadmin save the policy', () => {
    const setErasurePolicy = vi
      .fn()
      .mockReturnValue(of({ ...policy, keepTrail: true, trailDays: 90 }));
    const { component } = setup(api({ setErasurePolicy }), true);
    component.keepTrail = true;
    component.trailDays = 90;
    component.savePolicy();
    expect(setErasurePolicy).toHaveBeenCalledWith('RES', {
      keepTrail: true,
      trailDays: 90,
      selfEraseMode: 'ERASE',
    });
    expect(component.policy()?.trailDays).toBe(90);
  });

  it('opens a page of accesses and downloads every part with its fingerprint', async () => {
    const page = (offset: number, rows: number) => ({
      sha256: 'h' + offset,
      algorithm: 'SHA-256',
      generated: '2026-12-08T00:00:00Z',
      content: JSON.stringify({ accesosTotal: 150, accesos: new Array(rows).fill({}) }),
    });
    const trailExport = vi
      .fn()
      .mockReturnValueOnce(of(page(0, 100)))
      .mockReturnValueOnce(of(page(100, 50)));
    const trailDetail = vi.fn().mockReturnValue(
      of({
        userId: 'u-1',
        cuentaBorrada: null,
        accesosTotal: 0,
        desde: 0,
        accesos: [],
        retenciones: [],
      }),
    );
    const { component } = setup(api({ trailExport, trailDetail }));
    component.open('u-1', 0);
    expect(trailDetail).toHaveBeenCalledWith('RES', 'u-1', 0, 100);
    expect(component.detail()?.userId).toBe('u-1');

    let saved: Blob | null = null;
    Object.assign(URL, {
      createObjectURL: vi.fn((b: Blob) => {
        saved = b;
        return 'blob:x';
      }),
      revokeObjectURL: vi.fn(),
    });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    await component.download('u-1');
    expect(trailExport).toHaveBeenNthCalledWith(1, 'RES', 'u-1', 0, 100);
    expect(trailExport).toHaveBeenNthCalledWith(2, 'RES', 'u-1', 100, 100);
    const file = JSON.parse(await (saved as unknown as Blob).text());
    expect(file.partes.map((p: { sha256: string }) => p.sha256)).toEqual(['h0', 'h100']);
  });

  it('holds and releases a trail with a reason, and shows server errors', () => {
    const holdTrail = vi.fn().mockReturnValue(of({}));
    const releaseTrailHold = vi
      .fn()
      .mockReturnValue(throwError(() => new HttpErrorResponse({ status: 409, error: {} })));
    const { component } = setup(api({ holdTrail, releaseTrailHold }));
    component.holdUser = ' u-9 ';
    component.holdReason = 'Expediente 7';
    component.hold();
    expect(holdTrail).toHaveBeenCalledWith('RES', {
      userId: 'u-9',
      reason: 'Expediente 7',
      factsFrom: null,
      factsUntil: null,
    });
    component.releaseReason = 'Cerrado';
    component.release({ id: 'h-1' } as never);
    expect(releaseTrailHold).toHaveBeenCalledWith('RES', 'h-1', 'Cerrado');
    expect(component.error()).toBeTruthy();
  });

  it('resolves an erasure request', () => {
    const resolveErasureRequest = vi.fn().mockReturnValue(of({}));
    const { component } = setup(api({ resolveErasureRequest }));
    component.resolve({ id: 'r-1' } as never, 'DONE');
    expect(resolveErasureRequest).toHaveBeenCalledWith('RES', 'r-1', 'DONE', null);
    expect(component.status()).toBe('Petición atendida.');
    expect(component.accessLabel('STEP', 'MFA', false)).toBe('Segundo factor: fallido');
    expect(component.requestState({ estado: 'CANCELLED' } as never)).toBe('Descartada');
  });
});
