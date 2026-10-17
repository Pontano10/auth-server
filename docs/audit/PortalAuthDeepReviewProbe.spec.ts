// Diagnostic copy: run as src/app/auth/auth.deep-review.spec.ts in portal-admin.
import { TestBed } from "@angular/core/testing";
import { Router } from "@angular/router";
import { AuthService } from "./auth.service";
import { OidcSession } from "./oidc-session";
import { PORTAL_CONFIG, createPortalConfig } from "./portal-config";

describe("Fallos de la comunicación opcional entre pestañas", () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        {
          provide: Router,
          useValue: { navigateByUrl: vi.fn(async () => true) },
        },
        {
          provide: PORTAL_CONFIG,
          useValue: createPortalConfig(
            "https://identity.test",
            "https://identity.test/portal-admin/",
            false,
          ),
        },
      ],
    });
  });
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("arranca cuando BroadcastChannel no está disponible (control)", () => {
    vi.stubGlobal("BroadcastChannel", undefined);
    expect(() => TestBed.inject(AuthService)).not.toThrow();
  });

  it("arranca cuando el constructor de BroadcastChannel lanza SecurityError", () => {
    vi.stubGlobal(
      "BroadcastChannel",
      class {
        constructor() {
          throw new DOMException("Storage key unavailable", "SecurityError");
        }
      },
    );
    expect(() => TestBed.inject(AuthService)).not.toThrow();
  });

  it("cierra la sesión aunque postMessage falle", () => {
    vi.stubGlobal(
      "BroadcastChannel",
      class {
        onmessage = null;
        close() {}
        postMessage() {
          throw new DOMException("Channel is closed", "InvalidStateError");
        }
      },
    );
    const logout = vi
      .spyOn(OidcSession.prototype, "logout")
      .mockResolvedValue();
    const auth = TestBed.inject(AuthService);
    expect(() => auth.logout()).not.toThrow();
    expect(logout).toHaveBeenCalledOnce();
  });
});
