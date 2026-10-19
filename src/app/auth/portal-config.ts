import { InjectionToken } from '@angular/core';

/**
 * Where the portal finds its BFF (ADR 0018 in auth-server). The BFF keeps the tokens on the
 * server, so the browser only knows its own origin, the BFF routes and the brand.
 */
export interface PortalConfig {
  /** Portal path under the origin, without a trailing slash (e.g. `/auth-server/portal-admin`). */
  portalPath: string;
  /** BFF base URL: `/login`, `/session`, `/logout` and the `/api` proxy hang from it. */
  bffBase: string;
  /** Admin API as seen by the portal: the BFF proxy to `{issuer}/admin`. */
  apiBase: string;
  transportOrigin: string;
  brandName?: string;
}

declare global {
  interface Window {
    portalAdminConfig?: Partial<PortalConfig>;
  }
}

export function createPortalConfig(
  origin: string,
  baseURI: string,
  overrides: Partial<PortalConfig> = {},
): PortalConfig {
  const base = new URL(baseURI);
  const serverBase = new URL('../', base).pathname.replace(/\/$/, '');
  const bffBase = overrides.bffBase ?? `${origin}${serverBase}/bff/portal-admin`;
  const config: PortalConfig = {
    portalPath: base.pathname.replace(/\/$/, ''),
    bffBase,
    apiBase: `${bffBase}/api`,
    transportOrigin: origin,
    brandName: 'construk.es',
    ...overrides,
  };
  if (
    typeof config.brandName !== 'string' ||
    !config.brandName.trim() ||
    config.brandName.length > 128 ||
    !config.portalPath.startsWith('/')
  )
    throw new Error('Configuración del portal inválida.');
  for (const name of ['bffBase', 'apiBase', 'transportOrigin'] as const) {
    const url = new URL(config[name]);
    if (url.origin !== origin || url.username || url.password || url.hash || url.search)
      throw new Error('El portal y su BFF deben compartir origen.');
  }
  return config;
}

export const PORTAL_CONFIG = new InjectionToken<PortalConfig>('PORTAL_CONFIG', {
  providedIn: 'root',
  factory: () => {
    const config = createPortalConfig(
      window.location.origin,
      document.baseURI,
      window.portalAdminConfig,
    );
    document.title = `${config.brandName} · Administración`;
    return config;
  },
});
