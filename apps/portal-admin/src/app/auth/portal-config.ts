import { InjectionToken } from '@angular/core';

/**
 * Where the portal finds its BFF (ADR 0018 in auth-server). The BFF keeps the tokens on the
 * server, so the browser only knows its own origin, the BFF routes and the brand.
 */
export interface PortalConfig {
  /** Portal path under the origin, without a trailing slash (e.g. `/auth-server/portal-admin`). */
  portalPath: string;
  /** Public auth-server base for browser pages such as passkey management. */
  authServerBase: string;
  /** BFF base URL: `/login`, `/session`, `/logout` and the `/api` proxy hang from it. */
  bffBase: string;
  /** Admin API as seen by the portal: the BFF proxy to `{issuer}/admin`. */
  apiBase: string;
  transportOrigin: string;
  brandName?: string;
}

type PortalConfigOverrides = Partial<Omit<PortalConfig, 'authServerBase'>>;

declare global {
  interface Window {
    portalAdminConfig?: PortalConfigOverrides;
  }
}

export function createPortalConfig(
  origin: string,
  baseURI: string,
  overrides: PortalConfigOverrides = {},
): PortalConfig {
  const base = new URL(baseURI);
  const serverBase = new URL('../', base).pathname.replace(/\/$/, '');
  const portalOrigin = new URL(origin);
  const localDevelopment =
    ['localhost', '127.0.0.1'].includes(portalOrigin.hostname) && portalOrigin.port === '4200';
  const authServerBase = localDevelopment
    ? `http://localhost:8080${serverBase}`
    : `${origin}${serverBase}`;
  const bffBase = overrides.bffBase ?? `${origin}${serverBase}/bff/portal-admin`;
  const config: PortalConfig = {
    portalPath: base.pathname.replace(/\/$/, ''),
    bffBase,
    apiBase: `${bffBase}/api`,
    transportOrigin: origin,
    brandName: 'construk.es',
    ...overrides,
    authServerBase,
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
  const authServerUrl = new URL(config.authServerBase);
  const localAuthServer = localDevelopment && authServerUrl.origin === 'http://localhost:8080';
  if (
    (authServerUrl.origin !== origin && !localAuthServer) ||
    authServerUrl.username ||
    authServerUrl.password ||
    authServerUrl.hash ||
    authServerUrl.search
  )
    throw new Error('La página de passkeys debe pertenecer al servidor de identidad.');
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
