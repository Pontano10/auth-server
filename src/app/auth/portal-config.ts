import { InjectionToken, isDevMode } from '@angular/core';

export interface PortalConfig {
  issuer: string;
  clientId: string;
  redirectUri: string;
  postLogoutRedirectUri: string;
  scope: string;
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
  localDevelopment: boolean,
  overrides: Partial<PortalConfig> = {},
): PortalConfig {
  const base = new URL(baseURI);
  const serverBase = new URL('../', base).pathname.replace(/\/$/, '');
  const portalBase = base.pathname.replace(/\/$/, '');
  const config: PortalConfig = {
    issuer: localDevelopment ? `http://localhost:8080${serverBase}` : `${origin}${serverBase}`,
    clientId: 'portal-admin-spa',
    redirectUri: `${origin}${portalBase}/auth/callback`,
    postLogoutRedirectUri: `${origin}${portalBase}/login`,
    scope: 'openid profile email offline_access',
    apiBase: `${origin}${serverBase}/admin`,
    transportOrigin: origin,
    brandName: 'construk.es',
    ...overrides,
  };
  if (
    !config.clientId ||
    !config.scope.split(/\s+/).includes('openid') ||
    typeof config.brandName !== 'string' ||
    !config.brandName.trim() ||
    config.brandName.length > 128
  )
    throw new Error('Configuración del portal inválida.');
  for (const name of [
    'redirectUri',
    'postLogoutRedirectUri',
    'apiBase',
    'transportOrigin',
  ] as const) {
    const url = new URL(config[name]);
    if (url.origin !== origin || url.username || url.password || url.hash || url.search)
      throw new Error('El portal y su API deben compartir origen.');
  }
  return config;
}

export const PORTAL_CONFIG = new InjectionToken<PortalConfig>('PORTAL_CONFIG', {
  providedIn: 'root',
  factory: () => {
    const origin = window.location.origin;
    const localDevelopment =
      isDevMode() && ['localhost', '127.0.0.1'].includes(window.location.hostname);
    const config = createPortalConfig(
      origin,
      document.baseURI,
      localDevelopment,
      window.portalAdminConfig,
    );
    document.title = `${config.brandName} · Administración`;
    return config;
  },
});
