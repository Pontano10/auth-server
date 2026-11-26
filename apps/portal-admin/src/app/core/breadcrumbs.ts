export interface Crumb {
  label: string;
  /** Absent for the current page, which is shown but not linked. */
  link?: string;
  query?: Record<string, string>;
}

const TAB_LABELS: Record<string, string> = {
  clients: 'Clientes',
  roles: 'Roles',
  audiences: 'Audiencias',
  attributes: 'Atributos',
  branding: 'Marca',
  security: 'Seguridad',
  users: 'Usuarios',
  settings: 'Ajustes',
};

const PAGE_LABELS: Record<string, string> = {
  apps: 'Aplicaciones',
  users: 'Usuarios',
  groups: 'Grupos',
  security: 'Seguridad global',
  self: 'Mi perfil',
  audit: 'Auditoría',
  access: 'Accesos y bloqueos',
  overview: 'Panel',
  notifications: 'Notificaciones',
  configuration: 'Cómo se aplica la configuración',
  'identity-providers': 'Proveedores',
};

/** Builds the trail for a portal URL such as /app/apps/BILLING?tab=roles. */
export function breadcrumbsFor(url: string): Crumb[] {
  const [path, search = ''] = url.split('#')[0].split('?');
  const query = new URLSearchParams(search);
  const segments = path.split('/').filter(Boolean).map(decodeURIComponent);
  if (segments[0] !== 'app' || segments.length < 2) return [];
  const section = segments[1];
  const label = PAGE_LABELS[section];
  if (!label) return [];
  const sectionLink = `/app/${section}`;
  if (section === 'apps' && segments[2]) {
    const tab = query.get('tab') ?? 'clients';
    const client = query.get('client');
    if (client) {
      return [
        { label, link: sectionLink },
        { label: segments[2], link: `${sectionLink}/${segments[2]}` },
        { label: TAB_LABELS['clients'], link: `${sectionLink}/${segments[2]}` },
        { label: client === 'new' ? 'Nuevo cliente' : client },
      ];
    }
    const audience = query.get('audience');
    if (tab === 'audiences' && audience) {
      return [
        { label, link: sectionLink },
        { label: segments[2], link: `${sectionLink}/${segments[2]}` },
        { label: TAB_LABELS[tab], link: `${sectionLink}/${segments[2]}`, query: { tab } },
        { label: audience },
      ];
    }
    return [
      { label, link: sectionLink },
      { label: segments[2], link: `${sectionLink}/${segments[2]}` },
      { label: TAB_LABELS[tab] ?? TAB_LABELS['clients'] },
    ];
  }
  if (section === 'groups' && segments[2]) {
    return [{ label, link: sectionLink }, { label: query.get('name') ?? 'Grupo' }];
  }
  const user = query.get('user');
  if (section === 'users' && user) {
    return [{ label, link: sectionLink }, { label: user }];
  }
  return [{ label }];
}
