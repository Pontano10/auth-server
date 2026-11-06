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
  security: 'Seguridad',
  users: 'Usuarios',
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
  const edit = query.get('edit');
  if (section === 'apps' && edit) {
    return [{ label, link: sectionLink }, { label: edit === 'new' ? 'Nueva aplicación' : edit }];
  }
  const user = query.get('user');
  if (section === 'users' && user) {
    return [{ label, link: sectionLink }, { label: user }];
  }
  return [{ label }];
}
