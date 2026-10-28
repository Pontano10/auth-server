import { breadcrumbsFor } from './breadcrumbs';

describe('Migas de pan', () => {
  it('enlaza la lista y la app, y deja la pestaña actual sin enlace', () => {
    expect(breadcrumbsFor('/app/apps/BILLING?tab=roles')).toEqual([
      { label: 'Aplicaciones', link: '/app/apps' },
      { label: 'BILLING', link: '/app/apps/BILLING' },
      { label: 'Roles' },
    ]);
  });

  it('usa Clientes como pestaña por defecto y descarta pestañas desconocidas', () => {
    expect(breadcrumbsFor('/app/apps/X').at(-1)).toEqual({ label: 'Clientes' });
    expect(breadcrumbsFor('/app/apps/X?tab=nope').at(-1)).toEqual({ label: 'Clientes' });
  });

  it('muestra migas al crear o editar una aplicación', () => {
    expect(breadcrumbsFor('/app/apps?edit=new')).toEqual([
      { label: 'Aplicaciones', link: '/app/apps' },
      { label: 'Nueva aplicación' },
    ]);
    expect(breadcrumbsFor('/app/apps?edit=BILLING')).toEqual([
      { label: 'Aplicaciones', link: '/app/apps' },
      { label: 'BILLING' },
    ]);
  });

  it('añade la audiencia abierta dentro de la pestaña Audiencias', () => {
    expect(breadcrumbsFor('/app/apps/X?tab=audiences&audience=api%3A%2F%2Fx')).toEqual([
      { label: 'Aplicaciones', link: '/app/apps' },
      { label: 'X', link: '/app/apps/X' },
      { label: 'Audiencias', link: '/app/apps/X', query: { tab: 'audiences' } },
      { label: 'api://x' },
    ]);
  });

  it('muestra el usuario seleccionado', () => {
    expect(breadcrumbsFor('/app/users?user=u-1')).toEqual([
      { label: 'Usuarios', link: '/app/users' },
      { label: 'u-1' },
    ]);
  });

  it('no muestra nada fuera del portal o en secciones desconocidas', () => {
    expect(breadcrumbsFor('/login')).toEqual([]);
    expect(breadcrumbsFor('/app/unknown')).toEqual([]);
    expect(breadcrumbsFor('/app/self')).toEqual([{ label: 'Mi perfil' }]);
  });
});
