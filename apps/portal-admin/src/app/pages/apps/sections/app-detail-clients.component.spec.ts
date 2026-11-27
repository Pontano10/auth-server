import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { PermissionsService } from '../../../core/permissions.service';
import { AdminApiService, ClientResponse } from '../../../services/admin-api.service';
import { AppDetailClientsComponent } from './app-detail-clients.component';

describe('Autenticación registrada de clientes', () => {
  const savedClient: ClientResponse = {
    clientId: 'service-client',
    appCode: 'APP',
    confidential: true,
    requirePkce: false,
    accessTokenTtl: 900,
    idTokenTtl: 900,
    refreshTokenTtl: 2592000,
    requireMfa: false,
    redirectUris: [],
    postLogoutRedirectUris: [],
    scopes: ['openid'],
    grantTypes: ['authorization_code'],
    tokenEndpointAuthMethod: 'private_key_jwt',
    tokenEndpointAuthSigningAlg: 'ES256',
    clientJwks: '{"keys":[{"kid":"key-1","kty":"EC"}]}',
  };

  function createComponent(api: Record<string, unknown>) {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: AdminApiService, useValue: api },
        { provide: PermissionsService, useValue: { isSuperadmin: () => true } },
      ],
    });
    TestBed.overrideComponent(AppDetailClientsComponent, { set: { template: '', imports: [] } });
    const fixture = TestBed.createComponent(AppDetailClientsComponent);
    fixture.componentInstance.appCode = 'APP';
    return fixture;
  }

  it('envía el método y las claves públicas sin enviar un secreto', () => {
    const api = {
      createClient: vi.fn(() => of(savedClient)),
      setClientAudiences: vi.fn(() => of([])),
    };
    const fixture = createComponent(api);
    const component = fixture.componentInstance;
    component.clientModel.clientId = 'service-client';
    component.clientModel.confidential = true;
    component.clientModel.tokenEndpointAuthMethod = 'private_key_jwt';
    component.clientModel.tokenEndpointAuthSigningAlg = 'ES256';
    component.clientModel.clientJwks = ' {"keys":[{"kid":"key-1","kty":"EC"}]} ';
    component.clientModel.secret = 'must-not-be-sent';

    component.saveClient();

    expect(api.createClient).toHaveBeenCalledWith(
      'APP',
      expect.objectContaining({
        secret: '',
        tokenEndpointAuthMethod: 'private_key_jwt',
        tokenEndpointAuthSigningAlg: 'ES256',
        clientJwks: '{"keys":[{"kid":"key-1","kty":"EC"}]}',
      }),
    );
    expect(component.clientModel.secret).toBe('');
    fixture.destroy();
  });

  it('envía la política pairwise y su sector al crear un cliente', () => {
    const api = {
      createClient: vi.fn(() => of(savedClient)),
      setClientAudiences: vi.fn(() => of([])),
    };
    const fixture = createComponent(api);
    const component = fixture.componentInstance;
    component.clientModel.clientId = 'pairwise-client';
    component.clientModel.subjectType = 'pairwise';
    component.clientModel.sectorIdentifierUri = 'https://rp.example/sector.json';

    component.saveClient();

    expect(api.createClient).toHaveBeenCalledWith(
      'APP',
      expect.objectContaining({
        subjectType: 'pairwise',
        sectorIdentifierUri: 'https://rp.example/sector.json',
      }),
    );
    fixture.destroy();
  });

  it('carga la política pairwise y bloquea cambiar el tipo tras emitir identidades', () => {
    const fixture = createComponent({ clientAudiences: vi.fn(() => of([])) });
    const component = fixture.componentInstance;
    const issuedClient = {
      ...savedClient,
      subjectType: 'pairwise' as const,
      sectorIdentifierUri: 'https://rp.example/sector.json',
      subjectIdentifierIssued: true,
    };

    component.selectClient(issuedClient);

    expect(component.clientModel.subjectType).toBe('pairwise');
    expect(component.clientModel.sectorIdentifierUri).toBe('https://rp.example/sector.json');
    expect(component.subjectPolicyLocked()).toBe(true);
    fixture.destroy();
  });

  it('al cambiar a cliente público fija none, exige PKCE y elimina el secreto', () => {
    const fixture = createComponent({});
    const component = fixture.componentInstance;
    component.clientModel.confidential = true;
    component.clientModel.requirePkce = false;
    component.clientModel.tokenEndpointAuthMethod = 'private_key_jwt';
    component.clientModel.secret = 'private-material-must-not-persist';

    component.setClientType('public');

    expect(component.clientModel.confidential).toBe(false);
    expect(component.clientModel.requirePkce).toBe(true);
    expect(component.clientModel.tokenEndpointAuthMethod).toBe('none');
    expect(component.clientModel.secret).toBe('');
    fixture.destroy();
  });

  it('al dejar private_key_jwt para un método de secreto obliga a rotarlo', () => {
    const fixture = createComponent({});
    const component = fixture.componentInstance;
    component.selectedClient.set(savedClient);
    component.clientModel.confidential = true;
    component.clientModel.tokenEndpointAuthMethod = 'client_secret_basic';
    component.clientModel.secret = 'old-secret-must-not-be-reused';

    component.handleClientAuthMethodChange();

    expect(component.rotatingClientSecret).toBe(true);
    expect(component.clientModel.secret).toBe('');
    expect(component.showClientSecretInput()).toBe(true);
    fixture.destroy();
  });
});

describe('Pestañas del formulario de cliente', () => {
  it('empieza en General y ofrece general, autenticación, seguridad y permisos', () => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: AdminApiService, useValue: {} },
        { provide: PermissionsService, useValue: { isSuperadmin: () => true } },
      ],
    });
    TestBed.overrideComponent(AppDetailClientsComponent, { set: { template: '', imports: [] } });
    const component = TestBed.createComponent(AppDetailClientsComponent).componentInstance;
    expect(component.formTab()).toBe('general');
    expect(component.formTabs.map((t) => t.id)).toEqual([
      'general',
      'auth',
      'tokens',
      'perms',
      'security',
      'access',
    ]);
    // A new client has no stored settings yet: the tabs that save on their own stay hidden.
    expect(component.visibleFormTabs().map((t) => t.id)).toEqual([
      'general',
      'auth',
      'tokens',
      'perms',
    ]);
    component.formTab.set('tokens');
    expect(component.formTab()).toBe('tokens');
    expect(component.isFormTab()).toBe(true);
    component.formTab.set('security');
    expect(component.isFormTab()).toBe(false);
    for (const o of [...component.scopeOptions, ...component.grantOptions])
      expect(o.help.length).toBeGreaterThan(20);
  });
});

describe('Formulario de cliente por pestañas (plantilla real)', () => {
  async function render(client: string | null = 'new') {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        {
          provide: AdminApiService,
          useValue: {
            listClients: () => of([]),
            listAudiences: () => of([]),
          },
        },
        { provide: PermissionsService, useValue: { isSuperadmin: () => true } },
      ],
    });
    const fixture = TestBed.createComponent(AppDetailClientsComponent);
    fixture.componentInstance.appCode = 'APP';
    fixture.componentInstance.ngOnChanges({
      appCode: {
        previousValue: '',
        currentValue: 'APP',
        firstChange: true,
        isFirstChange: () => true,
      },
    });
    if (client) await TestBed.inject(Router).navigate([], { queryParams: { client } });
    fixture.detectChanges();
    return fixture;
  }
  const paneOf = (root: HTMLElement, selector: string) =>
    root.querySelector(selector)?.closest('.pane') as HTMLElement | null;
  // Autenticación is the second pane; MFA no longer lives there (Seguridad > MFA).
  const authPane = (root: HTMLElement) => root.querySelectorAll<HTMLElement>('.pane')[1] ?? null;

  it('muestra cada campo solo en su pestaña', async () => {
    const fixture = await render();
    const root = fixture.nativeElement as HTMLElement;
    expect(paneOf(root, 'input[name=clientId]')?.hidden).toBe(false);
    expect(paneOf(root, 'textarea[name=redirectUris]')?.hidden).toBe(false);
    expect(paneOf(root, 'select[name=clientTokenFormat]')?.hidden).toBe(true);
    expect(authPane(root)?.hidden).toBe(true);

    const tabs = Array.from(root.querySelectorAll<HTMLButtonElement>('nav.subtabs button'));
    expect(tabs.map((t) => t.textContent?.trim())).toEqual([
      'General',
      'Autenticación',
      'Tokens',
      'Permisos',
    ]);
    tabs[2].click();
    fixture.detectChanges();
    expect(paneOf(root, 'select[name=clientTokenFormat]')?.hidden).toBe(false);
    expect(paneOf(root, 'input[name=clientId]')?.hidden).toBe(true);
    expect(tabs[2].getAttribute('aria-current')).toBe('page');
    tabs[1].click();
    fixture.detectChanges();
    expect(authPane(root)?.hidden).toBe(false);
    fixture.destroy();
  });

  it('un campo obligatorio de otra pestaña sigue bloqueando el guardado', async () => {
    const fixture = await render();
    await fixture.whenStable();
    fixture.detectChanges();
    const root = fixture.nativeElement as HTMLElement;
    const save = root.querySelector<HTMLButtonElement>('button[type=submit]')!;
    expect(save.disabled).toBe(true);
    const type = async (selector: string, value: string) => {
      const input = root.querySelector<HTMLInputElement>(selector)!;
      input.value = value;
      input.dispatchEvent(new Event('input'));
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();
    };
    await type('input[name=clientId]', 'cliente-nuevo');
    expect(save.disabled).toBe(false);
    // A confidential client needs a secret, typed in the «Autenticación» tab.
    root.querySelectorAll<HTMLButtonElement>('button.type-card')[1].click();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(save.disabled).toBe(true);
    fixture.destroy();
  });

  const listedClient: ClientResponse = {
    clientId: 'service-client',
    appCode: 'APP',
    confidential: true,
    requirePkce: false,
    accessTokenTtl: 900,
    idTokenTtl: 900,
    refreshTokenTtl: 2592000,
    requireMfa: false,
    redirectUris: [],
    postLogoutRedirectUris: [],
    scopes: ['openid'],
    grantTypes: ['authorization_code'],
    tokenEndpointAuthMethod: 'client_secret_basic',
    tokenEndpointAuthSigningAlg: 'RS256',
  };

  it('lista los clientes en una tabla y selecciona el pulsado', () => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        {
          provide: AdminApiService,
          useValue: {
            listClients: () => of([listedClient]),
            listAudiences: () => of([]),
            clientAudiences: () => of([]),
            getClientAudiences: () => of([]),
          },
        },
        { provide: PermissionsService, useValue: { isSuperadmin: () => true } },
      ],
    });
    const fixture = TestBed.createComponent(AppDetailClientsComponent);
    fixture.componentInstance.appCode = 'APP';
    fixture.componentInstance.loadClients();
    fixture.detectChanges();
    const rows = (fixture.nativeElement as HTMLElement).querySelectorAll('tr.client');
    expect(rows.length).toBe(1);
    expect(rows[0].textContent).toContain('service-client');
    expect(rows[0].textContent).toContain('Confidencial');
    fixture.destroy();
  });
});
