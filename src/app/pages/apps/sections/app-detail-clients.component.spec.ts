import { TestBed } from '@angular/core/testing';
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
