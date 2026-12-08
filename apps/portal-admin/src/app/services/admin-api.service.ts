import { HttpClient, HttpParams } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { Observable } from 'rxjs';

/** Portable copy of the configuration of apps; it never carries secrets. */
export type ConfigDocument = {
  formato: number;
  generadoEn?: string;
  apps: ConfigAppDocument[];
  groups?: ConfigGroupDocument[];
};

export type ConfigGroupDocument = {
  slug: string;
  name: string;
  enabled: boolean;
  roles: string[];
  attributes: Record<string, string>;
};

export type ConfigAppDocument = {
  code: string;
  name: string;
  description?: string | null;
  accessTokenFormat?: string | null;
  roles?: string[];
  audiences?: unknown[];
  clients?: ConfigClientDocument[];
};

export type ConfigClientDocument = {
  clientId: string;
  confidential?: boolean;
  tokenEndpointAuthMethod?: string | null;
};

export type ConfigImportAction = {
  tipo: string;
  clave: string;
  accion: 'CREAR' | 'ACTUALIZAR' | 'SIN_CAMBIOS';
};

export type ConfigImportResult = {
  aplicado: boolean;
  ok: boolean;
  acciones: ConfigImportAction[];
  error?: string | null;
  /** Only when the document carries MFA settings (P2.26): accounts left without a way in. */
  mfa?: ConfigImportMfaImpact | null;
};

export type ConfigImportMfaImpact = {
  afectadas: number;
  yaBloqueadas: number;
  incluyeTuCuenta: boolean;
  teDejaFuera: boolean;
  dejaSinSuperadmin: boolean;
  cuentasRevisadas: number;
  /** Up to 50 user names (never e-mail addresses). */
  cuentas: string[];
  /** Digest of the exact affected set; sent back so a different set is refused (P2.28). */
  huella?: string | null;
};

export type AccessTokenFormat = 'INHERIT' | 'OPAQUE' | 'JWT';
export type SubjectType = 'public' | 'pairwise';

export type AppResponse = {
  id: number;
  code: string;
  name: string;
  description?: string | null;
  accessTokenFormat?: AccessTokenFormat;
};

export type AppCreateRequest = {
  code: string;
  name: string;
  description?: string;
  accessTokenFormat?: AccessTokenFormat;
};

export type AppUpdateRequest = {
  name: string;
  description?: string;
  accessTokenFormat?: AccessTokenFormat;
};

export type ClientResponse = {
  clientId: string;
  appCode: string;
  confidential: boolean;
  requirePkce: boolean;
  accessTokenFormat?: AccessTokenFormat;
  subjectType?: SubjectType;
  sectorIdentifierUri?: string | null;
  subjectIdentifierIssued?: boolean;
  accessTokenTtl: number;
  idTokenTtl: number;
  refreshTokenTtl: number;
  requireMfa: boolean;
  mfaMethod?: string | null;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  backchannelLogoutUri?: string | null;
  backchannelLogoutSessionRequired?: boolean;
  scopes: string[];
  grantTypes: string[];
  tokenEndpointAuthMethod:
    'client_secret_basic' | 'client_secret_post' | 'private_key_jwt' | 'none';
  tokenEndpointAuthSigningAlg: 'RS256' | 'PS256' | 'ES256';
  clientJwks?: string | null;
};

export type ClientCreateRequest = {
  clientId: string;
  secret: string;
  requirePkce: boolean;
  accessTokenFormat?: AccessTokenFormat;
  subjectType?: SubjectType;
  sectorIdentifierUri?: string;
  confidential: boolean;
  /** Old fields: sent only by SDK or imports; the portal edits lifetimes in the session view. */
  accessTokenTtl?: number;
  idTokenTtl?: number;
  refreshTokenTtl?: number;
  requireMfa: boolean;
  mfaMethod?: string;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  backchannelLogoutUri?: string;
  backchannelLogoutSessionRequired?: boolean;
  scopes: string[];
  grantTypes: string[];
  tokenEndpointAuthMethod:
    'client_secret_basic' | 'client_secret_post' | 'private_key_jwt' | 'none';
  tokenEndpointAuthSigningAlg: 'RS256' | 'PS256' | 'ES256';
  clientJwks: string;
};

export type ClientUpdateRequest = Partial<Omit<ClientCreateRequest, 'clientId'>> & {
  secret?: string;
};

export type RoleResponse = {
  id: number;
  appCode: string;
  name: string;
};

export type RoleCreateRequest = {
  name: string;
};

export type AudienceResponse = {
  id: number;
  appCode: string;
  aud: string;
  description?: string | null;
};

export type AudienceCreateRequest = {
  aud: string;
  description?: string | null;
};

export type EndpointPolicyResponse = {
  id: number;
  audienceId: number;
  httpMethod: string;
  pathPattern: string;
  description?: string | null;
  enabled: boolean;
  roles: string[];
};

export type EndpointPolicyUpsertRequest = {
  httpMethod: string;
  pathPattern: string;
  description?: string | null;
  enabled?: boolean;
};

export type EndpointPolicyRolesRequest = {
  roles: string[];
};

export type ClientAudienceUpdateRequest = {
  audienceId: number | null;
};

export type ClientAudiencesUpdateRequest = {
  audienceIds: number[];
};

export type UserSummaryResponse = {
  userId: string;
  username: string;
  email: string;
  enabled: boolean;
  roles: string[];
};

export type ProvisionUserResponse = {
  userId: string;
  username: string;
  email: string;
  roles: string[];
};

export type ProvisionUserDetailsResponse = {
  userId: string;
  username: string;
  email: string;
  requireMfa?: boolean;
  mfaMethod?: string | null;
  roles: string[];
};

export type ProvisionUserRequest = {
  sub?: string;
  username: string;
  email?: string;
  requireMfa?: boolean;
  mfaMethod?: string;
  tempPassword?: string;
  roles?: string[];
};

export type EmailVerificationStatus = {
  email: string | null;
  verified: boolean;
  verifiedAt: string | null;
  emailVersion: number;
  challengeId: string | null;
  expiresAt: string | null;
};
export type UserProfileResponse = {
  emailVerified?: boolean;
  emailVerifiedAt?: string | null;
  emailVersion?: number;
  userId: string;
  username: string;
  email: string;
  enabled: boolean;
  requireMfa: boolean;
  mfaMethod?: string | null;
};

export type UserAppStateResponse = {
  appCode: string;
  lastSuccessAt?: string | null;
  pwdAttempts: number;
  mfaAttempts: number;
  lockPwdUntil?: string | null;
  lockMfaUntil?: string | null;
};

export type AdminUserDetailsResponse = {
  profile: UserProfileResponse;
  rolesByApp: AppRolesResponse[];
  appStates: UserAppStateResponse[];
};

export type AdminUserCreateRequest = {
  username: string;
  email?: string;
  requireMfa?: boolean;
  mfaMethod?: string;
  tempPassword?: string;
};

export type AdminUserUpdateRequest = {
  username?: string;
  email?: string;
  requireMfa?: boolean;
  mfaMethod?: string;
  tempPassword?: string;
};

export type UserRolesUpdateRequest = {
  roles: string[];
};

export type SessionResponse = {
  id: string;
  clientId: string;
  appCode: string | null;
  scopes: string[];
  createdAt: string;
  expiresAt: string;
  revoked: boolean;
  tokenType: string;
  accessExpiresAt: string | null;
  refreshExpiresAt: string | null;
  renewable: boolean;
  lastUsedAt: string;
  state: 'ACCESS_AND_REFRESH' | 'REFRESH_ONLY' | 'ACCESS_ONLY';
  opSessionId: string | null;
  accessTokenFormat: 'OPAQUE' | 'JWT';
  current: boolean;
};

export type OpSessionResponse = {
  id: string;
  deviceLabel: string;
  createdAt: string;
  authenticatedAt: string;
  lastSeenAt: string;
  expiresAt: string;
  absoluteExpiresAt: string;
  state: 'ACTIVE' | 'EXPIRED' | 'REVOKED' | 'INVALIDATED';
  revokedAt: string | null;
  revocationReason: string | null;
  current: boolean;
  /** Name the person gave this session (device, place...); null when none. */
  description?: string | null;
};

export type SessionRevocationResponse = { currentSessionRevoked: boolean };

/** Login branding of one application (P2.2); every field is optional. */
export type AppBranding = {
  title?: string | null;
  color?: string | null;
  message?: string | null;
  logo?: string | null;
  /** Default language of the hosted pages: 'es' (default) or 'en'. */
  lang?: string | null;
  /** Title and message per language ('es', 'en'); each replaces the shared one in that language. */
  texts?: Partial<Record<BrandingLang, BrandingTexts>> | null;
  /** Colours (#rrggbb) of the login pages for each theme; absent keeps them, {} clears them. */
  palette?: Partial<Record<BrandingTheme, BrandingColours>> | null;
  /** Footer text of the login pages, e.g. "© 2026 Acme"; absent keeps it, '' clears it. */
  footer?: string | null;
};

export type BrandingTheme = 'light' | 'dark';
export type BrandingColourKey =
  | 'background'
  | 'surface'
  | 'surfaceAlt'
  | 'border'
  | 'borderStrong'
  | 'accent'
  | 'accentHover'
  | 'accentSoft'
  | 'band'
  | 'link';
export type BrandingColours = Partial<Record<BrandingColourKey, string>>;

export type BrandingLang = 'es' | 'en';
export type BrandingTexts = { title?: string | null; message?: string | null };

export type PagedResponse<T> = {
  items: T[];
  total: number;
  page: number;
  size: number;
};

export type AdminMeResponse = {
  userId: string;
  authorities: string[];
};

export type AppAdminUsersUpdateRequest = {
  userIds: string[];
};

export type SecurityPolicyConfigResponse = {
  maxPwdAttempts: number;
  maxMfaAttempts: number;
  pwdHistorySize: number;
  pwdMaxAgeDays: number;
  lockPwdMinutes: number;
  lockMfaMinutes: number;
  contactEmail?: string | null;
  requireMfa?: boolean;
};

/** Global caps that no application or client can exceed. */
export type PolicyGuardrails = {
  attemptsMin: number;
  attemptsMax: number;
  lockMinutesMin: number;
  lockMinutesMax: number;
  /** 0 = no cap on password age. */
  maxAgeDaysCap: number;
  requireMfa: boolean;
};

export type AppSecurityPolicyViewResponse = {
  globalDefaults: SecurityPolicyConfigResponse;
  appOverride?: SecurityPolicyConfigResponse | null;
  effective: SecurityPolicyConfigResponse;
  hasOverride: boolean;
  guardrails: PolicyGuardrails;
};

/** Client-level limits; null/undefined inherits the application's value. */
export type ClientSecurityPolicyOverride = {
  maxPwdAttempts?: number | null;
  maxMfaAttempts?: number | null;
  pwdMaxAgeDays?: number | null;
  lockPwdMinutes?: number | null;
  lockMfaMinutes?: number | null;
  requireMfa?: boolean | null;
};

export interface AppWebhookResponse {
  enabled: boolean;
  url: string | null;
  hasSecret: boolean;
  secretRotatedAt: string | null;
  /** P2.27: role events (catalog, person and group roles) are also sent. */
  roleEvents?: boolean;
  /** Only in the response that creates the first secret; shown once. */
  secret?: string | null;
}

export interface AppSelfRegistrationResponse {
  enabled: boolean;
  defaultRole: string | null;
  termsVersion: string | null;
  termsUrl: string | null;
}

/** P2.27: where to go back to and the public branding of that app. */
export interface ReturnTarget {
  url: string;
  clientId: string;
  branding: { title?: string; color?: string; logo?: string };
}

/** AR-8: política de borrado de una aplicación (apagada por defecto). */
export interface ErasurePolicy {
  app: string;
  keepTrail: boolean;
  trailDays: number | null;
  effectiveDays: number;
  selfEraseMode: 'ERASE' | 'REQUEST';
  globalTrail: boolean;
  globalDays: number;
}

export interface ErasedAccount {
  userId: string;
  usuario: string | null;
  nombre: string | null;
  ultimoCorreo: string | null;
  origen: 'SELF' | 'ADMIN';
  borradaPor: string | null;
  borrada: string;
  conservarHasta: string | null;
  retenida?: boolean;
}

export interface TrailAccess {
  cuando: string;
  origen: 'SIGN_IN' | 'STEP';
  paso: string | null;
  correcto: boolean;
  motivo: string | null;
  cliente: string | null;
  aplicacion: string | null;
  ip: string | null;
  navegador: string | null;
  sid: string | null;
}

export interface TrailHold {
  id: string;
  userId: string;
  aplicacion: string | null;
  motivo: string;
  hechosDesde: string | null;
  hechosHasta: string | null;
  creada: string;
  creadaPor: string;
  liberada: string | null;
  liberadaPor: string | null;
  motivoLiberacion: string | null;
}

export interface TrailDetail {
  userId: string;
  cuentaBorrada: ErasedAccount | null;
  accesosTotal: number;
  desde: number;
  accesos: TrailAccess[];
  retenciones: TrailHold[];
}

/** Una parte de la exportación: el texto exacto y su SHA-256 (también en la auditoría). */
export interface TrailExport {
  algorithm: string;
  sha256: string;
  generated: string;
  content: string;
}

export interface ErasureRequestRow {
  id: string;
  userId: string;
  usuario: string | null;
  correo: string | null;
  aplicacion: string;
  estado: 'PENDING' | 'DONE' | 'CANCELLED';
  creada: string;
  resuelta: string | null;
  resueltaPor: string | null;
  nota: string | null;
}

export interface ErasurePreview {
  modo: 'ERASE' | 'REQUEST';
  aplicacionesPeticion: string[];
  conservaRastro: boolean;
  conservarDias: number;
  aplicacionesRastro: string[];
  pendiente: string[];
}

export interface AppWebhookRotation {
  secret: string;
  previousValidUntil: string | null;
}

/** Multigrupo (P2.22): how a client works with the person's groups. */
export type GroupMode = 'ALL' | 'SWITCH' | 'CHOOSE';

export interface ClientGroupModeResponse {
  groupMode: GroupMode;
}

export interface ClientFirstPartyResponse {
  firstParty: boolean;
}

/** DPoP (RFC 9449, ASVS 10.4.14): tokens bound to the client's key. */
/** Second-factor methods, from the weakest to the strongest (see docs/MFA.md). */
export type MfaFactorId =
  | 'EMAIL_CODE'
  | 'SMS_CODE'
  | 'COORDINATE_CARD'
  | 'TOTP'
  | 'PUSH'
  | 'WEBAUTHN_PLATFORM'
  | 'WEBAUTHN_KEY';

export type MfaScope = 'global' | 'app' | 'client';

/** What one scope sets itself; null (or a method left out) inherits. */
export interface MfaPolicySetting {
  requireMfa: boolean | null;
  methods: Partial<Record<MfaFactorId, boolean>>;
  minLevel: number | null;
  factors: number | null;
}

export interface MfaPolicyResolved {
  requireMfa: boolean;
  requireSource: string;
  minLevel: number;
  minLevelSource: string;
  factors: number;
  factorsSource: string;
  methods: Partial<Record<MfaFactorId, boolean>>;
  methodSources: Partial<Record<MfaFactorId, string>>;
  allowed: MfaFactorId[];
}

export interface MfaCatalogEntry {
  id: MfaFactorId;
  level: number;
  available: boolean;
  phishingResistant: boolean;
}

export interface MfaPolicyView {
  scope: MfaScope;
  code: string | null;
  own: MfaPolicySetting;
  inherited: MfaPolicyResolved;
  effective: MfaPolicyResolved;
  guardrailRequireMfa: boolean;
  catalog: MfaCatalogEntry[];
}

/** One account a stricter MFA policy would leave without a way in (P2.25-B). */
export interface MfaAffectedAccount {
  userId: string;
  username: string;
  you: boolean;
  superadmin: boolean;
  clients: string[];
  methods: MfaFactorId[];
  factors: number;
  recoveryCode: boolean;
}

/** What saving an MFA change would cause; `refused` changes are never saved. */
export interface MfaPolicyImpact {
  affected: number;
  alreadyBlocked: number;
  includesYou: boolean;
  locksYouOut: boolean;
  leavesNoSuperadmin: boolean;
  checkedAccounts: number;
  accounts: MfaAffectedAccount[];
  /** Digest of the exact affected set; sent back so a different set is refused (P2.28). */
  fingerprint?: string | null;
}

export interface MfaRolePolicy {
  role: 'superadmin' | 'admin' | 'app-admin';
  own: MfaPolicySetting;
}

/** Sign-in methods per scope: PASSWORD, PASSKEY, EMAIL_CODE or IDP:<slug>. */
export interface LoginMethodsSetting {
  methods: Record<string, boolean>;
  defaultMethod: string | null;
}

export interface LoginMethodsResolved {
  methods: Record<string, boolean>;
  methodSources: Record<string, string>;
  allowed: string[];
  defaultMethod: string | null;
  defaultSource: string;
}

export interface LoginMethodCatalogEntry {
  id: string;
  kind: 'PASSWORD' | 'PASSKEY' | 'EMAIL_CODE' | 'IDP';
  name: string;
  available: boolean;
}

export interface LoginMethodsView {
  scope: MfaScope;
  code: string | null;
  own: LoginMethodsSetting;
  inherited: LoginMethodsResolved;
  effective: LoginMethodsResolved;
  catalog: LoginMethodCatalogEntry[];
}

export interface ClientDpopResponse {
  dpopBoundAccessTokens: boolean;
}

export interface ClientParResponse {
  requirePushedAuthorizationRequests: boolean;
}

export type ClientSecurityPolicyViewResponse = {
  appEffective: SecurityPolicyConfigResponse;
  override?: ClientSecurityPolicyOverride | null;
  effective: SecurityPolicyConfigResponse;
  hasOverride: boolean;
  guardrails: PolicyGuardrails;
};

export type SecurityPolicyConfigRequest = SecurityPolicyConfigResponse;

export type SessionSecurityScope = 'global' | 'app' | 'client';

/** Named session profiles; CUSTOM when the values match none. */
export type SessionProfile = 'HIGH_SECURITY' | 'BALANCED' | 'REMEMBER_ME' | 'MOBILE_APP' | 'CUSTOM';

/** Null inherits; in the application session, 0 means «same as single sign-on». */
export type SessionSecurityUpdateRequest = {
  maxSeconds: number | null;
  idleSeconds: number | null;
  appMaxSeconds?: number | null;
  appIdleSeconds?: number | null;
  accessSeconds?: number | null;
  profile?: SessionProfile | null;
};

export type SessionSecurityResponse = {
  scope: string;
  ownMaxSeconds: number | null;
  ownIdleSeconds: number | null;
  effectiveMaxSeconds: number;
  enforcedMaxSeconds: number;
  maxSource: 'CLIENT' | 'APP' | 'GLOBAL';
  effectiveIdleSeconds: number;
  idleSource: 'CLIENT' | 'APP' | 'GLOBAL';
  level: 'L0' | 'L1' | 'L2' | 'L3';
  nextLevel: 'L1' | 'L2' | 'L3' | null;
  improvements: string[];
  warnings: string[];
  ownAppMaxSeconds: number | null;
  ownAppIdleSeconds: number | null;
  ownAccessSeconds: number | null;
  appMaxSetting: number;
  appMaxSource: 'CLIENT' | 'APP' | 'GLOBAL';
  effectiveAppMaxSeconds: number;
  appIdleSetting: number;
  appIdleSource: 'CLIENT' | 'APP' | 'GLOBAL';
  effectiveAppIdleSeconds: number;
  effectiveAccessSeconds: number;
  accessSource: 'CLIENT' | 'APP' | 'GLOBAL';
  enforcedAccessSeconds: number;
  profile: SessionProfile;
  ownProfile: SessionProfile | null;
  legacyTokenLifetimes: boolean;
  machine: boolean;
};

function sessionSecurityPath(scope: SessionSecurityScope, key: string): string {
  const base = '/superadmin/session-security';
  return scope === 'global' ? base : `${base}/${scope}s/${encodeURIComponent(key)}`;
}

export type GlobalSecurityPolicyResponse = {
  maxPwdAttempts: number;
  maxMfaAttempts: number;
  pwdHistorySize: number;
  pwdMaxAgeDays: number;
  lockPwdMinutes: number;
  lockMfaMinutes: number;
  contactEmail?: string | null;

  pwdMinLength: number;
  pwdMaxLength: number;
  pwdRequireUpper: boolean;
  pwdRequireLower: boolean;
  pwdRequireDigit: boolean;
  pwdRequireSymbol: boolean;
  pwdAllowedSymbols: string;
  guardrails: PolicyGuardrails;
  emailLoginEnabled?: boolean;
  /** ASVS 6.3.6: may the mailed code act as second factor by default (apps and clients). */
  emailMfaEnabled?: boolean;
};

export type GlobalSecurityPolicyUpdateRequest = Omit<GlobalSecurityPolicyResponse, 'guardrails'> & {
  guardAttemptsMin?: number;
  guardAttemptsMax?: number;
  guardLockMinutesMin?: number;
  guardLockMinutesMax?: number;
  guardMaxAgeDaysCap?: number;
  guardRequireMfa?: boolean;
};

export type KeyResponse = {
  kid: string;
  alg: string;
  active: boolean;
  published: boolean;
  createdAt: string;
};

export type KeyCreateRequest = {
  alg: string;
  activate: boolean;
  published: boolean;
};

export type KeyRewrapResponse = {
  encrypted: number;
};

export type CoordinateCardStatusResponse = {
  exists: boolean;
  activeVersion: number;
  lastRotatedAt?: string | null;
};

export type CoordinateCardGenerateRequest = {
  revokeSessions: boolean;
};

export type CoordinateCardGenerateResponse = {
  userId: string;
  version: number;
  rows: number;
  cols: number;
  rowLabels: string;
  colStart: number;
  valueLength: number;
  cells: Record<string, string>;
  sessionsRevoked: boolean;
  generatedAt: string;
};

export type CoordinateCardPolicyResponse = {
  rowCount: number;
  colCount: number;
  rowLabels: string;
  colStart: number;
  valueLength: number;
  alphabet: string;
  updatedAt?: string | null;
};

export type CoordinateCardPolicyUpdateRequest = Omit<CoordinateCardPolicyResponse, 'updatedAt'>;

export type ConsentResponse = {
  id: string;
  clientId: string;
  scopes: string[];
  createdAt: string;
};

export type AppRolesResponse = {
  appCode: string;
  roles: string[];
};

export interface InvitationSummary {
  id: string;
  email: string;
  appCode: string | null;
  roleName: string | null;
  createdAt: string;
  expiresAt: string;
}

export interface GroupSummary {
  id: number;
  slug: string;
  name: string;
  enabled: boolean;
  members: number;
}

export interface GroupMember {
  userId: string;
  username: string;
  email: string | null;
  groupAdmin: boolean;
}

export interface GroupAttributeValue {
  defId: number;
  appCode: string;
  key: string;
  label: string;
  type: 'STRING' | 'NUMBER' | 'BOOLEAN';
  value: string | null;
}

export interface GroupDetail {
  id: number;
  slug: string;
  name: string;
  enabled: boolean;
  members: GroupMember[];
  roles: { appCode: string; name: string }[];
  attributes: GroupAttributeValue[];
  /** P2.23: app whose machine client may manage the group; null = people only. */
  ownerApp?: string | null;
}

export interface IdentityProviderView {
  slug: string;
  name: string;
  issuer: string;
  clientId: string;
  scopes: string;
  enabled: boolean;
  appCodes: string[];
  callbackUri: string;
  trustedEmail: boolean;
  autoDomains: string;
  backchannelLogoutUri: string;
  trustedMfa: boolean;
}

export interface IdentityProviderInput {
  name: string;
  issuer: string;
  clientId: string;
  /** Empty or absent keeps the stored secret. */
  clientSecret?: string;
  scopes: string;
  enabled: boolean;
  appCodes: string[];
  trustedEmail: boolean;
  /** Comma-separated domains whose first sign-in creates the account. */
  autoDomains: string;
  /** Kept for compatibility: the provider's second factor never counts; always false. */
  trustedMfa: boolean;
}

export interface EmailLoginScope {
  scope: 'app' | 'client';
  code: string;
  enabled: boolean;
}

export type AttributeType = 'STRING' | 'NUMBER' | 'BOOLEAN';

export interface AttributeDefinition {
  id: number;
  appCode: string;
  key: string;
  label: string;
  type: AttributeType;
  /** App-level default: applies when no user, active group or client value exists. */
  defaultValue?: string | null;
}

export interface UserAttributeValue {
  defId: number;
  appCode: string;
  key: string;
  label: string;
  type: AttributeType;
  value: string | null;
}

export interface AuditEntry {
  id: string;
  createdAt: string;
  actor: string | null;
  action: string;
  targetType: string | null;
  targetId: string | null;
  appCode: string | null;
  requestId: string | null;
  details: string | null;
}

export type ActivityRange = '24h' | '7d' | '30d';

export interface ActivityTotals {
  loginsOk: number;
  activeUsers: number;
  passwordFailures: number;
  mfaFailures: number;
  lockouts: number;
  tokensIssued: number;
  refreshReuse: number;
}

export interface ActivityBucket {
  start: string;
  loginsOk: number;
  failures: number;
}

export interface ActivityAttention {
  code: 'OUTBOX_DEAD' | 'ACCOUNTS_LOCKED' | 'KEYS_RETIRABLE';
  severity: string;
  count: number;
  link: string;
}

export interface ActivityResponse {
  from: string;
  to: string;
  bucket: 'hour' | 'day';
  current: ActivityTotals;
  previous: ActivityTotals;
  openSessions: number;
  series: ActivityBucket[];
  attention: ActivityAttention[];
}

export interface BlockedUser {
  userId: string;
  username: string;
  email: string | null;
}

export interface AppLock {
  userId: string;
  username: string | null;
  appCode: string;
  kind: 'PASSWORD' | 'MFA';
  until: string;
  attempts: number;
}

export interface LocksResponse {
  blockedUsers: BlockedUser[];
  appLocks: AppLock[];
}

export interface FailedAttempt {
  at: string;
  userId: string | null;
  username: string | null;
  clientId: string | null;
  kind: 'PASSWORD' | 'MFA';
  reason: string | null;
}

export interface FailedAttemptsResponse {
  from: string;
  to: string;
  total: number;
  page: number;
  size: number;
  byReason: { reason: string; count: number }[];
  items: FailedAttempt[];
}

export interface UserLogin {
  at: string;
  kind: 'PASSWORD' | 'MFA' | 'RESEND' | 'UNLOCK';
  success: boolean;
  reason: string | null;
  clientId: string | null;
  /** In the clear on purpose; the server audits every read. */
  ipAddress: string | null;
  browser: string;
}

export interface PersonalData {
  displayName: string | null;
  phone: string | null;
  jobTitle: string | null;
  locale: string | null;
  timeZone: string | null;
  hasPhoto: boolean;
  updatedAt: string | null;
}

export type PersonalDataUpdate = Omit<PersonalData, 'hasPhoto' | 'updatedAt'>;

export interface Photo {
  contentType: string;
  /** Base64, ready for a `data:` URL. */
  data: string;
}

export type DeliveryState = 'DELIVERED' | 'RETRYING' | 'DEAD';

export interface LogoutDelivery {
  id: string;
  createdAt: string;
  clientId: string | null;
  appCode: string | null;
  target: string | null;
  state: DeliveryState;
  attempts: number;
  lastError: string | null;
}

export interface LogoutDeliveriesResponse {
  delivered: number;
  retrying: number;
  dead: number;
  items: LogoutDelivery[];
}

export interface TotpStatus {
  enabled: boolean;
  pending: boolean;
}
export interface TotpEnrollment {
  secret: string;
  uri: string;
}

@Injectable({
  providedIn: 'root',
})
export class AdminApiService {
  private readonly http = inject(HttpClient);

  me(): Observable<AdminMeResponse> {
    return this.http.get<AdminMeResponse>('/me');
  }

  /** Resolves user ids to usernames (superadmin only); unknown ids are absent from the result. */
  userNames(ids: string[]): Observable<Record<string, string>> {
    const params = new HttpParams().set('ids', ids.join(','));
    return this.http.get<Record<string, string>>(`/superadmin/insights/user-names`, { params });
  }

  /** Users blocked globally and temporary per-application locks still in force. */
  locks(): Observable<LocksResponse> {
    return this.http.get<LocksResponse>(`/superadmin/insights/locks`);
  }

  clearLocks(userId: string): Observable<void> {
    return this.http.post<void>(`/superadmin/insights/locks/${userId}/clear`, {});
  }

  failedLogins(
    range: ActivityRange,
    page: number,
    size: number,
  ): Observable<FailedAttemptsResponse> {
    const params = new HttpParams()
      .set('range', range)
      .set('page', String(page))
      .set('size', String(size));
    return this.http.get<FailedAttemptsResponse>(`/superadmin/insights/failed-logins`, { params });
  }

  /** Sign-in attempts of one user, newest first (kept 180 days). */
  userLogins(userId: string, limit = 25): Observable<UserLogin[]> {
    const params = new HttpParams().set('limit', String(limit));
    return this.http.get<UserLogin[]>(
      `/superadmin/insights/users/${encodeURIComponent(userId)}/logins`,
      { params },
    );
  }

  /** Back-channel logout notices sent to applications, newest first. */
  logoutDeliveries(
    state: DeliveryState | '' = '',
    limit = 50,
  ): Observable<LogoutDeliveriesResponse> {
    let params = new HttpParams().set('limit', String(limit));
    if (state) params = params.set('state', state);
    return this.http.get<LogoutDeliveriesResponse>(`/superadmin/insights/logout-deliveries`, {
      params,
    });
  }

  /** Real activity totals, previous-period comparison and series (superadmin only). */
  activity(range: ActivityRange): Observable<ActivityResponse> {
    const params = new HttpParams().set('range', range);
    return this.http.get<ActivityResponse>(`/superadmin/insights/activity`, { params });
  }

  /** Newest first in [from, to); the server audits every export too. */
  audit(from: string, to: string, limit = 200): Observable<AuditEntry[]> {
    const params = new HttpParams().set('from', from).set('to', to).set('limit', String(limit));
    return this.http.get<AuditEntry[]>(`/superadmin/audit`, { params });
  }

  /** Session lifetime at one level; the response carries the effective values and L0-L3 level. */
  getSessionSecurity(scope: SessionSecurityScope, key = ''): Observable<SessionSecurityResponse> {
    return this.http.get<SessionSecurityResponse>(sessionSecurityPath(scope, key));
  }

  updateSessionSecurity(
    scope: SessionSecurityScope,
    key: string,
    payload: SessionSecurityUpdateRequest,
  ): Observable<SessionSecurityResponse> {
    return this.http.put<SessionSecurityResponse>(sessionSecurityPath(scope, key), payload);
  }

  getGlobalSecurityPolicy(): Observable<GlobalSecurityPolicyResponse> {
    return this.http.get<GlobalSecurityPolicyResponse>(`/superadmin/security-policy`);
  }

  updateGlobalSecurityPolicy(
    payload: GlobalSecurityPolicyUpdateRequest,
  ): Observable<GlobalSecurityPolicyResponse> {
    return this.http.put<GlobalSecurityPolicyResponse>(`/superadmin/security-policy`, payload);
  }

  listKeys(): Observable<KeyResponse[]> {
    return this.http.get<KeyResponse[]>(`/superadmin/keys`);
  }

  createKey(payload: KeyCreateRequest): Observable<KeyResponse> {
    return this.http.post<KeyResponse>(`/superadmin/keys`, payload);
  }

  setKeyActive(kid: string): Observable<void> {
    return this.http.put<void>(`/superadmin/keys/${encodeURIComponent(kid)}/active`, {});
  }

  setKeyPublished(kid: string, published: boolean): Observable<void> {
    return this.http.put<void>(`/superadmin/keys/${encodeURIComponent(kid)}/published`, {
      published,
    });
  }

  rewrapExistingSigningKeys(): Observable<KeyRewrapResponse> {
    return this.http.post<KeyRewrapResponse>(`/superadmin/keys/encrypt-existing`, {});
  }

  coordinateCardStatus(userId: string): Observable<CoordinateCardStatusResponse> {
    return this.http.get<CoordinateCardStatusResponse>(
      `/superadmin/users/${encodeURIComponent(userId)}/coordinate-card/status`,
    );
  }

  generateCoordinateCard(
    userId: string,
    revokeSessions: boolean,
  ): Observable<CoordinateCardGenerateResponse> {
    const payload: CoordinateCardGenerateRequest = { revokeSessions };
    return this.http.post<CoordinateCardGenerateResponse>(
      `/superadmin/users/${encodeURIComponent(userId)}/coordinate-card`,
      payload,
    );
  }

  coordinateCardPolicy(): Observable<CoordinateCardPolicyResponse> {
    return this.http.get<CoordinateCardPolicyResponse>(`/superadmin/coordinate-card/policy`);
  }

  updateCoordinateCardPolicy(
    payload: CoordinateCardPolicyUpdateRequest,
  ): Observable<CoordinateCardPolicyResponse> {
    return this.http.put<CoordinateCardPolicyResponse>(
      `/superadmin/coordinate-card/policy`,
      payload,
    );
  }

  getAppSecurityPolicy(appCode: string): Observable<AppSecurityPolicyViewResponse> {
    return this.http.get<AppSecurityPolicyViewResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/security-policy`,
    );
  }

  upsertAppSecurityPolicy(
    appCode: string,
    payload: SecurityPolicyConfigRequest,
  ): Observable<AppSecurityPolicyViewResponse> {
    return this.http.put<AppSecurityPolicyViewResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/security-policy`,
      payload,
    );
  }

  getClientSecurityPolicy(clientId: string): Observable<ClientSecurityPolicyViewResponse> {
    return this.http.get<ClientSecurityPolicyViewResponse>(
      `/superadmin/clients/${encodeURIComponent(clientId)}/security-policy`,
    );
  }

  upsertClientSecurityPolicy(
    clientId: string,
    payload: ClientSecurityPolicyOverride,
  ): Observable<ClientSecurityPolicyViewResponse> {
    return this.http.put<ClientSecurityPolicyViewResponse>(
      `/superadmin/clients/${encodeURIComponent(clientId)}/security-policy`,
      payload,
    );
  }

  deleteClientSecurityPolicy(clientId: string): Observable<void> {
    return this.http.delete<void>(
      `/superadmin/clients/${encodeURIComponent(clientId)}/security-policy`,
    );
  }

  deleteAppSecurityPolicy(appCode: string): Observable<void> {
    return this.http.delete<void>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/security-policy`,
    );
  }

  listAppAdminUsers(appCode: string): Observable<UserProfileResponse[]> {
    return this.http.get<UserProfileResponse[]>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/admin-users`,
    );
  }

  setAppAdminUsers(
    appCode: string,
    payload: AppAdminUsersUpdateRequest,
  ): Observable<UserProfileResponse[]> {
    return this.http.put<UserProfileResponse[]>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/admin-users`,
      payload,
    );
  }

  searchAdminUsers(q: string, size = 20): Observable<UserProfileResponse[]> {
    const params = new HttpParams().set('q', q ?? '').set('size', String(size));
    return this.http.get<UserProfileResponse[]>(`/superadmin/admin-users`, { params });
  }

  pendingInvitations(): Observable<InvitationSummary[]> {
    return this.http.get<InvitationSummary[]>(`/invitations`);
  }

  invite(body: {
    email: string;
    appCode: string | null;
    roleName: string | null;
  }): Observable<InvitationSummary> {
    return this.http.post<InvitationSummary>(`/invitations`, body);
  }

  revokeInvitation(id: string): Observable<void> {
    return this.http.delete<void>(`/invitations/${encodeURIComponent(id)}`);
  }

  emailLoginScopes(): Observable<EmailLoginScope[]> {
    return this.http.get<EmailLoginScope[]>('/superadmin/email-login/overrides');
  }

  saveEmailLoginScope(body: EmailLoginScope): Observable<EmailLoginScope> {
    return this.http.put<EmailLoginScope>('/superadmin/email-login/overrides', body);
  }

  clearEmailLoginScope(scope: string, code: string): Observable<void> {
    return this.http.delete<void>('/superadmin/email-login/overrides', {
      params: { scope, code },
    });
  }

  /** ASVS 6.3.6: per application or client, may the mailed code be the second factor. */
  emailMfaScopes(): Observable<EmailLoginScope[]> {
    return this.http.get<EmailLoginScope[]>('/superadmin/email-mfa/overrides');
  }

  saveEmailMfaScope(body: EmailLoginScope): Observable<EmailLoginScope> {
    return this.http.put<EmailLoginScope>('/superadmin/email-mfa/overrides', body);
  }

  clearEmailMfaScope(scope: string, code: string): Observable<void> {
    return this.http.delete<void>('/superadmin/email-mfa/overrides', {
      params: { scope, code },
    });
  }

  identityProviders(): Observable<IdentityProviderView[]> {
    return this.http.get<IdentityProviderView[]>('/superadmin/identity-providers');
  }

  saveIdentityProvider(
    slug: string,
    body: IdentityProviderInput,
  ): Observable<IdentityProviderView> {
    return this.http.put<IdentityProviderView>(
      `/superadmin/identity-providers/${encodeURIComponent(slug)}`,
      body,
    );
  }

  deleteIdentityProvider(slug: string): Observable<void> {
    return this.http.delete<void>(`/superadmin/identity-providers/${encodeURIComponent(slug)}`);
  }

  groups(): Observable<GroupSummary[]> {
    return this.http.get<GroupSummary[]>('/groups');
  }

  group(id: number): Observable<GroupDetail> {
    return this.http.get<GroupDetail>(`/groups/${id}`);
  }

  createGroup(body: { slug: string; name: string }): Observable<GroupDetail> {
    return this.http.post<GroupDetail>('/groups', body);
  }

  updateGroup(id: number, body: { name?: string; enabled?: boolean }): Observable<GroupDetail> {
    return this.http.put<GroupDetail>(`/groups/${id}`, body);
  }

  setGroupOwner(id: number, appCode: string | null): Observable<GroupDetail> {
    return this.http.put<GroupDetail>(`/groups/${id}/owner`, { appCode });
  }

  deleteGroup(id: number): Observable<void> {
    return this.http.delete<void>(`/groups/${id}`);
  }

  addGroupMember(id: number, username: string): Observable<GroupDetail> {
    return this.http.post<GroupDetail>(`/groups/${id}/members`, { username });
  }

  removeGroupMember(id: number, userId: string): Observable<GroupDetail> {
    return this.http.delete<GroupDetail>(`/groups/${id}/members/${encodeURIComponent(userId)}`);
  }

  setGroupAdmin(id: number, userId: string, admin: boolean): Observable<GroupDetail> {
    return this.http.put<GroupDetail>(`/groups/${id}/members/${encodeURIComponent(userId)}/admin`, {
      admin,
    });
  }

  addGroupRole(id: number, appCode: string, name: string): Observable<GroupDetail> {
    return this.http.post<GroupDetail>(`/groups/${id}/roles`, { appCode, name });
  }

  removeGroupRole(id: number, appCode: string, name: string): Observable<GroupDetail> {
    return this.http.delete<GroupDetail>(
      `/groups/${id}/roles/${encodeURIComponent(appCode)}/${encodeURIComponent(name)}`,
    );
  }

  setGroupAttribute(id: number, defId: number, value: string): Observable<GroupDetail> {
    return this.http.put<GroupDetail>(`/groups/${id}/attributes/${defId}`, { value });
  }

  appBranding(appCode: string): Observable<AppBranding> {
    return this.http.get<AppBranding>(`/superadmin/apps/${encodeURIComponent(appCode)}/branding`);
  }

  saveAppBranding(appCode: string, body: AppBranding): Observable<AppBranding> {
    return this.http.put<AppBranding>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/branding`,
      body,
    );
  }

  attributeDefinitions(appCode: string): Observable<AttributeDefinition[]> {
    return this.http.get<AttributeDefinition[]>(`/apps/${encodeURIComponent(appCode)}/attributes`);
  }

  createAttribute(
    appCode: string,
    body: { key: string; label: string; type: AttributeType },
  ): Observable<AttributeDefinition> {
    return this.http.post<AttributeDefinition>(
      `/apps/${encodeURIComponent(appCode)}/attributes`,
      body,
    );
  }

  renameAttribute(appCode: string, id: number, label: string): Observable<AttributeDefinition> {
    return this.http.put<AttributeDefinition>(
      `/apps/${encodeURIComponent(appCode)}/attributes/${id}`,
      { label },
    );
  }

  setAttributeDefault(appCode: string, id: number, value: string): Observable<AttributeDefinition> {
    return this.http.put<AttributeDefinition>(
      `/apps/${encodeURIComponent(appCode)}/attributes/${id}/default`,
      { value },
    );
  }

  clientAttributes(appCode: string, clientId: string): Observable<UserAttributeValue[]> {
    return this.http.get<UserAttributeValue[]>(
      `/apps/${encodeURIComponent(appCode)}/clients/${encodeURIComponent(clientId)}/attributes`,
    );
  }

  setClientAttribute(
    appCode: string,
    clientId: string,
    defId: number,
    value: string,
  ): Observable<UserAttributeValue> {
    return this.http.put<UserAttributeValue>(
      `/apps/${encodeURIComponent(appCode)}/clients/${encodeURIComponent(clientId)}/attributes/${defId}`,
      { value },
    );
  }

  deleteAttribute(appCode: string, id: number): Observable<void> {
    return this.http.delete<void>(`/apps/${encodeURIComponent(appCode)}/attributes/${id}`);
  }

  userAttributes(userId: string): Observable<UserAttributeValue[]> {
    return this.http.get<UserAttributeValue[]>(`/users/${encodeURIComponent(userId)}/attributes`);
  }

  setUserAttribute(userId: string, defId: number, value: string): Observable<UserAttributeValue> {
    return this.http.put<UserAttributeValue>(
      `/users/${encodeURIComponent(userId)}/attributes/${defId}`,
      { value },
    );
  }

  personalData(userId: string): Observable<PersonalData> {
    return this.http.get<PersonalData>(`/user/${encodeURIComponent(userId)}/personal-data`);
  }

  updatePersonalData(userId: string, data: PersonalDataUpdate): Observable<PersonalData> {
    return this.http.put<PersonalData>(`/user/${encodeURIComponent(userId)}/personal-data`, data);
  }

  photo(userId: string): Observable<Photo> {
    return this.http.get<Photo>(`/user/${encodeURIComponent(userId)}/photo`);
  }

  setPhoto(userId: string, base64: string): Observable<PersonalData> {
    return this.http.put<PersonalData>(`/user/${encodeURIComponent(userId)}/photo`, {
      data: base64,
    });
  }

  deletePhoto(userId: string): Observable<PersonalData> {
    return this.http.delete<PersonalData>(`/user/${encodeURIComponent(userId)}/photo`);
  }

  /** A copy of everything the server holds about the person (GDPR access and portability). */
  dataExport(userId: string): Observable<Record<string, unknown>> {
    return this.http.get<Record<string, unknown>>(
      `/user/${encodeURIComponent(userId)}/data-export`,
    );
  }

  /**
   * Anonymizes the account; the server asks for a recent sign-in. When an app treats the owner's
   * erasure as a request (AR-8), nothing is erased and `requested` names those apps.
   */
  eraseAccount(
    userId: string,
  ): Observable<{ erased: boolean; requested?: boolean; apps?: string[] }> {
    return this.http.post<{ erased: boolean; requested?: boolean; apps?: string[] }>(
      `/user/${encodeURIComponent(userId)}/erase`,
      {},
    );
  }

  /** AR-8: what erasing would do and keep, to tell the person before they decide. */
  erasurePreview(userId: string): Observable<ErasurePreview> {
    return this.http.get<ErasurePreview>(`/user/${encodeURIComponent(userId)}/erasure-preview`);
  }

  erasurePolicy(appCode: string): Observable<ErasurePolicy> {
    return this.http.get<ErasurePolicy>(`/apps/${encodeURIComponent(appCode)}/erasure-policy`);
  }

  /** Superadmin only, with a recent sign-in. */
  setErasurePolicy(
    appCode: string,
    body: { keepTrail: boolean; trailDays: number | null; selfEraseMode: 'ERASE' | 'REQUEST' },
  ): Observable<ErasurePolicy> {
    return this.http.put<ErasurePolicy>(
      `/apps/${encodeURIComponent(appCode)}/erasure-policy`,
      body,
    );
  }

  erasedAccounts(appCode: string): Observable<ErasedAccount[]> {
    return this.http.get<ErasedAccount[]>(`/apps/${encodeURIComponent(appCode)}/erased-accounts`);
  }

  trailDetail(appCode: string, userId: string, offset = 0, limit = 100): Observable<TrailDetail> {
    return this.http.get<TrailDetail>(
      `/apps/${encodeURIComponent(appCode)}/erased-accounts/${encodeURIComponent(userId)}`,
      { params: { offset, limit } },
    );
  }

  trailExport(appCode: string, userId: string, offset = 0, limit = 100): Observable<TrailExport> {
    return this.http.get<TrailExport>(
      `/apps/${encodeURIComponent(appCode)}/trail/${encodeURIComponent(userId)}/export`,
      { params: { offset, limit } },
    );
  }

  trailHolds(appCode: string): Observable<TrailHold[]> {
    return this.http.get<TrailHold[]>(`/apps/${encodeURIComponent(appCode)}/trail-holds`);
  }

  holdTrail(
    appCode: string,
    body: { userId: string; reason: string; factsFrom: string | null; factsUntil: string | null },
  ): Observable<TrailHold> {
    return this.http.post<TrailHold>(`/apps/${encodeURIComponent(appCode)}/trail-holds`, body);
  }

  releaseTrailHold(appCode: string, holdId: string, reason: string): Observable<TrailHold> {
    return this.http.post<TrailHold>(
      `/apps/${encodeURIComponent(appCode)}/trail-holds/${encodeURIComponent(holdId)}/release`,
      { reason },
    );
  }

  erasureRequests(appCode: string): Observable<ErasureRequestRow[]> {
    return this.http.get<ErasureRequestRow[]>(
      `/apps/${encodeURIComponent(appCode)}/erasure-requests`,
    );
  }

  resolveErasureRequest(
    appCode: string,
    requestId: string,
    status: 'DONE' | 'CANCELLED',
    note: string | null,
  ): Observable<ErasureRequestRow> {
    return this.http.post<ErasureRequestRow>(
      `/apps/${encodeURIComponent(appCode)}/erasure-requests/${encodeURIComponent(requestId)}/resolve`,
      { status, note },
    );
  }

  exportConfig(): Observable<ConfigDocument> {
    return this.http.get<ConfigDocument>('/superadmin/config/export');
  }

  /** Without `apply` nothing is written: the server only reports what would change. */
  importConfig(
    documento: ConfigDocument,
    secretos: Record<string, string>,
    apply: boolean,
    acceptAffected?: number,
    acceptFingerprint?: string | null,
  ): Observable<ConfigImportResult> {
    let params = new HttpParams().set('aplicar', String(apply));
    if (acceptAffected !== undefined)
      params = params.set('aceptarAfectadas', String(acceptAffected));
    if (acceptAffected !== undefined && acceptFingerprint)
      params = params.set('huellaAfectadas', acceptFingerprint);
    return this.http.post<ConfigImportResult>(
      '/superadmin/config/import',
      { documento, secretos },
      { params },
    );
  }

  listApps(): Observable<AppResponse[]> {
    return this.http.get<AppResponse[]>('/apps');
  }

  getApp(code: string): Observable<AppResponse> {
    return this.http.get<AppResponse>(`/apps/${encodeURIComponent(code)}`);
  }

  createApp(payload: AppCreateRequest): Observable<AppResponse> {
    return this.http.post<AppResponse>('/superadmin/apps', payload);
  }

  updateApp(code: string, payload: AppUpdateRequest): Observable<AppResponse> {
    return this.http.put<AppResponse>(`/superadmin/apps/${encodeURIComponent(code)}`, payload);
  }

  deleteApp(code: string): Observable<void> {
    return this.http.delete<void>(`/superadmin/apps/${encodeURIComponent(code)}`);
  }

  listClients(appCode: string): Observable<ClientResponse[]> {
    return this.http.get<ClientResponse[]>(`/apps/${encodeURIComponent(appCode)}/clients`);
  }

  createClient(appCode: string, payload: ClientCreateRequest): Observable<ClientResponse> {
    return this.http.post<ClientResponse>(`/apps/${encodeURIComponent(appCode)}/clients`, payload);
  }

  getClient(clientId: string): Observable<ClientResponse> {
    return this.http.get<ClientResponse>(`/clients/${encodeURIComponent(clientId)}`);
  }

  updateClient(clientId: string, payload: ClientUpdateRequest): Observable<ClientResponse> {
    return this.http.put<ClientResponse>(`/clients/${encodeURIComponent(clientId)}`, payload);
  }

  getAppSelfRegistration(appCode: string): Observable<AppSelfRegistrationResponse> {
    return this.http.get<AppSelfRegistrationResponse>(
      `/apps/${encodeURIComponent(appCode)}/self-registration`,
    );
  }

  setAppSelfRegistration(
    appCode: string,
    config: AppSelfRegistrationResponse,
  ): Observable<AppSelfRegistrationResponse> {
    return this.http.put<AppSelfRegistrationResponse>(
      `/apps/${encodeURIComponent(appCode)}/self-registration`,
      config,
    );
  }

  getAppWebhook(appCode: string): Observable<AppWebhookResponse> {
    return this.http.get<AppWebhookResponse>(`/apps/${encodeURIComponent(appCode)}/webhook`);
  }

  setAppWebhook(
    appCode: string,
    enabled: boolean,
    url: string,
    roleEvents?: boolean,
  ): Observable<AppWebhookResponse> {
    return this.http.put<AppWebhookResponse>(`/apps/${encodeURIComponent(appCode)}/webhook`, {
      enabled,
      url,
      ...(roleEvents === undefined ? {} : { roleEvents }),
    });
  }

  rotateAppWebhookSecret(appCode: string): Observable<AppWebhookRotation> {
    return this.http.post<AppWebhookRotation>(
      `/apps/${encodeURIComponent(appCode)}/webhook/rotate-secret`,
      {},
    );
  }

  getClientGroupMode(clientId: string): Observable<ClientGroupModeResponse> {
    return this.http.get<ClientGroupModeResponse>(
      `/clients/${encodeURIComponent(clientId)}/group-mode`,
    );
  }

  setClientGroupMode(clientId: string, groupMode: GroupMode): Observable<ClientGroupModeResponse> {
    return this.http.put<ClientGroupModeResponse>(
      `/clients/${encodeURIComponent(clientId)}/group-mode`,
      { groupMode },
    );
  }

  getClientFirstParty(clientId: string): Observable<ClientFirstPartyResponse> {
    return this.http.get<ClientFirstPartyResponse>(
      `/superadmin/clients/${encodeURIComponent(clientId)}/first-party`,
    );
  }

  setClientFirstParty(clientId: string, firstParty: boolean): Observable<ClientFirstPartyResponse> {
    return this.http.put<ClientFirstPartyResponse>(
      `/superadmin/clients/${encodeURIComponent(clientId)}/first-party`,
      { firstParty },
    );
  }

  getMfaPolicy(scope: MfaScope, code?: string): Observable<MfaPolicyView> {
    return this.http.get<MfaPolicyView>('/superadmin/mfa-policy', {
      params: code ? { scope, code } : { scope },
    });
  }

  setMfaPolicy(
    scope: MfaScope,
    code: string | undefined,
    setting: MfaPolicySetting,
    acceptAffected?: number,
    acceptFingerprint?: string | null,
  ): Observable<MfaPolicyView> {
    return this.http.put<MfaPolicyView>('/superadmin/mfa-policy', setting, {
      params: mfaParams(scope, code, acceptAffected, acceptFingerprint),
    });
  }

  /** Who a change would leave without an accepted method; nothing is saved. */
  previewMfaPolicy(
    scope: MfaScope,
    code: string | undefined,
    setting: MfaPolicySetting | null,
  ): Observable<MfaPolicyImpact> {
    const params: Record<string, string> = code ? { scope, code } : { scope };
    if (setting === null) params['clear'] = 'true';
    return this.http.post<MfaPolicyImpact>('/superadmin/mfa-policy/impact', setting ?? {}, {
      params,
    });
  }

  previewMfaRolePolicy(
    role: MfaRolePolicy['role'],
    setting: MfaPolicySetting,
  ): Observable<MfaPolicyImpact> {
    return this.http.post<MfaPolicyImpact>(
      `/superadmin/mfa-policy/roles/${encodeURIComponent(role)}/impact`,
      setting,
    );
  }

  getLoginMethods(scope: MfaScope, code?: string): Observable<LoginMethodsView> {
    return this.http.get<LoginMethodsView>('/superadmin/login-methods', {
      params: code ? { scope, code } : { scope },
    });
  }

  setLoginMethods(
    scope: MfaScope,
    code: string | undefined,
    setting: LoginMethodsSetting,
  ): Observable<LoginMethodsView> {
    return this.http.put<LoginMethodsView>('/superadmin/login-methods', setting, {
      params: code ? { scope, code } : { scope },
    });
  }

  clearLoginMethods(scope: 'app' | 'client', code: string): Observable<void> {
    return this.http.delete<void>('/superadmin/login-methods', { params: { scope, code } });
  }

  clearMfaPolicy(
    scope: 'app' | 'client',
    code: string,
    acceptAffected?: number,
    acceptFingerprint?: string | null,
  ): Observable<void> {
    return this.http.delete<void>('/superadmin/mfa-policy', {
      params: mfaParams(scope, code, acceptAffected, acceptFingerprint),
    });
  }

  getMfaRolePolicies(): Observable<MfaRolePolicy[]> {
    return this.http.get<MfaRolePolicy[]>('/superadmin/mfa-policy/roles');
  }

  setMfaRolePolicy(
    role: MfaRolePolicy['role'],
    setting: MfaPolicySetting,
    acceptAffected?: number,
    acceptFingerprint?: string | null,
  ): Observable<MfaRolePolicy[]> {
    const params: Record<string, string> = {};
    if (acceptAffected !== undefined) params['acceptAffected'] = String(acceptAffected);
    if (acceptAffected !== undefined && acceptFingerprint)
      params['acceptFingerprint'] = acceptFingerprint;
    return this.http.put<MfaRolePolicy[]>(
      `/superadmin/mfa-policy/roles/${encodeURIComponent(role)}`,
      setting,
      acceptAffected === undefined ? {} : { params },
    );
  }

  getClientDpop(clientId: string): Observable<ClientDpopResponse> {
    return this.http.get<ClientDpopResponse>(`/clients/${encodeURIComponent(clientId)}/dpop`);
  }

  setClientDpop(clientId: string, dpopBoundAccessTokens: boolean): Observable<ClientDpopResponse> {
    return this.http.put<ClientDpopResponse>(`/clients/${encodeURIComponent(clientId)}/dpop`, {
      dpopBoundAccessTokens,
    });
  }

  getClientPar(clientId: string): Observable<ClientParResponse> {
    return this.http.get<ClientParResponse>(`/clients/${encodeURIComponent(clientId)}/par`);
  }

  setClientPar(
    clientId: string,
    requirePushedAuthorizationRequests: boolean,
  ): Observable<ClientParResponse> {
    return this.http.put<ClientParResponse>(`/clients/${encodeURIComponent(clientId)}/par`, {
      requirePushedAuthorizationRequests,
    });
  }

  deleteClient(clientId: string): Observable<void> {
    return this.http.delete<void>(`/superadmin/clients/${encodeURIComponent(clientId)}`);
  }

  listRoles(appCode: string): Observable<RoleResponse[]> {
    return this.http.get<RoleResponse[]>(`/apps/${encodeURIComponent(appCode)}/roles`);
  }

  createRole(appCode: string, payload: RoleCreateRequest): Observable<RoleResponse> {
    return this.http.post<RoleResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/roles`,
      payload,
    );
  }

  updateRole(
    appCode: string,
    roleName: string,
    payload: RoleCreateRequest,
  ): Observable<RoleResponse> {
    return this.http.put<RoleResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/roles/${encodeURIComponent(roleName)}`,
      payload,
    );
  }

  deleteRole(appCode: string, roleName: string): Observable<void> {
    return this.http.delete<void>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/roles/${encodeURIComponent(roleName)}`,
    );
  }

  listAudiences(appCode: string): Observable<AudienceResponse[]> {
    return this.http.get<AudienceResponse[]>(`/apps/${encodeURIComponent(appCode)}/audiences`);
  }

  createAudience(appCode: string, payload: AudienceCreateRequest): Observable<AudienceResponse> {
    return this.http.post<AudienceResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/audiences`,
      payload,
    );
  }

  updateAudience(
    appCode: string,
    audienceId: number,
    payload: AudienceCreateRequest,
  ): Observable<AudienceResponse> {
    return this.http.put<AudienceResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/audiences/${audienceId}`,
      payload,
    );
  }

  deleteAudience(appCode: string, audienceId: number): Observable<void> {
    return this.http.delete<void>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/audiences/${audienceId}`,
    );
  }

  listEndpointPolicies(appCode: string, audienceId: number): Observable<EndpointPolicyResponse[]> {
    return this.http.get<EndpointPolicyResponse[]>(
      `/apps/${encodeURIComponent(appCode)}/audiences/${audienceId}/endpoint-policies`,
    );
  }

  createEndpointPolicy(
    appCode: string,
    audienceId: number,
    payload: EndpointPolicyUpsertRequest,
  ): Observable<EndpointPolicyResponse> {
    return this.http.post<EndpointPolicyResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/audiences/${audienceId}/endpoint-policies`,
      payload,
    );
  }

  updateEndpointPolicy(
    appCode: string,
    audienceId: number,
    endpointPolicyId: number,
    payload: EndpointPolicyUpsertRequest,
  ): Observable<EndpointPolicyResponse> {
    return this.http.put<EndpointPolicyResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/audiences/${audienceId}/endpoint-policies/${endpointPolicyId}`,
      payload,
    );
  }

  deleteEndpointPolicy(
    appCode: string,
    audienceId: number,
    endpointPolicyId: number,
  ): Observable<void> {
    return this.http.delete<void>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/audiences/${audienceId}/endpoint-policies/${endpointPolicyId}`,
    );
  }

  setEndpointPolicyRoles(
    appCode: string,
    endpointPolicyId: number,
    payload: EndpointPolicyRolesRequest,
  ): Observable<EndpointPolicyResponse> {
    return this.http.put<EndpointPolicyResponse>(
      `/superadmin/apps/${encodeURIComponent(appCode)}/endpoint-policies/${endpointPolicyId}/roles`,
      payload,
    );
  }

  clientAudience(appCode: string, clientId: string): Observable<AudienceResponse | null> {
    return this.http.get<AudienceResponse | null>(
      `/apps/${encodeURIComponent(appCode)}/clients/${encodeURIComponent(clientId)}/audience`,
    );
  }

  setClientAudience(
    appCode: string,
    clientId: string,
    payload: ClientAudienceUpdateRequest,
  ): Observable<AudienceResponse | null> {
    return this.http.put<AudienceResponse | null>(
      `/apps/${encodeURIComponent(appCode)}/clients/${encodeURIComponent(clientId)}/audience`,
      payload,
    );
  }

  clientAudiences(appCode: string, clientId: string): Observable<AudienceResponse[]> {
    return this.http.get<AudienceResponse[]>(
      `/apps/${encodeURIComponent(appCode)}/clients/${encodeURIComponent(clientId)}/audiences`,
    );
  }

  setClientAudiences(
    appCode: string,
    clientId: string,
    payload: ClientAudiencesUpdateRequest,
  ): Observable<AudienceResponse[]> {
    return this.http.put<AudienceResponse[]>(
      `/apps/${encodeURIComponent(appCode)}/clients/${encodeURIComponent(clientId)}/audiences`,
      payload,
    );
  }

  listUsers(appCode: string): Observable<UserSummaryResponse[]> {
    return this.http.get<UserSummaryResponse[]>(`/apps/${encodeURIComponent(appCode)}/users`);
  }

  listUsersPageByApp(
    appCode: string,
    q: string,
    role: string | null,
    page: number,
    size: number,
  ): Observable<PagedResponse<UserSummaryResponse>> {
    let params = new HttpParams()
      .set('q', q ?? '')
      .set('page', String(page))
      .set('size', String(size));
    if (role) {
      params = params.set('role', role);
    }
    return this.http.get<PagedResponse<UserSummaryResponse>>(
      `/apps/${encodeURIComponent(appCode)}/users/page`,
      { params },
    );
  }

  /** Exact search of an existing account (email or username) to add it to the app. */
  lookupAppUser(appCode: string, identifier: string): Observable<UserSummaryResponse> {
    return this.http.post<UserSummaryResponse>(
      `/apps/${encodeURIComponent(appCode)}/users/lookup`,
      { identifier },
    );
  }

  getUser(appCode: string, userId: string): Observable<ProvisionUserDetailsResponse> {
    return this.http.get<ProvisionUserDetailsResponse>(
      `/apps/${encodeURIComponent(appCode)}/users/${encodeURIComponent(userId)}`,
    );
  }

  provisionUser(appCode: string, payload: ProvisionUserRequest): Observable<ProvisionUserResponse> {
    return this.http.post<ProvisionUserResponse>(
      `/apps/${encodeURIComponent(appCode)}/users`,
      payload,
    );
  }

  blockUser(appCode: string, userId: string): Observable<void> {
    return this.http.post<void>(
      `/apps/${encodeURIComponent(appCode)}/users/${encodeURIComponent(userId)}/block`,
      {},
    );
  }

  unblockUser(appCode: string, userId: string): Observable<void> {
    return this.http.post<void>(
      `/apps/${encodeURIComponent(appCode)}/users/${encodeURIComponent(userId)}/unblock`,
      {},
    );
  }

  changePassword(
    appCode: string,
    userId: string,
    password: string,
    temporary?: boolean,
  ): Observable<void> {
    return this.http.post<void>(
      `/apps/${encodeURIComponent(appCode)}/users/${encodeURIComponent(userId)}/password`,
      {
        password,
        temporary,
      },
    );
  }

  listAllUsers(): Observable<UserProfileResponse[]> {
    return this.http.get<UserProfileResponse[]>(`/users`);
  }

  listUsersPage(
    q: string,
    page: number,
    size: number,
  ): Observable<PagedResponse<UserProfileResponse>> {
    const params = new HttpParams()
      .set('q', q ?? '')
      .set('page', String(page))
      .set('size', String(size));
    return this.http.get<PagedResponse<UserProfileResponse>>(`/users/page`, { params });
  }

  getUserAdmin(userId: string): Observable<AdminUserDetailsResponse> {
    return this.http.get<AdminUserDetailsResponse>(`/users/${encodeURIComponent(userId)}`);
  }

  createUser(payload: AdminUserCreateRequest): Observable<UserProfileResponse> {
    return this.http.post<UserProfileResponse>(`/users`, payload);
  }

  updateUserAdmin(
    userId: string,
    payload: AdminUserUpdateRequest,
  ): Observable<UserProfileResponse> {
    return this.http.put<UserProfileResponse>(`/users/${encodeURIComponent(userId)}`, payload);
  }

  blockUserGlobal(userId: string): Observable<void> {
    return this.http.post<void>(`/users/${encodeURIComponent(userId)}/block`, {});
  }

  unblockUserGlobal(userId: string): Observable<void> {
    return this.http.post<void>(`/users/${encodeURIComponent(userId)}/unblock`, {});
  }

  setUserRoles(
    appCode: string,
    userId: string,
    payload: UserRolesUpdateRequest,
  ): Observable<AppRolesResponse> {
    return this.http.put<AppRolesResponse>(
      `/apps/${encodeURIComponent(appCode)}/users/${encodeURIComponent(userId)}/roles`,
      payload,
    );
  }

  emailVerification(userId: string): Observable<EmailVerificationStatus> {
    return this.http.get<EmailVerificationStatus>(
      `/user/${encodeURIComponent(userId)}/email-verification`,
    );
  }
  requestEmailVerification(userId: string): Observable<EmailVerificationStatus> {
    return this.http.post<EmailVerificationStatus>(
      `/user/${encodeURIComponent(userId)}/email-verification/request`,
      {},
    );
  }
  confirmEmailVerification(userId: string, challengeId: string, code: string): Observable<void> {
    return this.http.post<void>(`/user/${encodeURIComponent(userId)}/email-verification/confirm`, {
      challengeId,
      code,
    });
  }
  changeEmail(userId: string, email: string): Observable<SessionRevocationResponse> {
    return this.http.put<SessionRevocationResponse>(`/user/${encodeURIComponent(userId)}/email`, {
      email,
    });
  }
  totpStatus(userId: string): Observable<TotpStatus> {
    return this.http.get<TotpStatus>(`/user/${encodeURIComponent(userId)}/totp`);
  }
  totpEnroll(userId: string): Observable<TotpEnrollment> {
    return this.http.post<TotpEnrollment>(`/user/${encodeURIComponent(userId)}/totp/enroll`, {});
  }
  totpConfirm(userId: string, code: string): Observable<TotpStatus> {
    return this.http.post<TotpStatus>(`/user/${encodeURIComponent(userId)}/totp/confirm`, { code });
  }
  totpDisable(userId: string): Observable<TotpStatus> {
    return this.http.delete<TotpStatus>(`/user/${encodeURIComponent(userId)}/totp`);
  }
  recoveryStatus(userId: string): Observable<{ remaining: number; issuedAt: string | null }> {
    return this.http.get<{ remaining: number; issuedAt: string | null }>(
      `/user/${encodeURIComponent(userId)}/factor-recovery`,
    );
  }
  generateRecoveryCodes(userId: string): Observable<{ codes: string[]; expiresAt: string }> {
    return this.http.post<{ codes: string[]; expiresAt: string }>(
      `/user/${encodeURIComponent(userId)}/factor-recovery/codes`,
      {},
    );
  }
  replaceOwnCard(userId: string): Observable<CoordinateCardGenerateResponse> {
    return this.http.post<CoordinateCardGenerateResponse>(
      `/user/${encodeURIComponent(userId)}/factor-recovery/coordinate-card`,
      {},
    );
  }
  pendingFactorRecovery(userId: string): Observable<{
    requestId: string;
    requesterId: string;
    evidenceReference: string;
    replacementEmail: string | null;
    expiresAt: string;
  }> {
    return this.http.get<{
      requestId: string;
      requesterId: string;
      evidenceReference: string;
      replacementEmail: string | null;
      expiresAt: string;
    }>(`/superadmin/users/${encodeURIComponent(userId)}/factor-recovery/request`);
  }
  requestFactorRecovery(
    userId: string,
    evidenceReference: string,
    replacementEmail: string | null = null,
  ): Observable<{ requestId: string; expiresAt: string }> {
    return this.http.post<{ requestId: string; expiresAt: string }>(
      `/superadmin/users/${encodeURIComponent(userId)}/factor-recovery/request`,
      { evidenceReference, replacementEmail },
    );
  }
  approveFactorRecovery(
    userId: string,
    requestId: string,
  ): Observable<{
    card: CoordinateCardGenerateResponse | null;
    emailChanged: boolean;
    sessionsRevoked: boolean;
  }> {
    return this.http.post<{
      card: CoordinateCardGenerateResponse | null;
      emailChanged: boolean;
      sessionsRevoked: boolean;
    }>(`/superadmin/users/${encodeURIComponent(userId)}/factor-recovery/approve`, { requestId });
  }

  // Self-service
  /**
   * P2.27: checks the address of the app that sent the person to their profile before the portal
   * offers to go back there (404 when it is not one of that app's addresses).
   */
  returnTarget(userId: string, clientId: string, returnTo: string): Observable<ReturnTarget> {
    return this.http.get<ReturnTarget>(`/user/${encodeURIComponent(userId)}/return-target`, {
      params: { client_id: clientId, return_to: returnTo },
    });
  }

  profile(userId: string): Observable<UserProfileResponse> {
    return this.http.get<UserProfileResponse>(`/user/${encodeURIComponent(userId)}/profile`);
  }

  rolesByUser(userId: string): Observable<AppRolesResponse[]> {
    return this.http.get<AppRolesResponse[]>(`/user/${encodeURIComponent(userId)}/roles`);
  }

  sessions(userId: string, page = 0, size = 20): Observable<PagedResponse<SessionResponse>> {
    return this.http.get<PagedResponse<SessionResponse>>(
      `/user/${encodeURIComponent(userId)}/sessions`,
      { params: { page, size } },
    );
  }

  opSessions(userId: string, page = 0, size = 20): Observable<PagedResponse<OpSessionResponse>> {
    return this.http.get<PagedResponse<OpSessionResponse>>(
      `/user/${encodeURIComponent(userId)}/op-sessions`,
      { params: { page, size } },
    );
  }

  revokeSession(userId: string, sessionId: string): Observable<SessionRevocationResponse> {
    return this.http.post<SessionRevocationResponse>(
      `/user/${encodeURIComponent(userId)}/sessions/${encodeURIComponent(sessionId)}/revoke`,
      {},
    );
  }

  /** Names a browser session so its owner can recognise it; blank removes the name. */
  describeOpSession(
    userId: string,
    sessionId: string,
    description: string,
  ): Observable<{ description: string | null }> {
    return this.http.put<{ description: string | null }>(
      `/user/${encodeURIComponent(userId)}/op-sessions/${encodeURIComponent(sessionId)}/description`,
      { description },
    );
  }

  revokeOpSession(userId: string, sessionId: string): Observable<SessionRevocationResponse> {
    return this.http.post<SessionRevocationResponse>(
      `/user/${encodeURIComponent(userId)}/op-sessions/${encodeURIComponent(sessionId)}/revoke`,
      {},
    );
  }

  revokeAllSessions(userId: string): Observable<SessionRevocationResponse> {
    return this.http.post<SessionRevocationResponse>(
      `/user/${encodeURIComponent(userId)}/sessions/revoke-all`,
      {},
    );
  }

  consents(userId: string): Observable<ConsentResponse[]> {
    return this.http.get<ConsentResponse[]>(`/user/${encodeURIComponent(userId)}/consents`);
  }

  revokeConsent(userId: string, clientId: string): Observable<void> {
    return this.http.delete<void>(
      `/user/${encodeURIComponent(userId)}/consents/${encodeURIComponent(clientId)}`,
    );
  }
}

/**
 * Scope, code and, once the administrator accepted it, the number of affected accounts and the
 * digest of the exact list they reviewed.
 */
function mfaParams(
  scope: MfaScope,
  code: string | undefined,
  acceptAffected?: number,
  acceptFingerprint?: string | null,
): Record<string, string> {
  const params: Record<string, string> = code ? { scope, code } : { scope };
  if (acceptAffected !== undefined) params['acceptAffected'] = String(acceptAffected);
  if (acceptAffected !== undefined && acceptFingerprint)
    params['acceptFingerprint'] = acceptFingerprint;
  return params;
}
