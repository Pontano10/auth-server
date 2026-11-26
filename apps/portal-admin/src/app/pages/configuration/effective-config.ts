import {
  AppResponse,
  AppSecurityPolicyViewResponse,
  AttributeDefinition,
  ClientResponse,
  ClientSecurityPolicyViewResponse,
  GroupDetail,
  SecurityPolicyConfigResponse,
  SessionSecurityResponse,
  UserAttributeValue,
  UserProfileResponse,
} from '../../services/admin-api.service';
import { ScopeLevel } from '../shared/scope-source.component';

/**
 * Pure resolution of «what applies and where it comes from» for the configuration page. The
 * server is the authority (it already returns the effective values); this only lines up each
 * level's own value next to the result so the admin can see why.
 */
export const LEVELS: ScopeLevel[] = ['GLOBAL', 'APP', 'CLIENT', 'GROUP', 'USER'];

export interface EffectiveRow {
  key: string;
  label: string;
  section?: string;
  /** Value set at each level, already formatted; missing = that level does not set it. */
  levels: Partial<Record<ScopeLevel, string>>;
  effective: string;
  source: ScopeLevel;
  /** A global cap or server ceiling changed the winning value. */
  capped: boolean;
}

type PolicyKey = keyof Pick<
  SecurityPolicyConfigResponse,
  'maxPwdAttempts' | 'maxMfaAttempts' | 'lockPwdMinutes' | 'lockMfaMinutes' | 'pwdMaxAgeDays'
>;

const POLICY_FIELDS: { key: PolicyKey; label: string; format: (v: number) => string }[] = [
  { key: 'maxPwdAttempts', label: 'Intentos de contraseña', format: (v) => `${v}` },
  { key: 'lockPwdMinutes', label: 'Bloqueo por contraseña', format: (v) => `${v} min` },
  { key: 'maxMfaAttempts', label: 'Intentos de MFA', format: (v) => `${v}` },
  { key: 'lockMfaMinutes', label: 'Bloqueo por MFA', format: (v) => `${v} min` },
  {
    key: 'pwdMaxAgeDays',
    label: 'Caducidad de la contraseña',
    format: (v) => (v === 0 ? 'No caduca' : `${v} días`),
  },
];

const yesNo = (v: boolean) => (v ? 'Sí' : 'No');
const isSet = <T>(v: T | null | undefined): v is T => v !== null && v !== undefined;

export function securityRows(
  app: AppSecurityPolicyViewResponse,
  client: ClientSecurityPolicyViewResponse | null,
  user: UserProfileResponse | null,
): EffectiveRow[] {
  const appOwn = app.hasOverride ? (app.appOverride ?? null) : null;
  const clientOwn = client?.hasOverride ? (client.override ?? null) : null;
  const effective = client?.effective ?? app.effective;
  const rows: EffectiveRow[] = POLICY_FIELDS.map(({ key, label, format }) => {
    const levels: Partial<Record<ScopeLevel, string>> = {
      GLOBAL: format(app.globalDefaults[key]),
    };
    if (appOwn && isSet(appOwn[key])) levels.APP = format(appOwn[key]);
    if (clientOwn && isSet(clientOwn[key])) levels.CLIENT = format(clientOwn[key] as number);
    const source: ScopeLevel = levels.CLIENT ? 'CLIENT' : levels.APP ? 'APP' : 'GLOBAL';
    const winner =
      source === 'CLIENT'
        ? (clientOwn![key] as number)
        : source === 'APP'
          ? appOwn![key]
          : app.globalDefaults[key];
    return {
      key,
      label,
      section: 'Bloqueos y caducidad',
      levels,
      effective: format(effective[key]),
      source,
      capped: winner !== effective[key],
    };
  });

  const levels: Partial<Record<ScopeLevel, string>> = {
    GLOBAL: app.guardrails.requireMfa
      ? 'Obligatorio en todo'
      : yesNo(!!app.globalDefaults.requireMfa),
  };
  if (appOwn && isSet(appOwn.requireMfa)) levels.APP = yesNo(appOwn.requireMfa);
  if (clientOwn && isSet(clientOwn.requireMfa)) levels.CLIENT = yesNo(clientOwn.requireMfa);
  if (user) levels.USER = user.requireMfa ? 'Lo pide' : 'No lo pide';
  const ruleSource: ScopeLevel = levels.CLIENT ? 'CLIENT' : levels.APP ? 'APP' : 'GLOBAL';
  const byRule = !!effective.requireMfa;
  let source: ScopeLevel = ruleSource;
  let capped = false;
  if (app.guardrails.requireMfa && levels[ruleSource] === 'No') {
    source = 'GLOBAL';
    capped = true;
  }
  if (!byRule && user?.requireMfa) source = 'USER';
  rows.push({
    key: 'requireMfa',
    label: 'MFA obligatorio',
    section: 'Basta con que lo pida la persona',
    levels,
    effective: yesNo(byRule || !!user?.requireMfa || app.guardrails.requireMfa),
    source,
    capped,
  });
  return rows;
}

const hours = (s: number) =>
  s % 3600 === 0 ? `${s / 3600} h` : `${Math.round((s / 3600) * 10) / 10} h`;
const minutes = (s: number) => `${Math.round(s / 60)} min`;

export function sessionRows(
  global: SessionSecurityResponse | null,
  app: SessionSecurityResponse | null,
  client: SessionSecurityResponse | null,
): EffectiveRow[] {
  const winner = client ?? app ?? global;
  if (!winner) return [];
  const own = (r: SessionSecurityResponse | null, field: 'ownMaxSeconds' | 'ownIdleSeconds') =>
    r && isSet(r[field]) ? (r[field] as number) : null;
  const max: Partial<Record<ScopeLevel, string>> = {};
  const idle: Partial<Record<ScopeLevel, string>> = {};
  if (global) {
    max.GLOBAL = hours(global.effectiveMaxSeconds);
    idle.GLOBAL = minutes(global.effectiveIdleSeconds);
  }
  const appMax = own(app, 'ownMaxSeconds');
  const appIdle = own(app, 'ownIdleSeconds');
  const clientMax = own(client, 'ownMaxSeconds');
  const clientIdle = own(client, 'ownIdleSeconds');
  if (appMax !== null) max.APP = hours(appMax);
  if (appIdle !== null) idle.APP = minutes(appIdle);
  if (clientMax !== null) max.CLIENT = hours(clientMax);
  if (clientIdle !== null) idle.CLIENT = minutes(clientIdle);
  const capped = winner.enforcedMaxSeconds < winner.effectiveMaxSeconds;
  return [
    {
      key: 'sessionMax',
      label: 'Duración máxima de la sesión',
      section: capped ? 'El servidor no permite más' : 'Sesión',
      levels: max,
      effective: hours(Math.min(winner.effectiveMaxSeconds, winner.enforcedMaxSeconds)),
      source: winner.maxSource,
      capped,
    },
    {
      key: 'sessionIdle',
      label: 'Inactividad permitida',
      section: 'Sesión',
      levels: idle,
      effective: minutes(winner.effectiveIdleSeconds),
      source: winner.idleSource,
      capped: false,
    },
  ];
}

const FORMAT_LABEL: Record<string, string> = { OPAQUE: 'Opaco', JWT: 'JWT firmado' };

export function tokenFormatRow(
  app: AppResponse | null,
  client: ClientResponse | null,
): EffectiveRow {
  const appFormat = app?.accessTokenFormat;
  const clientFormat = client?.accessTokenFormat;
  const levels: Partial<Record<ScopeLevel, string>> = { GLOBAL: 'Config. del servidor' };
  if (appFormat && appFormat !== 'INHERIT') levels.APP = FORMAT_LABEL[appFormat] ?? appFormat;
  if (clientFormat && clientFormat !== 'INHERIT')
    levels.CLIENT = FORMAT_LABEL[clientFormat] ?? clientFormat;
  const source: ScopeLevel = levels.CLIENT ? 'CLIENT' : levels.APP ? 'APP' : 'GLOBAL';
  return {
    key: 'accessTokenFormat',
    label: 'Formato del access token',
    section: 'Tokens',
    levels,
    effective: levels[source]!,
    source,
    capped: false,
  };
}

export function attributeRows(
  definitions: AttributeDefinition[],
  clientValues: UserAttributeValue[],
  group: GroupDetail | null,
  userValues: UserAttributeValue[],
  appCode: string,
): EffectiveRow[] {
  const valueOf = (list: { defId: number; value: string | null }[], id: number) => {
    const v = list.find((item) => item.defId === id)?.value;
    return v === null || v === undefined || v === '' ? undefined : v;
  };
  return definitions.map((def) => {
    const levels: Partial<Record<ScopeLevel, string>> = {};
    if (isSet(def.defaultValue) && def.defaultValue !== '') levels.APP = def.defaultValue;
    const c = valueOf(clientValues, def.id);
    if (c !== undefined) levels.CLIENT = c;
    const g = group ? valueOf(group.attributes, def.id) : undefined;
    if (g !== undefined) levels.GROUP = g;
    const u = valueOf(
      userValues.filter((v) => v.appCode === appCode),
      def.id,
    );
    if (u !== undefined) levels.USER = u;
    const source: ScopeLevel =
      (['USER', 'GROUP', 'CLIENT', 'APP'] as ScopeLevel[]).find(
        (level) => levels[level] !== undefined,
      ) ?? 'APP';
    return {
      key: `attr-${def.id}`,
      label: def.label || def.key,
      section: `Atributo ${def.key}`,
      levels,
      effective: levels[source] ?? 'Sin valor',
      source,
      capped: false,
    };
  });
}
