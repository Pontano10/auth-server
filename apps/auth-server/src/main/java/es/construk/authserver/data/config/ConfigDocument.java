package es.construk.authserver.data.config;

import es.construk.authserver.data.RecordCopies;
import es.construk.authserver.data.request.SessionSecurityUpdateRequest;
import java.time.Instant;
import java.util.List;

/**
 * Portable copy of the configuration of one or more apps (apps, roles, audiences, endpoint
 * policies and clients) and, in a full export, of the groups (without members) and of the e-mail login and e-mail second factor switches per app or client. It never carries secrets, users, keys or tokens.
 */
public record ConfigDocument(
    Integer formato,
    Instant generadoEn,
    List<AppConfig> apps,
    List<GroupConfig> groups,
    List<EmailLoginConfig> emailLogin,
    List<EmailLoginConfig> emailMfa,
    SessionSecurityUpdateRequest sessionSecurity,
    MfaPolicyConfig mfaPolicy,
    java.util.Map<String, MfaPolicyConfig> mfaRoles,
    LoginMethodsConfig loginMethods) {
  public static final int FORMATO = 1;

  public ConfigDocument {
    apps = RecordCopies.immutableList(apps);
    groups = RecordCopies.immutableList(groups);
    emailLogin = RecordCopies.immutableList(emailLogin);
    emailMfa = RecordCopies.immutableList(emailMfa);
    mfaRoles =
        mfaRoles == null
            ? null
            : java.util.Collections.unmodifiableMap(new java.util.TreeMap<>(mfaRoles));
  }

  /** A document without MFA policy or sign-in methods (exports before P2.26 have none). */
  public ConfigDocument(
      Integer formato, Instant generadoEn, List<AppConfig> apps, List<GroupConfig> groups,
      List<EmailLoginConfig> emailLogin, List<EmailLoginConfig> emailMfa,
      SessionSecurityUpdateRequest sessionSecurity) {
    this(formato, generadoEn, apps, groups, emailLogin, emailMfa, sessionSecurity, null, null, null);
  }

  public ConfigDocument(
      Integer formato, Instant generadoEn, List<AppConfig> apps, List<GroupConfig> groups,
      List<EmailLoginConfig> emailLogin, List<EmailLoginConfig> emailMfa) {
    this(formato, generadoEn, apps, groups, emailLogin, emailMfa, null, null, null, null);
  }

  /** A document without the switches of the mailed code as second factor (ASVS 6.3.6). */
  public ConfigDocument(
      Integer formato,
      Instant generadoEn,
      List<AppConfig> apps,
      List<GroupConfig> groups,
      List<EmailLoginConfig> emailLogin) {
    this(formato, generadoEn, apps, groups, emailLogin, null);
  }

  /** A document without groups (older exports have none). */
  public ConfigDocument(Integer formato, Instant generadoEn, List<AppConfig> apps) {
    this(formato, generadoEn, apps, null, null, null);
  }

  /** A document without the e-mail login switches (older exports have none). */
  public ConfigDocument(
      Integer formato, Instant generadoEn, List<AppConfig> apps, List<GroupConfig> groups) {
    this(formato, generadoEn, apps, groups, null, null);
  }

  /**
   * MFA policy a scope sets itself (P2.26): the same body as the MFA view. A null value or an
   * absent method inherits; in a role only {@code requireMfa}, {@code minLevel} and
   * {@code factors} apply. In an app or client, an object with nothing set restores inheritance.
   */
  public record MfaPolicyConfig(
      Boolean requireMfa, java.util.Map<String, Boolean> methods, Integer minLevel, Integer factors) {
    public MfaPolicyConfig {
      methods = methods == null ? java.util.Map.of() : sortedWithoutNulls(methods);
    }
  }

  /**
   * Sign-in methods a scope sets itself (P2.26): {@code PASSWORD}, {@code PASSKEY},
   * {@code EMAIL_CODE} or {@code IDP:<slug>}, and the method shown first. In an app or client, an
   * object with nothing set restores inheritance.
   */
  public record LoginMethodsConfig(java.util.Map<String, Boolean> methods, String defaultMethod) {
    public LoginMethodsConfig {
      methods = methods == null ? java.util.Map.of() : sortedWithoutNulls(methods);
      defaultMethod = defaultMethod == null || defaultMethod.isBlank() ? null : defaultMethod.strip();
    }
  }

  private static java.util.Map<String, Boolean> sortedWithoutNulls(java.util.Map<String, Boolean> in) {
    var out = new java.util.TreeMap<String, Boolean>();
    in.forEach((k, v) -> { if (k != null && v != null) out.put(k, v); });
    return java.util.Collections.unmodifiableMap(out);
  }

  /**
   * Switch of the e-mail login for one scope ({@code app} or {@code client}); only the scopes that
   * have an explicit value travel, and only in a full export.
   */
  public record EmailLoginConfig(String scope, String code, boolean enabled) {}

  /**
   * A group without its members: slug, name, state, the app roles it grants as {@code APP/rol}
   * and its attribute values as {@code APP/clave}.
   */
  public record GroupConfig(
      String slug,
      String name,
      boolean enabled,
      List<String> roles,
      java.util.Map<String, String> attributes,
      String ownerApp) {
    public GroupConfig {
      roles = RecordCopies.immutableList(roles);
      attributes = attributes == null ? java.util.Map.of() : java.util.Map.copyOf(attributes);
    }

    /** A group without owner (exports before P2.23 have none: leave as it is). */
    public GroupConfig(
        String slug,
        String name,
        boolean enabled,
        List<String> roles,
        java.util.Map<String, String> attributes) {
      this(slug, name, enabled, roles, attributes, null);
    }
  }

  public record AppConfig(
      String code,
      String name,
      String description,
      String accessTokenFormat,
      List<String> roles,
      List<AudienceConfig> audiences,
      List<ClientConfig> clients,
      Branding branding,
      List<AttributeConfig> attributes,
      SelfRegistrationConfig selfRegistration,
      WebhookConfig webhook,
      SessionSecurityUpdateRequest sessionSecurity,
      MfaPolicyConfig mfaPolicy,
      LoginMethodsConfig loginMethods) {
    public AppConfig {
      roles = RecordCopies.immutableList(roles);
      audiences = RecordCopies.immutableList(audiences);
      clients = RecordCopies.immutableList(clients);
      attributes = RecordCopies.immutableList(attributes);
    }

    /** An app without MFA policy or sign-in methods (exports before P2.26 have none). */
    public AppConfig(
        String code, String name, String description, String accessTokenFormat,
        List<String> roles, List<AudienceConfig> audiences, List<ClientConfig> clients,
        Branding branding, List<AttributeConfig> attributes,
        SelfRegistrationConfig selfRegistration, WebhookConfig webhook,
        SessionSecurityUpdateRequest sessionSecurity) {
      this(code, name, description, accessTokenFormat, roles, audiences, clients, branding,
          attributes, selfRegistration, webhook, sessionSecurity, null, null);
    }

    public AppConfig(
        String code, String name, String description, String accessTokenFormat,
        List<String> roles, List<AudienceConfig> audiences, List<ClientConfig> clients,
        Branding branding, List<AttributeConfig> attributes,
        SelfRegistrationConfig selfRegistration, WebhookConfig webhook) {
      this(code, name, description, accessTokenFormat, roles, audiences, clients, branding,
          attributes, selfRegistration, webhook, null, null, null);
    }

    /** An app without user-event webhook settings (exports before P2.18 have none). */
    public AppConfig(
        String code,
        String name,
        String description,
        String accessTokenFormat,
        List<String> roles,
        List<AudienceConfig> audiences,
        List<ClientConfig> clients,
        Branding branding,
        List<AttributeConfig> attributes,
        SelfRegistrationConfig selfRegistration) {
      this(code, name, description, accessTokenFormat, roles, audiences, clients, branding, attributes, selfRegistration, null);
    }

    /** An app without open registration settings (exports before P2.13 have none). */
    public AppConfig(
        String code,
        String name,
        String description,
        String accessTokenFormat,
        List<String> roles,
        List<AudienceConfig> audiences,
        List<ClientConfig> clients,
        Branding branding,
        List<AttributeConfig> attributes) {
      this(code, name, description, accessTokenFormat, roles, audiences, clients, branding, attributes, null, null);
    }

    /** An app without custom attributes (older exports have none). */
    public AppConfig(
        String code,
        String name,
        String description,
        String accessTokenFormat,
        List<String> roles,
        List<AudienceConfig> audiences,
        List<ClientConfig> clients,
        Branding branding) {
      this(code, name, description, accessTokenFormat, roles, audiences, clients, branding, null, null, null);
    }

    public AppConfig(
        String code,
        String name,
        String description,
        String accessTokenFormat,
        List<String> roles,
        List<AudienceConfig> audiences,
        List<ClientConfig> clients) {
      this(code, name, description, accessTokenFormat, roles, audiences, clients, null, null, null, null);
    }
  }

  /**
   * Open registration of the app (P2.13): the default role is a role of the app, by name. Absent
   * from the document means "leave as it is"; it travels only when the app has it configured.
   */
  public record SelfRegistrationConfig(
      boolean enabled, String defaultRole, String termsVersion, String termsUrl) {}

  /**
   * User-event webhook of the app (P2.14/P2.18): switch and destination only. The signing secret
   * never travels; absent from the document means "leave as it is".
   */
  /** {@code roleEvents} is optional: absent (older documents) keeps the current value. */
  public record WebhookConfig(boolean enabled, String url, Boolean roleEvents) {
    public WebhookConfig(boolean enabled, String url) {
      this(enabled, url, null);
    }
  }

  /**
   * A custom attribute of the app: key, label and type, the app-level default and the values per
   * client of the app ({@code clientId -> value}). User values never travel: they are personal data.
   */
  public record AttributeConfig(
      String key,
      String label,
      String type,
      String defaultValue,
      java.util.Map<String, String> clients) {
    public AttributeConfig {
      clients = clients == null ? java.util.Map.of() : java.util.Map.copyOf(clients);
    }
  }

  /** Login branding of an app (P2.2); absent in the document means "leave as is". */
  public record Branding(
      String title,
      String color,
      String message,
      String logo,
      String lang,
      java.util.Map<String, BrandingText> texts,
      java.util.Map<String, java.util.Map<String, String>> palette,
      String footer) {
    public Branding {
      texts =
          texts == null
              ? null
              : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(texts));
      palette =
          palette == null
              ? null
              : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(palette));
    }

    /** A document from before the palette and footer: both stay as they are on import. */
    public Branding(
        String title,
        String color,
        String message,
        String logo,
        String lang,
        java.util.Map<String, BrandingText> texts) {
      this(title, color, message, logo, lang, texts, null, null);
    }

    public Branding(String title, String color, String message, String logo, String lang) {
      this(title, color, message, logo, lang, null);
    }

    public Branding(String title, String color, String message, String logo) {
      this(title, color, message, logo, null, null);
    }
  }

  /** Title and message of one language (`es` or `en`); absent `texts` leaves them as they are. */
  public record BrandingText(String title, String message) {}

  public record AudienceConfig(String aud, String description, List<EndpointConfig> endpoints) {
    public AudienceConfig {
      endpoints = RecordCopies.immutableList(endpoints);
    }
  }

  public record EndpointConfig(
      String httpMethod,
      String pathPattern,
      String description,
      boolean enabled,
      List<String> roles) {
    public EndpointConfig {
      roles = RecordCopies.immutableList(roles);
    }
  }

  public record ClientConfig(
      String clientId,
      boolean confidential,
      boolean requirePkce,
      long accessTokenTtl,
      long idTokenTtl,
      long refreshTokenTtl,
      boolean requireMfa,
      String mfaMethod,
      List<String> redirectUris,
      List<String> postLogoutRedirectUris,
      List<String> scopes,
      List<String> grantTypes,
      String accessTokenFormat,
      String backchannelLogoutUri,
      boolean backchannelLogoutSessionRequired,
      String tokenEndpointAuthMethod,
      String tokenEndpointAuthSigningAlg,
      String clientJwks,
      String subjectType,
      String sectorIdentifierUri,
      String idTokenSignedResponseAlg,
      List<String> allowedClaims,
      List<String> audiences,
      Boolean firstParty,
      String groupMode,
      Boolean dpopBoundAccessTokens,
      Boolean requirePushedAuthorizationRequests,
      SessionSecurityUpdateRequest sessionSecurity,
      Boolean tokenLifetimesInherited,
      MfaPolicyConfig mfaPolicy,
      LoginMethodsConfig loginMethods) {
    public ClientConfig {
      redirectUris = RecordCopies.immutableList(redirectUris);
      postLogoutRedirectUris = RecordCopies.immutableList(postLogoutRedirectUris);
      scopes = RecordCopies.immutableList(scopes);
      grantTypes = RecordCopies.immutableList(grantTypes);
      allowedClaims = RecordCopies.immutableList(allowedClaims);
      audiences = RecordCopies.immutableList(audiences);
    }

    /** A client without MFA policy or sign-in methods (exports before P2.26 have none). */
    public ClientConfig(
        String clientId,
        boolean confidential,
        boolean requirePkce,
        long accessTokenTtl,
        long idTokenTtl,
        long refreshTokenTtl,
        boolean requireMfa,
        String mfaMethod,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        List<String> scopes,
        List<String> grantTypes,
        String accessTokenFormat,
        String backchannelLogoutUri,
        boolean backchannelLogoutSessionRequired,
        String tokenEndpointAuthMethod,
        String tokenEndpointAuthSigningAlg,
        String clientJwks,
        String subjectType,
        String sectorIdentifierUri,
        String idTokenSignedResponseAlg,
        List<String> allowedClaims,
        List<String> audiences,
        Boolean firstParty,
        String groupMode,
        Boolean dpopBoundAccessTokens,
        Boolean requirePushedAuthorizationRequests,
        SessionSecurityUpdateRequest sessionSecurity,
        Boolean tokenLifetimesInherited) {
      this(clientId, confidential, requirePkce, accessTokenTtl, idTokenTtl, refreshTokenTtl,
          requireMfa, mfaMethod, redirectUris, postLogoutRedirectUris, scopes, grantTypes,
          accessTokenFormat, backchannelLogoutUri, backchannelLogoutSessionRequired,
          tokenEndpointAuthMethod, tokenEndpointAuthSigningAlg, clientJwks, subjectType,
          sectorIdentifierUri, idTokenSignedResponseAlg, allowedClaims, audiences, firstParty,
          groupMode, dpopBoundAccessTokens, requirePushedAuthorizationRequests, sessionSecurity,
          tokenLifetimesInherited, null, null);
    }

    /** Documents before session profiles retain their token durations. */
    public ClientConfig(
        String clientId,
        boolean confidential,
        boolean requirePkce,
        long accessTokenTtl,
        long idTokenTtl,
        long refreshTokenTtl,
        boolean requireMfa,
        String mfaMethod,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        List<String> scopes,
        List<String> grantTypes,
        String accessTokenFormat,
        String backchannelLogoutUri,
        boolean backchannelLogoutSessionRequired,
        String tokenEndpointAuthMethod,
        String tokenEndpointAuthSigningAlg,
        String clientJwks,
        String subjectType,
        String sectorIdentifierUri,
        String idTokenSignedResponseAlg,
        List<String> allowedClaims,
        List<String> audiences,
        Boolean firstParty,
        String groupMode,
        Boolean dpopBoundAccessTokens,
        Boolean requirePushedAuthorizationRequests) {
      this(clientId, confidential, requirePkce, accessTokenTtl, idTokenTtl, refreshTokenTtl,
          requireMfa, mfaMethod, redirectUris, postLogoutRedirectUris, scopes, grantTypes,
          accessTokenFormat, backchannelLogoutUri, backchannelLogoutSessionRequired,
          tokenEndpointAuthMethod, tokenEndpointAuthSigningAlg, clientJwks, subjectType,
          sectorIdentifierUri, idTokenSignedResponseAlg, allowedClaims, audiences, firstParty,
          groupMode, dpopBoundAccessTokens, requirePushedAuthorizationRequests, null, null, null,
          null);
    }

    /** A client without the first-party mark (exports before P2.18 have none: leave as it is). */
    public ClientConfig(
        String clientId,
        boolean confidential,
        boolean requirePkce,
        long accessTokenTtl,
        long idTokenTtl,
        long refreshTokenTtl,
        boolean requireMfa,
        String mfaMethod,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        List<String> scopes,
        List<String> grantTypes,
        String accessTokenFormat,
        String backchannelLogoutUri,
        boolean backchannelLogoutSessionRequired,
        String tokenEndpointAuthMethod,
        String tokenEndpointAuthSigningAlg,
        String clientJwks,
        String subjectType,
        String sectorIdentifierUri,
        String idTokenSignedResponseAlg,
        List<String> allowedClaims,
        List<String> audiences) {
      this(clientId, confidential, requirePkce, accessTokenTtl, idTokenTtl, refreshTokenTtl, requireMfa,
          mfaMethod, redirectUris, postLogoutRedirectUris, scopes, grantTypes, accessTokenFormat,
          backchannelLogoutUri, backchannelLogoutSessionRequired, tokenEndpointAuthMethod,
          tokenEndpointAuthSigningAlg, clientJwks, subjectType, sectorIdentifierUri,
          idTokenSignedResponseAlg, allowedClaims, audiences, null, null, null, null);
    }

    /** A client without the group mode (exports before P2.22 have none: leave as it is). */
    public ClientConfig(
        String clientId,
        boolean confidential,
        boolean requirePkce,
        long accessTokenTtl,
        long idTokenTtl,
        long refreshTokenTtl,
        boolean requireMfa,
        String mfaMethod,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        List<String> scopes,
        List<String> grantTypes,
        String accessTokenFormat,
        String backchannelLogoutUri,
        boolean backchannelLogoutSessionRequired,
        String tokenEndpointAuthMethod,
        String tokenEndpointAuthSigningAlg,
        String clientJwks,
        String subjectType,
        String sectorIdentifierUri,
        String idTokenSignedResponseAlg,
        List<String> allowedClaims,
        List<String> audiences,
        Boolean firstParty) {
      this(clientId, confidential, requirePkce, accessTokenTtl, idTokenTtl, refreshTokenTtl, requireMfa,
          mfaMethod, redirectUris, postLogoutRedirectUris, scopes, grantTypes, accessTokenFormat,
          backchannelLogoutUri, backchannelLogoutSessionRequired, tokenEndpointAuthMethod,
          tokenEndpointAuthSigningAlg, clientJwks, subjectType, sectorIdentifierUri,
          idTokenSignedResponseAlg, allowedClaims, audiences, firstParty, null, null, null);
    }

    /** A client without the DPoP setting (exports before ASVS L3 have none: leave as it is). */
    public ClientConfig(
        String clientId,
        boolean confidential,
        boolean requirePkce,
        long accessTokenTtl,
        long idTokenTtl,
        long refreshTokenTtl,
        boolean requireMfa,
        String mfaMethod,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        List<String> scopes,
        List<String> grantTypes,
        String accessTokenFormat,
        String backchannelLogoutUri,
        boolean backchannelLogoutSessionRequired,
        String tokenEndpointAuthMethod,
        String tokenEndpointAuthSigningAlg,
        String clientJwks,
        String subjectType,
        String sectorIdentifierUri,
        String idTokenSignedResponseAlg,
        List<String> allowedClaims,
        List<String> audiences,
        Boolean firstParty,
        String groupMode) {
      this(clientId, confidential, requirePkce, accessTokenTtl, idTokenTtl, refreshTokenTtl, requireMfa,
          mfaMethod, redirectUris, postLogoutRedirectUris, scopes, grantTypes, accessTokenFormat,
          backchannelLogoutUri, backchannelLogoutSessionRequired, tokenEndpointAuthMethod,
          tokenEndpointAuthSigningAlg, clientJwks, subjectType, sectorIdentifierUri,
          idTokenSignedResponseAlg, allowedClaims, audiences, firstParty, groupMode, null, null);
    }
  
    /** A client without the PAR setting (exports before the L3 review have none: leave as it is). */
    public ClientConfig(
        String clientId,
        boolean confidential,
        boolean requirePkce,
        long accessTokenTtl,
        long idTokenTtl,
        long refreshTokenTtl,
        boolean requireMfa,
        String mfaMethod,
        List<String> redirectUris,
        List<String> postLogoutRedirectUris,
        List<String> scopes,
        List<String> grantTypes,
        String accessTokenFormat,
        String backchannelLogoutUri,
        boolean backchannelLogoutSessionRequired,
        String tokenEndpointAuthMethod,
        String tokenEndpointAuthSigningAlg,
        String clientJwks,
        String subjectType,
        String sectorIdentifierUri,
        String idTokenSignedResponseAlg,
        List<String> allowedClaims,
        List<String> audiences,
        Boolean firstParty,
        String groupMode,
        Boolean dpopBoundAccessTokens) {
      this(clientId, confidential, requirePkce, accessTokenTtl, idTokenTtl, refreshTokenTtl, requireMfa,
          mfaMethod, redirectUris, postLogoutRedirectUris, scopes, grantTypes, accessTokenFormat,
          backchannelLogoutUri, backchannelLogoutSessionRequired, tokenEndpointAuthMethod,
          tokenEndpointAuthSigningAlg, clientJwks, subjectType, sectorIdentifierUri,
          idTokenSignedResponseAlg, allowedClaims, audiences, firstParty, groupMode,
          dpopBoundAccessTokens, null);
    }
  }
}
