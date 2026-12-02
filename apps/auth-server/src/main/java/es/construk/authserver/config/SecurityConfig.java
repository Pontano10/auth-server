package es.construk.authserver.config;

import es.construk.authserver.service.ClientAuthenticationService;
import es.construk.authserver.service.EndpointPolicyService;
import es.construk.authserver.web.AuthHandlers;
import es.construk.authserver.web.LoginLockCheckFilter;
import java.util.List;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.oauth2.server.resource.web.access.BearerTokenAccessDeniedHandler;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Slf4j
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

  private final OidcProperties oidcProperties;

  public SecurityConfig(OidcProperties oidcProperties) {
    this.oidcProperties = oidcProperties;
  }

  @Bean
  AuthenticationManager clientAuthManager(ClientAuthenticationService clients) {
    return new ProviderManager(new ClientAuthenticationProvider(clients));
  }

  /**
   * OPS-02: the actuator only listens on the management port, which the proxy never publishes,
   * and exposes nothing but health (no details) and Prometheus metrics.
   */
  @Bean
  @Order(-1)
  SecurityFilterChain management(HttpSecurity http) throws Exception {
    http.securityMatcher(
            org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest
                .toAnyEndpoint())
        .authorizeHttpRequests(a -> a.anyRequest().permitAll())
        .requestCache(c -> c.disable())
        .sessionManagement(
            s -> s.sessionCreationPolicy(
                org.springframework.security.config.http.SessionCreationPolicy.STATELESS));
    return http.build();
  }

  @Bean
  @Order(0)
  SecurityFilterChain adminApi(
      HttpSecurity http,
      OpaqueTokenIntrospector introspector,
      EndpointPolicyService endpointPolicyService)
      throws Exception {
    http.securityMatcher("/admin/**")
        .cors(cors -> cors.configurationSource(corsConfigurationSource()))
        .csrf(csrf -> csrf.disable()) // bearer stateless
        .authorizeHttpRequests(
            auth -> {
              auth.requestMatchers(HttpMethod.OPTIONS, "/admin/**").permitAll();
              auth.requestMatchers("/admin/superadmin/**").hasAuthority("ROLE_GLOBAL_superadmin");
              auth.requestMatchers("/admin/apps/**", "/admin/clients/**")
                  .hasAnyAuthority("ROLE_GLOBAL_superadmin", "ROLE_GLOBAL_admin");
              auth.requestMatchers("/admin/groups", "/admin/groups/**")
                  .hasAnyAuthority("ROLE_GLOBAL_superadmin", "ROLE_GLOBAL_admin");
              auth.requestMatchers("/admin/invitations", "/admin/invitations/**")
                  .hasAnyAuthority("ROLE_GLOBAL_superadmin", "ROLE_GLOBAL_admin");
              auth.requestMatchers("/admin/user/**")
                  .hasAnyAuthority(
                      "ROLE_GLOBAL_superadmin", "ROLE_GLOBAL_admin", "ROLE_GLOBAL_user");
              auth.requestMatchers("/admin/users", "/admin/users/**", "/admin/me")
                  .hasAnyAuthority("ROLE_GLOBAL_superadmin", "ROLE_GLOBAL_admin");
              auth.anyRequest()
                  .access(
                      (authentication, context) ->
                          new org.springframework.security.authorization.AuthorizationDecision(
                              endpointPolicyService.allows(
                                  oidcProperties.getAdminAudience(),
                                  context.getRequest(),
                                  authentication.get())));
            })
        .oauth2ResourceServer(
            oauth ->
                oauth.opaqueToken(
                    ot ->
                        ot.introspector(
                            token -> {
                              var principal = introspector.introspect(token);
                              if (!oidcProperties
                                  .getAdminAudience()
                                  .equals(principal.getAttribute("aud"))) {
                                throw new BadOpaqueTokenException("Invalid admin audience");
                              }
                              return principal;
                            })))
        .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    return http.build();
  }

  @Bean
  @Order(1)
  SecurityFilterChain audiencePolicies(
      HttpSecurity http,
      AuthenticationManager clientAuthManager,
      OpaqueTokenIntrospector introspector)
      throws Exception {
    // Only machine tokens: audience <machine-audience>:<app> and subject = client
    // (client_credentials). A person's token, even a superadmin's portal token, is rejected here,
    // as the admin chain does with its own audience.
    org.springframework.security.authentication.AuthenticationManager machineTokens =
        new org.springframework.security.authentication.ProviderManager(
            new org.springframework.security.oauth2.server.resource.authentication
                .OpaqueTokenAuthenticationProvider(
                token -> {
                  var principal = introspector.introspect(token);
                  Object aud = principal.getAttribute("aud");
                  Object clientId = principal.getAttribute("client_id");
                  if (!(aud instanceof String a)
                      || !a.startsWith(oidcProperties.getMachineAudience() + ":")
                      || clientId == null
                      || !clientId.equals(principal.getName()))
                    throw new BadOpaqueTokenException("Not a machine token for provisioning");
                  return principal;
                }));
    http.securityMatcher("/audiences/**", "/provision/**")
        .authenticationManager(clientAuthManager)
        .csrf(csrf -> csrf.disable())
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .httpBasic(Customizer.withDefaults())
        // Token de máquina (client_credentials, P2.15): solo en /provision; /audiences sigue con Basic.
        .oauth2ResourceServer(
            oauth ->
                oauth
                    .bearerTokenResolver(
                        request -> {
                          if (!request.getRequestURI().startsWith(
                              request.getContextPath() + "/provision/")) return null;
                          return new org.springframework.security.oauth2.server.resource.web
                                  .DefaultBearerTokenResolver()
                              .resolve(request);
                        })
                    // http.authenticationManager(...) (clientes Basic) sustituye al gestor por
                    // defecto del servidor de recursos: se le da uno propio para el token.
                    .authenticationManagerResolver(request -> machineTokens))
        .addFilterBefore(
            new es.construk.authserver.web.BasicApiRequestFilter(), BasicAuthenticationFilter.class)
        // P2.24: a DPoP-bound machine token (client with «Exigir DPoP») comes with
        // `Authorization: DPoP` and a proof per request (RFC 9449 §7). The bearer resolver above
        // ignores that scheme and the introspector refuses a bound token sent as a bearer.
        .addFilterBefore(
            provisionDpopFilter(machineTokens),
            org.springframework.security.oauth2.server.resource.web.authentication
                .BearerTokenAuthenticationFilter.class)
        .authorizeHttpRequests(a -> a.anyRequest().authenticated());
    return http.build();
  }

  /**
   * DPoP on /provision/** (P2.24). The standard DPoP configurer builds its filter with the chain's
   * authentication manager, which here authenticates Basic clients; this filter checks the proof
   * against the machine-token manager instead and leaves every other request untouched.
   */
  private jakarta.servlet.Filter provisionDpopFilter(
      org.springframework.security.authentication.AuthenticationManager machineTokens) {
    var filter =
        new org.springframework.security.web.authentication.AuthenticationFilter(
            new org.springframework.security.authentication.ProviderManager(
                new org.springframework.security.oauth2.server.resource.authentication
                    .DPoPAuthenticationProvider(machineTokens)),
            dpopAtIssuer());
    filter.setRequestMatcher(
        request -> {
          String authorization = request.getHeader("Authorization");
          return request.getRequestURI().startsWith(request.getContextPath() + "/provision/")
              && authorization != null
              && authorization.regionMatches(true, 0, "DPoP ", 0, 5);
        });
    filter.setSuccessHandler((request, response, authentication) -> {});
    filter.setFailureHandler(
        new org.springframework.security.web.authentication.AuthenticationEntryPointFailureHandler(
            new org.springframework.security.oauth2.server.resource.web
                .DPoPAuthenticationEntryPoint()));
    filter.setSecurityContextRepository(
        new org.springframework.security.web.context.RequestAttributeSecurityContextRepository());
    return filter;
  }

  /**
   * The proof's `htu` is compared with the public address (issuer + path), not with the address
   * the proxy forwarded, so the check does not depend on forwarding headers.
   */
  private org.springframework.security.web.authentication.AuthenticationConverter dpopAtIssuer() {
    var standard =
        new org.springframework.security.oauth2.server.resource.web.authentication
            .DPoPAuthenticationConverter();
    return request -> {
      var parsed =
          (org.springframework.security.oauth2.server.resource.authentication
                  .DPoPAuthenticationToken)
              standard.convert(request);
      if (parsed == null) return null;
      String path = request.getRequestURI().substring(request.getContextPath().length());
      return new org.springframework.security.oauth2.server.resource.authentication
          .DPoPAuthenticationToken(
          parsed.getAccessToken(),
          parsed.getDPoPProof(),
          parsed.getMethod(),
          oidcProperties.getIssuer() + path);
    };
  }

  /**
   * P2.27: API de cuenta. Solo tokens de una persona con la audiencia de cuenta de una aplicación
   * ({@code <account-audience>:<APP>}) y el scope {@code account}; el resto lo comprueba
   * {@code AccountAccessService}. Sin cookies ni CORS: la llama el backend de la aplicación.
   */
  @Bean
  @Order(2)
  SecurityFilterChain accountApi(
      HttpSecurity http,
      OpaqueTokenIntrospector introspector,
      es.construk.authserver.service.AccountAccessService accountAccess)
      throws Exception {
    http.securityMatcher("/account/v1/**")
        .cors(cors -> cors.disable())
        .csrf(csrf -> csrf.disable())
        .authorizeHttpRequests(a -> a.anyRequest().access(
            (authentication, context) ->
                new org.springframework.security.authorization.AuthorizationDecision(
                    accountAccess.can(authentication.get()))))
        .oauth2ResourceServer(
            oauth ->
                oauth.opaqueToken(
                    ot ->
                        ot.introspector(
                            token -> {
                              var principal = introspector.introspect(token);
                              Object aud = principal.getAttribute("aud");
                              if (!(aud instanceof String a)
                                  || !a.startsWith(oidcProperties.getAccountAudience() + ":"))
                                throw new BadOpaqueTokenException("Not an account API token");
                              return principal;
                            }))
                    // P2.27: a token exchanged by a client with «Exigir DPoP» is bound to its
                    // key; it is used with `Authorization: DPoP` and a proof per request.
                    .dPoP(dpop -> dpop.authenticationConverter(dpopAtIssuer())))
        .exceptionHandling(
            e ->
                e.authenticationEntryPoint(new BearerTokenAuthenticationEntryPoint())
                    .accessDeniedHandler(new BearerTokenAccessDeniedHandler()))
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
    return http.build();
  }

  // === Cadena 2: /userinfo protegido por BEARER ===
  @Bean
  @Order(2)
  SecurityFilterChain userinfo(HttpSecurity http, OpaqueTokenIntrospector introspector)
      throws Exception {
    http.securityMatcher("/userinfo")
        .cors(cors -> cors.configurationSource(corsConfigurationSource()))
        .authorizeHttpRequests(
            a ->
                a.requestMatchers(HttpMethod.OPTIONS, "/userinfo")
                    .permitAll()
                    .anyRequest()
                    .hasAuthority("SCOPE_openid"))
        // DPoP (RFC 9449): a bound token comes with `Authorization: DPoP` and a proof; the
        // introspector rejects a bound token sent as a plain bearer.
        .oauth2ResourceServer(
            oauth2 ->
                oauth2
                    .opaqueToken(opaque -> opaque.introspector(introspector))
                    .dPoP(dpop -> dpop.authenticationConverter(dpopAtIssuer())))
        .exceptionHandling(
            e ->
                e.authenticationEntryPoint(new BearerTokenAuthenticationEntryPoint())
                    .accessDeniedHandler(new BearerTokenAccessDeniedHandler()))
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .csrf(csrf -> csrf.disable());

    return http.build();
  }

  // === Cadena 3: BFF de portal-admin (ADR 0018) ===
  // RP separado del OP: sin login por formulario ni sesión HTTP de Spring. Su sesión, su CSRF y
  // su control de acceso son propios del módulo bff; sin esta cadena la web la denegaría.
  @Bean
  @Order(3)
  SecurityFilterChain portalAdminBff(
      HttpSecurity http, es.construk.authserver.bff.BffPortalAdminProperties bff)
      throws Exception {
    bff.validate(oidcProperties.getIssuer());
    http.securityMatcher(es.construk.authserver.bff.BffPortalAdminProperties.PATH + "/**")
        .cors(cors -> cors.disable())
        .csrf(csrf -> csrf.disable())
        .formLogin(form -> form.disable())
        .httpBasic(basic -> basic.disable())
        .logout(logout -> logout.disable())
        .requestCache(
            c ->
                c.requestCache(
                    new org.springframework.security.web.savedrequest.NullRequestCache()))
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .authorizeHttpRequests(a -> a.anyRequest().permitAll());
    return http.build();
  }

  /**
   * CSRF cookie of the hosted pages. Also used to renew the token when a sign-in happens outside
   * the form login (P2.19, the account signed in right after confirming the sign-up link).
   */
  public static CookieCsrfTokenRepository webCsrfRepository(
      org.springframework.core.env.Environment environment) {
    CookieCsrfTokenRepository repo = CookieCsrfTokenRepository.withHttpOnlyFalse();
    repo.setCookieName("XSRF-TOKEN");
    repo.setCookiePath(environment.getProperty("server.servlet.context-path", "/"));
    repo.setCookieCustomizer(
        c -> {
          c.sameSite("Lax"); // Lax suele ser suficiente en mismo sitio
          c.secure(
              environment.getProperty("server.servlet.session.cookie.secure", Boolean.class, true));
          c.httpOnly(false);
        });
    return repo;
  }

  // === Cadena 4: web (login por formulario + /authorize) ===
  @Bean
  @Order(4)
  SecurityFilterChain web(
      HttpSecurity http,
      LoginLockCheckFilter loginLockCheckFilter,
      AuthHandlers authHandlers,
      org.springframework.security.core.userdetails.UserDetailsService userDetailsService,
      PasswordEncoder encoder,
      org.springframework.core.env.Environment environment)
      throws Exception {
    LoginUrlAuthenticationEntryPoint loginEntry =
        new LoginUrlAuthenticationEntryPoint("/login.html");

    // --- REPO COOKIE + ATRIBUTO + SAMESITE/PATH ---
    CookieCsrfTokenRepository repo = webCsrfRepository(environment);

    var requestHandler = new CsrfTokenRequestAttributeHandler();
    requestHandler.setCsrfRequestAttributeName(CsrfToken.class.getName()); // fuerza el atributo

    var userProvider =
        new org.springframework.security.authentication.dao.DaoAuthenticationProvider(
            userDetailsService);
    userProvider.setPasswordEncoder(encoder);

    http.authenticationManager(new ProviderManager(userProvider))
        .cors(Customizer.withDefaults())
        .requestCache(
            c ->
                c.requestCache(
                    new org.springframework.security.web.savedrequest.NullRequestCache()))
        .csrf(
            csrf ->
                csrf.csrfTokenRepository(repo)
                    .csrfTokenRequestHandler(requestHandler)
                    .ignoringRequestMatchers(
                        "/authorize",
                        "/token",
                        "/par",
                        "/introspect",
                        "/revoke",
                        "/device_authorization",
                        "/login/federated/*/backchannel-logout",
                        es.construk.authserver.controller.CspReportController.REPORT_PATH))
        .authorizeHttpRequests(
            auth ->
                auth.dispatcherTypeMatchers(jakarta.servlet.DispatcherType.ERROR)
                    .permitAll()
                    .requestMatchers(
                        "/login",
                        "/login.html",
                        "/login/branding",
                        "/logout/branding",
                        "/login/methods",
                        "/login/accounts",
                        "/login/accounts/continue",
                        "/login/accounts/forget",
                        "/login/accounts/photo",
                        "/login/passkey/status",
                        "/login/passkey/options",
                        "/login/passkey/verify",
                        "/login/email/status",
                        "/login/email/request",
                        "/login/email/verify",
                        "/login/federated/**",
                        "/logged-out.html",
                        "/assets/**",
                        "/portal-admin",
                        "/portal-admin/**",
                        "/recover.html",
                        "/invitation.html",
                        "/invitation/accept",
                        "/invitation/options",
                        "/invitation/join",
                        "/register.html",
                        "/register/**",
                        "/password/recovery/request",
                        "/password/recovery/confirm",
                        "/password/recovery/policy",
                        "/account/actions/*",
                        "/.well-known/**",
                        "/jwks",
                        "/token",
                        "/device_authorization",
                        "/device.html",
                        "/device/**",
                        "/par",
                        "/introspect",
                        "/revoke",
                        "/construk.svg",
                        es.construk.authserver.controller.CspReportController.REPORT_PATH)
                    .permitAll()
                    .requestMatchers("/logout")
                    .permitAll()
                    .requestMatchers("/authorize")
                    .permitAll()
                    .requestMatchers(
                        "/password.html",
                        "/password/change",
                        "/password/policy",
                        "/passkeys",
                        "/passkeys/**",
                        "/passkeys.html",
                        "/federation/**",
                        "/linked-accounts.html",
                        "/passkey-login.html",
                        "/passkey-recovery.html",
                        "/mfa",
                        "/mfa/**",
                        "/consent",
                        "/consent/**",
                        "/group-select",
                        "/group-select/**",
                        "/mfa.html",
                        "/consent.html",
                        "/group-select.html")
                    .authenticated()
                    .anyRequest()
                    .denyAll())
        .exceptionHandling(e -> e.authenticationEntryPoint(loginEntry))
        .formLogin(
            form ->
                form.loginPage("/login.html")
                    .loginProcessingUrl("/login") // POST capturado por el filtro
                    .successHandler(authHandlers)
                    .failureHandler(authHandlers)
                    .usernameParameter("username")
                    .passwordParameter("password")
                    .permitAll())
        .logout(l -> l.logoutUrl("/session/logout").logoutSuccessUrl("/login.html?logout"))
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
        .addFilterAfter(
            new CsrfCookieFilter(), BasicAuthenticationFilter.class) // 👈 fuerza emisión de cookie
        .addFilterBefore(loginLockCheckFilter, UsernamePasswordAuthenticationFilter.class);

    return http.build();
  }

  @Bean
  org.springframework.boot.web.servlet.FilterRegistrationBean<LoginLockCheckFilter>
      loginLockFilterRegistration(LoginLockCheckFilter filter) {
    var registration = new org.springframework.boot.web.servlet.FilterRegistrationBean<>(filter);
    registration.setEnabled(false); // run once, inside the Spring Security chain
    return registration;
  }

  @Bean
  public CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration config = new CorsConfiguration();

    // Para desarrollo: origen Angular
    config.setAllowedOrigins(oidcProperties.getAllowedOrigins());
    // Si usas https o dominio diferente en algún momento, añade más aquí

    config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
    config.setAllowedHeaders(
        List.of(
            "Authorization",
            "Content-Type",
            "X-Requested-With",
            "Accept",
            "Origin",
            "X-XSRF-TOKEN",
            "DPoP"));
    // RFC 9449: browsers may read the error of a DPoP-protected request.
    config.setExposedHeaders(List.of("WWW-Authenticate", "DPoP-Nonce"));
    config.setAllowCredentials(false); // en este flujo no necesitas cookies

    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    // Aplica CORS a todos los endpoints del AS
    source.registerCorsConfiguration("/**", config);
    return source;
  }

  @Bean
  PasswordEncoder passwordEncoder() {
    int saltLength = 16; // 16 bytes
    int hashLength = 32; // 32 bytes
    int parallelism = 1; // single thread
    int memory = 65536; // 64MB
    int iterations = 3; // number of iterations

    return new Argon2PasswordEncoder(saltLength, hashLength, parallelism, memory, iterations);
  }
}
