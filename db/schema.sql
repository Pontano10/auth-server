-- Schema only. No users, credentials, keys, consents or tokens.
CREATE DATABASE IF NOT EXISTS auth CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE auth;
SET FOREIGN_KEY_CHECKS=0;

CREATE TABLE IF NOT EXISTS `audit_log` (
  `id` varchar(255) NOT NULL COMMENT 'UUID del registro de auditoría',
  `action` varchar(64) NOT NULL COMMENT 'Acción realizada (CREATE_APP, REVOKE_SESSION, etc.)',
  `actor` varchar(128) NOT NULL COMMENT 'Actor que ejecuta la acción (user_id o client_id)',
  `app_code` varchar(64) DEFAULT NULL COMMENT 'Código de aplicación asociada si aplica',
  `created_at` datetime(6) NOT NULL COMMENT 'Fecha/hora del evento',
  `details` tinytext DEFAULT NULL COMMENT 'Detalle adicional (JSON o texto)',
  `target_id` varchar(256) DEFAULT NULL COMMENT 'Identificador del objeto afectado',
  `target_type` varchar(64) NOT NULL COMMENT 'Tipo de objeto (APP, CLIENT, ROLE, USER, SESSION, CONSENT)',
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_app` (
  `access_token_format` varchar(16) NOT NULL DEFAULT 'INHERIT',
  `id` bigint(20) NOT NULL AUTO_INCREMENT COMMENT 'PK autoincremental',
  `code` varchar(64) NOT NULL COMMENT 'Código único de la aplicación',
  `name` varchar(128) NOT NULL COMMENT 'Nombre de la aplicación',
  `description` varchar(255) DEFAULT NULL COMMENT 'Descripción',
  PRIMARY KEY (`id`),
  UNIQUE KEY `code` (`code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_app_admin_user` (
  `app_id` bigint(20) NOT NULL,
  `user_id` varchar(64) NOT NULL,
  PRIMARY KEY (`app_id`,`user_id`),
  KEY `ix_app_admin_user_user` (`user_id`),
  CONSTRAINT `fk_app_admin_user_app` FOREIGN KEY (`app_id`) REFERENCES `oidc_app` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT `fk_app_admin_user_user` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_aud` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT COMMENT 'PK autoincremental',
  `app_id` bigint(20) NOT NULL COMMENT 'FK a oidc_app.id',
  `aud` varchar(255) NOT NULL COMMENT 'Audience (aud claim) única',
  `description` varchar(255) DEFAULT NULL COMMENT 'Descripción de la audiencia',
  PRIMARY KEY (`id`),
  UNIQUE KEY `aud` (`aud`),
  KEY `oidc_aud_ibfk_1` (`app_id`),
  CONSTRAINT `oidc_aud_ibfk_1` FOREIGN KEY (`app_id`) REFERENCES `oidc_app` (`id`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_auth_code` (
  `family_id` varchar(36) DEFAULT NULL,
  `consent_id` varchar(36) DEFAULT NULL,
  `security_epoch` bigint NOT NULL DEFAULT 0,
  `binding_id` varchar(36) DEFAULT NULL,
  `authenticated_at` datetime(6) DEFAULT NULL,
  `factor_transaction_id` varchar(36) DEFAULT NULL,
  `factor_method` varchar(64) DEFAULT NULL,
  `factor_verified_at` datetime(6) DEFAULT NULL,
  `factor_credential_id` varchar(36) DEFAULT NULL,
  `factor_uv` tinyint(1) DEFAULT NULL,
  `factor_policy` varchar(64) DEFAULT NULL,
  `authentication_methods` varchar(128) DEFAULT NULL,
  `resource` varchar(255) DEFAULT NULL,
  `code` varchar(128) NOT NULL COMMENT 'Authorization code',
  `client_id` varchar(100) NOT NULL COMMENT 'FK a oidc_client.client_id',
  `user_id` varchar(64) NOT NULL COMMENT 'FK a oidc_user.user_id',
  `redirect_uri` varchar(512) NOT NULL COMMENT 'Redirect URI usada en el flujo',
  `scopes` varchar(512) NOT NULL COMMENT 'Scopes solicitados (espacio-separado)',
  `code_challenge` varchar(255) NOT NULL COMMENT 'PKCE code_challenge',
  `code_challenge_method` varchar(10) NOT NULL COMMENT 'Método PKCE (S256/plain)',
  `nonce` varchar(128) NOT NULL COMMENT 'Nonce OIDC',
  `state` varchar(128) NOT NULL COMMENT 'State enviado por el cliente',
  `expires_at` datetime(6) NOT NULL COMMENT 'Expiración del code',
  `used` tinyint(1) NOT NULL COMMENT 'Marcador de code usado',
  `created_at` datetime(6) NOT NULL COMMENT 'Creación del code',
  PRIMARY KEY (`code`),
  UNIQUE KEY `ux_authcode_family` (`family_id`),
  CONSTRAINT `fk_authcode_family` FOREIGN KEY (`family_id`) REFERENCES `oidc_token_family` (`id`),
  KEY `ix_authcode_client` (`client_id`),
  KEY `ix_authcode_user` (`user_id`),
  KEY `ix_authcode_expires` (`expires_at`),
  KEY `ix_authcode_binding` (`binding_id`),
  CONSTRAINT `fk_authcode_binding` FOREIGN KEY (`binding_id`) REFERENCES `oidc_op_client_binding` (`id`),
  CONSTRAINT `fk_authcode_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`),
  CONSTRAINT `fk_authcode_user` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_auth_login_event` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT COMMENT 'PK autoincremental',
  `user_id` varchar(64) DEFAULT NULL COMMENT 'FK opcional a oidc_user.user_id',
  `client_id` varchar(128) DEFAULT NULL COMMENT 'Client_id que originó el intento',
  `kind` enum('MFA','PASSWORD','RESEND','UNLOCK') NOT NULL COMMENT 'Tipo de evento de login',
  `success` tinyint(1) NOT NULL COMMENT '1=éxito, 0=fallo',
  `reason` varchar(64) DEFAULT NULL COMMENT 'Motivo en caso de fallo',
  `ip_hash` varbinary(32) DEFAULT NULL COMMENT 'Hash del IP',
  `ua_hash` varbinary(32) DEFAULT NULL COMMENT 'Hash del User-Agent',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Fecha/hora del evento',
  PRIMARY KEY (`id`),
  KEY `idx_event_user_client_time` (`user_id`,`client_id`,`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_auth_success_login` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT COMMENT 'PK autoincremental',
  `user_id` varchar(64) NOT NULL COMMENT 'FK a oidc_user.user_id',
  `client_id` varchar(128) NOT NULL COMMENT 'Client_id que autenticó',
  `at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Fecha/hora de éxito',
  `device_id_hash` varbinary(32) DEFAULT NULL COMMENT 'Hash de device_id (opcional)',
  `imei_hash` varbinary(32) DEFAULT NULL COMMENT 'Hash de IMEI (opcional)',
  `app_version` varchar(64) DEFAULT NULL COMMENT 'Versión de la app cliente',
  `ip_hash` varbinary(32) DEFAULT NULL COMMENT 'Hash del IP',
  `ua_hash` varbinary(32) DEFAULT NULL COMMENT 'Hash del User-Agent',
  PRIMARY KEY (`id`),
  KEY `idx_success_user_client_time` (`user_id`,`client_id`,`at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_client` (
  `backchannel_logout_uri` varchar(512) DEFAULT NULL,
  `backchannel_logout_session_required` tinyint(1) NOT NULL DEFAULT 0,
  `access_token_format` varchar(16) NOT NULL DEFAULT 'INHERIT',
  `client_id` varchar(100) NOT NULL COMMENT 'Identificador del cliente (PK)',
  `client_secret_hash` varchar(255) DEFAULT NULL COMMENT 'Hash del secreto (confidential)',
  `require_pkce` tinyint(1) NOT NULL COMMENT 'PKCE requerido',
  `confidential` tinyint(1) NOT NULL COMMENT '1=confidential, 0=public',
  `access_token_ttl` bigint(20) NOT NULL COMMENT 'TTL access token (segundos)',
  `id_token_ttl` bigint(20) NOT NULL COMMENT 'TTL id token (segundos)',
  `refresh_token_ttl` bigint(20) NOT NULL COMMENT 'TTL refresh token (segundos)',
  `require_mfa` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Requiere MFA para este cliente',
  `mfa_method` varchar(20) DEFAULT NULL COMMENT 'Método MFA preferido',
  `app_id` bigint(20) DEFAULT NULL COMMENT 'FK a oidc_app.id',
  PRIMARY KEY (`client_id`),
  KEY `fk_client_app` (`app_id`),
  CONSTRAINT `fk_client_app` FOREIGN KEY (`app_id`) REFERENCES `oidc_app` (`id`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_client_audience` (
  `client_id` varchar(100) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `aud_id` bigint(20) NOT NULL,
  PRIMARY KEY (`client_id`,`aud_id`),
  KEY `aud_id` (`aud_id`),
  CONSTRAINT `oidc_client_audience_ibfk_1` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`),
  CONSTRAINT `oidc_client_audience_ibfk_2` FOREIGN KEY (`aud_id`) REFERENCES `oidc_aud` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_client_grant` (
  `id` varchar(255) NOT NULL COMMENT 'UUID/ID del registro',
  `client_id` varchar(100) NOT NULL COMMENT 'FK a oidc_client.client_id',
  `grant_type` varchar(50) NOT NULL COMMENT 'authorization_code, refresh_token, etc.',
  PRIMARY KEY (`id`),
  KEY `ix_client_grant_client` (`client_id`),
  CONSTRAINT `fk_grant_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_client_post_logout_uri` (
  `id` varchar(255) NOT NULL COMMENT 'UUID/ID del registro',
  `client_id` varchar(100) NOT NULL COMMENT 'FK a oidc_client.client_id',
  `uri` varchar(512) NOT NULL COMMENT 'Post-logout redirect URI',
  PRIMARY KEY (`id`),
  KEY `ix_client_postlogout_client` (`client_id`),
  CONSTRAINT `fk_postlogout_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_client_redirect_uri` (
  `id` varchar(255) NOT NULL COMMENT 'UUID/ID del registro',
  `client_id` varchar(100) NOT NULL COMMENT 'FK a oidc_client.client_id',
  `uri` varchar(512) NOT NULL COMMENT 'Redirect URI permitida',
  PRIMARY KEY (`id`),
  KEY `ix_client_redirect_client` (`client_id`),
  CONSTRAINT `fk_redirect_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_client_scope` (
  `id` varchar(255) NOT NULL COMMENT 'UUID/ID del registro',
  `client_id` varchar(100) NOT NULL COMMENT 'FK a oidc_client.client_id',
  `scope` varchar(100) NOT NULL COMMENT 'Scope permitido para el cliente',
  PRIMARY KEY (`id`),
  KEY `ix_client_scope_client` (`client_id`),
  CONSTRAINT `fk_scope_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_consent` (
  `id` varchar(255) NOT NULL COMMENT 'UUID del consentimiento',
  `user_id` varchar(64) NOT NULL COMMENT 'FK a oidc_user.user_id',
  `client_id` varchar(100) NOT NULL COMMENT 'FK a oidc_client.client_id',
  `scopes` varchar(512) NOT NULL COMMENT 'Scopes otorgados (espacio-separado)',
  `created_at` datetime(6) NOT NULL COMMENT 'Fecha/hora de creación',
  PRIMARY KEY (`id`),
  UNIQUE KEY `ux_consent_user_client` (`user_id`,`client_id`),
  KEY `fk_consent_client` (`client_id`),
  CONSTRAINT `fk_consent_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`) ON DELETE CASCADE,
  CONSTRAINT `fk_consent_user` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_coordinate_card` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `user_id` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `version` int(11) NOT NULL DEFAULT 1,
  `cell` varchar(8) NOT NULL,
  `value_hash` varchar(120) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_user_version_cell` (`user_id`,`version`,`cell`),
  CONSTRAINT `FK_oidc_coordinate_card_oidc_user` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_coordinate_card_meta` (
  `user_id` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `active_version` int(11) NOT NULL,
  `row_count` int(11) NOT NULL,
  `col_count` int(11) NOT NULL,
  `row_labels` varchar(32) NOT NULL,
  `col_start` int(11) NOT NULL,
  `value_length` int(11) NOT NULL,
  `alphabet` varchar(128) NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  `last_rotated_at` timestamp NULL DEFAULT NULL,
  `last_rotated_by` varchar(64) DEFAULT NULL,
  PRIMARY KEY (`user_id`),
  CONSTRAINT `fk_coord_meta_user` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_coordinate_card_policy` (
  `id` int(11) NOT NULL,
  `row_count` int(11) NOT NULL,
  `col_count` int(11) NOT NULL,
  `row_labels` varchar(32) NOT NULL,
  `col_start` int(11) NOT NULL,
  `value_length` int(11) NOT NULL,
  `alphabet` varchar(128) NOT NULL,
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp(),
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_endpoint_policy` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT COMMENT 'PK autoincremental',
  `aud_id` bigint(20) NOT NULL COMMENT 'FK a oidc_aud.id',
  `http_method` enum('DELETE','GET','HEAD','OPTIONS','PATCH','POST','PUT') NOT NULL COMMENT 'Método HTTP permitido',
  `path_pattern` varchar(255) NOT NULL COMMENT 'Patrón de ruta (Ant-style)',
  `description` varchar(512) DEFAULT NULL,
  `enabled` tinyint(1) NOT NULL DEFAULT 1 COMMENT '1=activo, 0=inactivo',
  PRIMARY KEY (`id`),
  UNIQUE KEY `ux_policy` (`aud_id`,`http_method`,`path_pattern`) USING BTREE,
  CONSTRAINT `oidc_endpoint_policy_ibfk_1` FOREIGN KEY (`aud_id`) REFERENCES `oidc_aud` (`id`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_global_security_policy` (
  `id` tinyint(4) NOT NULL,
  `max_pwd_attempts` int(11) NOT NULL DEFAULT 5,
  `max_mfa_attempts` int(11) NOT NULL DEFAULT 5,
  `pwd_history_size` int(11) NOT NULL DEFAULT 5,
  `pwd_max_age_days` int(11) NOT NULL DEFAULT 180,
  `lock_pwd_minutes` int(11) NOT NULL DEFAULT 15,
  `lock_mfa_minutes` int(11) NOT NULL DEFAULT 15,
  `contact_email` varchar(255) DEFAULT NULL,
  `pwd_min_length` int(11) NOT NULL DEFAULT 12,
  `pwd_max_length` int(11) NOT NULL DEFAULT 128,
  `pwd_require_upper` tinyint(1) NOT NULL DEFAULT 1,
  `pwd_require_lower` tinyint(1) NOT NULL DEFAULT 1,
  `pwd_require_digit` tinyint(1) NOT NULL DEFAULT 1,
  `pwd_require_symbol` tinyint(1) NOT NULL DEFAULT 1,
  `pwd_allowed_symbols` varchar(64) NOT NULL DEFAULT '!@#$%^&*()-_=+[]{};:,.?/\\|',
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_key` (
  `kid` varchar(50) NOT NULL COMMENT 'Key ID',
  `alg` varchar(10) NOT NULL COMMENT 'Algoritmo (RS256, etc.)',
  `active` tinyint(1) NOT NULL COMMENT 'Clave activa',
  `published` tinyint(1) NOT NULL DEFAULT 1,
  `public_pem` mediumtext NOT NULL COMMENT 'PEM de la clave pública',
  `private_pem` mediumtext NOT NULL COMMENT 'PEM de la clave privada',
  `created_at` datetime(6) NOT NULL COMMENT 'Creación de la clave',
  PRIMARY KEY (`kid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_password_history` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT COMMENT 'PK autoincremental',
  `user_id` varchar(64) NOT NULL COMMENT 'FK a oidc_user.user_id',
  `password_hash` varchar(120) NOT NULL COMMENT 'Hash de la contraseña histórica',
  `changed_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Cuándo se cambió',
  PRIMARY KEY (`id`),
  KEY `idx_hist_user_client` (`user_id`,`changed_at`),
  KEY `idx_hist_user_client_changed` (`user_id`,`changed_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_role` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT COMMENT 'PK autoincremental',
  `app_id` bigint(20) NOT NULL COMMENT 'FK a oidc_app.id',
  `name` varchar(100) NOT NULL COMMENT 'Nombre del rol (único por app)',
  PRIMARY KEY (`id`),
  UNIQUE KEY `ux_role_app` (`app_id`,`name`),
  CONSTRAINT `oidc_role_ibfk_1` FOREIGN KEY (`app_id`) REFERENCES `oidc_app` (`id`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_role_permission` (
  `role_id` bigint(20) NOT NULL COMMENT 'FK a oidc_role.id',
  `endpoint_policy_id` bigint(20) NOT NULL COMMENT 'FK a oidc_endpoint_policy.id',
  PRIMARY KEY (`role_id`,`endpoint_policy_id`),
  KEY `oidc_role_permission_ibfk_2` (`endpoint_policy_id`),
  CONSTRAINT `oidc_role_permission_ibfk_1` FOREIGN KEY (`role_id`) REFERENCES `oidc_role` (`id`) ON UPDATE CASCADE,
  CONSTRAINT `oidc_role_permission_ibfk_2` FOREIGN KEY (`endpoint_policy_id`) REFERENCES `oidc_endpoint_policy` (`id`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_security_policy` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT COMMENT 'PK autoincremental',
  `app_id` bigint(20) NOT NULL COMMENT 'FK a oidc_app.id si level=APP',
  `max_pwd_attempts` int(11) NOT NULL DEFAULT 5 COMMENT 'Intentos máx de password',
  `max_mfa_attempts` int(11) NOT NULL DEFAULT 5 COMMENT 'Intentos máx de MFA',
  `pwd_history_size` int(11) NOT NULL DEFAULT 5 COMMENT 'Histórico de passwords a recordar',
  `pwd_max_age_days` int(11) NOT NULL DEFAULT 180 COMMENT 'Caducidad de password (días)',
  `lock_pwd_minutes` int(11) NOT NULL DEFAULT 15 COMMENT 'Bloqueo por password (minutos)',
  `lock_mfa_minutes` int(11) NOT NULL DEFAULT 15 COMMENT 'Bloqueo por MFA (minutos)',
  `contact_email` varchar(255) DEFAULT NULL COMMENT 'Email de contacto/soporte',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Creación',
  `updated_at` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp() COMMENT 'Última actualización',
  PRIMARY KEY (`id`),
  KEY `fk_policy_app` (`app_id`),
  CONSTRAINT `fk_policy_app` FOREIGN KEY (`app_id`) REFERENCES `oidc_app` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_op_session` (
  `security_epoch` bigint NOT NULL DEFAULT 0,
  `id` varchar(36) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `version` bigint NOT NULL DEFAULT 0,
  `revoked_at` datetime(6) DEFAULT NULL,
  `revocation_reason` varchar(64) DEFAULT NULL,
  `user_id` varchar(64) NOT NULL,
  `authenticated_at` datetime(6) NOT NULL,
  `factor_transaction_id` varchar(36) DEFAULT NULL,
  `factor_method` varchar(64) DEFAULT NULL,
  `factor_verified_at` datetime(6) DEFAULT NULL,
  `factor_credential_id` varchar(36) DEFAULT NULL,
  `factor_uv` tinyint(1) DEFAULT NULL,
  `factor_policy` varchar(64) DEFAULT NULL,
  `authentication_methods` varchar(128) NOT NULL,
  `last_seen_at` datetime(6) NOT NULL,
  `expires_at` datetime(6) NOT NULL,
  `absolute_expires_at` datetime(6) NOT NULL,
  `device_label` varchar(64) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `ix_op_session_user_created` (`user_id`, `created_at`, `id`),
  KEY `ix_op_session_expiry` (`expires_at`),
  CONSTRAINT `fk_op_session_user` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_op_client_binding` (
  `id` varchar(36) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `version` bigint NOT NULL DEFAULT 0,
  `revoked_at` datetime(6) DEFAULT NULL,
  `revocation_reason` varchar(64) DEFAULT NULL,
  `op_session_id` varchar(36) NOT NULL,
  `client_id` varchar(100) NOT NULL,
  `last_used_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `ux_op_binding_session_client` (`op_session_id`,`client_id`),
  KEY `ix_op_binding_client` (`client_id`),
  CONSTRAINT `fk_binding_session` FOREIGN KEY (`op_session_id`) REFERENCES `oidc_op_session` (`id`),
  CONSTRAINT `fk_binding_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_authorization_grant` (
  `security_epoch` bigint NOT NULL DEFAULT 0,
  `id` varchar(36) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `version` bigint NOT NULL DEFAULT 0,
  `revoked_at` datetime(6) DEFAULT NULL,
  `revocation_reason` varchar(64) DEFAULT NULL,
  `user_id` varchar(64) NOT NULL,
  `client_id` varchar(100) NOT NULL,
  `binding_id` varchar(36) DEFAULT NULL,
  `scopes` varchar(512) NOT NULL,
  `audience` varchar(255) DEFAULT NULL,
  `authenticated_at` datetime(6) DEFAULT NULL,
  `factor_transaction_id` varchar(36) DEFAULT NULL,
  `factor_method` varchar(64) DEFAULT NULL,
  `factor_verified_at` datetime(6) DEFAULT NULL,
  `factor_credential_id` varchar(36) DEFAULT NULL,
  `factor_uv` tinyint(1) DEFAULT NULL,
  `factor_policy` varchar(64) DEFAULT NULL,
  `authentication_methods` varchar(128) DEFAULT NULL,
  `expires_at` datetime(6) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `ix_grant_user_client` (`user_id`,`client_id`),
  KEY `ix_grant_binding` (`binding_id`),
  KEY `ix_grant_expiry` (`expires_at`),
  CONSTRAINT `fk_authorization_grant_user` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`),
  CONSTRAINT `fk_authorization_grant_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`),
  CONSTRAINT `fk_authorization_grant_binding` FOREIGN KEY (`binding_id`) REFERENCES `oidc_op_client_binding` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_token_family` (
  `id` varchar(36) NOT NULL,
  `created_at` datetime(6) NOT NULL,
  `version` bigint NOT NULL DEFAULT 0,
  `revoked_at` datetime(6) DEFAULT NULL,
  `revocation_reason` varchar(64) DEFAULT NULL,
  `grant_id` varchar(36) NOT NULL,
  `last_used_at` datetime(6) NOT NULL,
  `refresh_expires_at` datetime(6) DEFAULT NULL,
  `expires_at` datetime(6) NOT NULL,
  `reuse_detected` tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY (`id`),
  UNIQUE KEY `ux_family_grant` (`grant_id`),
  KEY `ix_family_expiry` (`expires_at`),
  CONSTRAINT `fk_family_grant` FOREIGN KEY (`grant_id`) REFERENCES `oidc_authorization_grant` (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_token` (
  `family_id` varchar(36) NOT NULL,
  `access_token_format` varchar(16) DEFAULT NULL,
  `id` varchar(255) NOT NULL COMMENT 'UUID del token (registro)',
  `access_token` varchar(512) NOT NULL COMMENT 'Access token opaco',
  `id_token` mediumtext DEFAULT NULL COMMENT 'ID token (JWT firmado)',
  `refresh_token` varchar(512) DEFAULT NULL COMMENT 'Refresh token opaco',
  `refresh_expires_at` datetime(6) DEFAULT NULL COMMENT 'Expiración del refresh token',
  `parent_refresh_id` varchar(255) DEFAULT NULL COMMENT 'Refresh padre (rotación)',
  `replaced_by_refresh_id` varchar(255) DEFAULT NULL COMMENT 'Refresh hijo que lo reemplaza',
  `reuse_detected` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Detección de reuse de refresh',
  `client_id` varchar(100) NOT NULL COMMENT 'FK a oidc_client.client_id',
  `user_id` varchar(64) NOT NULL COMMENT 'FK a oidc_user.user_id',
  `scopes` varchar(512) NOT NULL COMMENT 'Scopes otorgados (espacio-separado)',
  `audience` varchar(255) DEFAULT NULL COMMENT 'Audience del access token/JWT',
  `token_type` varchar(20) NOT NULL COMMENT 'Tipo de token (Bearer)',
  `expires_at` datetime(6) NOT NULL COMMENT 'Expiración del access token',
  `revoked` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Token revocado',
  `created_at` datetime(6) NOT NULL COMMENT 'Creación del token',
  PRIMARY KEY (`id`),
  UNIQUE KEY `ux_token_access` (`access_token`),
  UNIQUE KEY `ux_token_refresh` (`refresh_token`),
  KEY `ix_token_client` (`client_id`),
  KEY `ix_token_user` (`user_id`),
  KEY `ix_token_expires` (`expires_at`),
  KEY `ix_token_family` (`family_id`),
  CONSTRAINT `fk_token_family` FOREIGN KEY (`family_id`) REFERENCES `oidc_token_family` (`id`),
  CONSTRAINT `fk_token_client` FOREIGN KEY (`client_id`) REFERENCES `oidc_client` (`client_id`),
  CONSTRAINT `fk_token_user` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_user` (
  `password_recovery_requested_at` datetime(6) DEFAULT NULL,
  `password_recovery_window_started_at` datetime(6) DEFAULT NULL,
  `password_recovery_request_count` int NOT NULL DEFAULT 0,
  `factor_recovery_issued_at` datetime(6) DEFAULT NULL,
  `factor_recovery_failures` int NOT NULL DEFAULT 0,
  `factor_recovery_locked_until` datetime(6) DEFAULT NULL,
  `email_version` bigint NOT NULL DEFAULT 0,
  `verified_email_version` bigint DEFAULT NULL,
  `email_verified_at` datetime(6) DEFAULT NULL,
  `email_verification_requested_at` datetime(6) DEFAULT NULL,
  `email_verification_window_started_at` datetime(6) DEFAULT NULL,
  `email_verification_request_count` int NOT NULL DEFAULT 0,
  `security_epoch` bigint NOT NULL DEFAULT 0,
  `security_epoch_changed_at` datetime(6) DEFAULT NULL,
  `user_id` varchar(64) NOT NULL COMMENT 'UUID/ID del usuario',
  `username` varchar(255) NOT NULL COMMENT 'Login del usuario',
  `password_hash` varchar(255) NOT NULL COMMENT 'Hash de contraseña',
  `email` varchar(255) DEFAULT NULL COMMENT 'Email del usuario',
  `enabled` tinyint(1) NOT NULL DEFAULT 1 COMMENT '1=activo, 0=bloqueado',
  `passkey_handle` varchar(43) DEFAULT NULL,
  `passkey_requested_at` datetime(6) DEFAULT NULL,
  `email_factor_enrolled` tinyint(1) NOT NULL DEFAULT 0,
  `require_mfa` tinyint(1) NOT NULL DEFAULT 0 COMMENT 'Requiere MFA',
  `mfa_method` varchar(20) DEFAULT NULL COMMENT 'Método MFA (EMAIL_CODE, COORDINATE_CARD, etc.)',
  `password_changed_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `created_at` datetime(6) NOT NULL DEFAULT current_timestamp(6),
  `updated_at` datetime(6) NOT NULL DEFAULT current_timestamp(6) ON UPDATE current_timestamp(6),
  PRIMARY KEY (`user_id`),
  UNIQUE KEY `ux_user_username` (`username`),
  UNIQUE KEY `ux_user_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `oidc_user_app_state` (
  `user_id` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `app_id` bigint(20) NOT NULL,
  `last_success_at` timestamp NULL DEFAULT NULL,
  `pwd_attempts` int(11) NOT NULL DEFAULT 0,
  `mfa_attempts` int(11) NOT NULL DEFAULT 0,
  `lock_pwd_until` timestamp NULL DEFAULT NULL,
  `lock_mfa_until` timestamp NULL DEFAULT NULL,
  PRIMARY KEY (`user_id`,`app_id`),
  KEY `oidc_user_app_state_ibfk_2` (`app_id`),
  CONSTRAINT `oidc_user_app_state_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`) ON UPDATE CASCADE,
  CONSTRAINT `oidc_user_app_state_ibfk_2` FOREIGN KEY (`app_id`) REFERENCES `oidc_app` (`id`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

CREATE TABLE IF NOT EXISTS `oidc_user_role` (
  `user_id` varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
  `role_id` bigint(20) NOT NULL,
  PRIMARY KEY (`user_id`,`role_id`),
  KEY `oidc_user_role_ibfk_2` (`role_id`),
  CONSTRAINT `oidc_user_role_ibfk_1` FOREIGN KEY (`user_id`) REFERENCES `oidc_user` (`user_id`) ON UPDATE CASCADE,
  CONSTRAINT `oidc_user_role_ibfk_2` FOREIGN KEY (`role_id`) REFERENCES `oidc_role` (`id`) ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

SET FOREIGN_KEY_CHECKS=1;
CREATE TABLE IF NOT EXISTS identity_outbox (
  id varchar(36) NOT NULL,
  event_key varchar(160) NOT NULL,
  event_type varchar(64) NOT NULL,
  payload longtext NOT NULL,
  erase_on_completion bit NOT NULL DEFAULT 0,
  status varchar(16) NOT NULL,
  attempts int NOT NULL,
  created_at datetime(6) NOT NULL,
  available_at datetime(6) NOT NULL,
  lease_until datetime(6) DEFAULT NULL,
  lease_token varchar(36) DEFAULT NULL,
  completed_at datetime(6) DEFAULT NULL,
  last_error varchar(64) DEFAULT NULL,
  PRIMARY KEY(id),
  UNIQUE KEY ux_outbox_event_key (event_key),
  KEY ix_outbox_due (status, available_at, lease_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- Apply with a database administrator before starting the audited server.
CREATE TABLE IF NOT EXISTS identity_notification (
  email_version bigint DEFAULT NULL,
  id varchar(64) NOT NULL,
  purpose varchar(32) NOT NULL,
  user_id varchar(64) NOT NULL,
  client_id varchar(255) DEFAULT NULL,
  recipient_digest varchar(64) NOT NULL,
  credential_digest varchar(64) DEFAULT NULL,
  security_epoch bigint NOT NULL,
  expires_at datetime(6) NOT NULL,
  consumed_at datetime(6) DEFAULT NULL,
  cancelled_at datetime(6) DEFAULT NULL,
  attempts int NOT NULL,
  PRIMARY KEY(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Contains no application secrets or user data. Safe to run more than once.
CREATE TABLE IF NOT EXISTS oidc_operational_lock (
    name varchar(50) NOT NULL,
    PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
INSERT IGNORE INTO oidc_operational_lock (name) VALUES ('signing_keys');

CREATE TABLE IF NOT EXISTS oidc_factor_recovery_code (
 id varchar(36) NOT NULL PRIMARY KEY,
 user_id varchar(64) NOT NULL,
 batch_id varchar(36) NOT NULL,
 digest varchar(64) NOT NULL,
 expires_at datetime(6) NOT NULL,
 consumed_at datetime(6) DEFAULT NULL,
 KEY idx_factor_recovery_user (user_id),
 CONSTRAINT fk_factor_recovery_user FOREIGN KEY (user_id) REFERENCES oidc_user(user_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS oidc_factor_recovery_approval (
 user_id varchar(64) NOT NULL PRIMARY KEY,
 request_id varchar(36) NOT NULL,
 requester_id varchar(64) NOT NULL,
 requester_epoch bigint NOT NULL,
 target_epoch bigint NOT NULL,
 evidence_reference varchar(120) NOT NULL,
 replacement_email varchar(255) DEFAULT NULL,
 expires_at datetime(6) NOT NULL,
 consumed_at datetime(6) DEFAULT NULL,
 CONSTRAINT fk_factor_approval_user FOREIGN KEY (user_id) REFERENCES oidc_user(user_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS oidc_passkey (
 id varchar(36) NOT NULL PRIMARY KEY, created_at datetime(6) NOT NULL, version bigint NOT NULL DEFAULT 0,
 revoked_at datetime(6) DEFAULT NULL, revocation_reason varchar(64) DEFAULT NULL,
 user_id varchar(64) NOT NULL, rp_id varchar(253) NOT NULL, credential_hash varchar(64) NOT NULL,
 credential_id varchar(1366) NOT NULL, user_handle varchar(43) NOT NULL, public_key_data varbinary(4096) NOT NULL,
 sign_count bigint NOT NULL, uv_initialized tinyint(1) NOT NULL, backup_eligible tinyint(1) NOT NULL, backup_state tinyint(1) NOT NULL,
 transports varchar(256) NOT NULL, label varchar(64) NOT NULL, last_used_at datetime(6) DEFAULT NULL,
 UNIQUE KEY ux_passkey_hash(credential_hash), KEY ix_passkey_user(user_id),
 CONSTRAINT fk_passkey_user FOREIGN KEY(user_id) REFERENCES oidc_user(user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS oidc_passkey_challenge (
 id varchar(36) NOT NULL PRIMARY KEY, user_id varchar(64) NOT NULL, op_session_id varchar(36) NOT NULL,
 browser_hash varchar(64) NOT NULL, transaction_id varchar(36) NOT NULL, purpose varchar(16) NOT NULL,
 challenge varchar(43) NOT NULL, security_epoch bigint NOT NULL, primary_millis bigint NOT NULL,
 policy varchar(64) NOT NULL, expires_at datetime(6) NOT NULL, attempts int NOT NULL DEFAULT 0,
 consumed_at datetime(6) DEFAULT NULL, label varchar(64) DEFAULT NULL, enforce tinyint(1) NOT NULL DEFAULT 0, recovery tinyint(1) NOT NULL DEFAULT 0,
 KEY ix_passkey_challenge_user(user_id,expires_at),
 CONSTRAINT fk_passkey_challenge_user FOREIGN KEY(user_id) REFERENCES oidc_user(user_id),
 CONSTRAINT fk_passkey_challenge_op FOREIGN KEY(op_session_id) REFERENCES oidc_op_session(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
