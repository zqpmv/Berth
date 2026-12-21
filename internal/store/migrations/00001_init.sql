-- +goose Up
CREATE TABLE users (
  id            BIGINT AUTO_INCREMENT PRIMARY KEY,
  username      VARCHAR(64)  NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role          ENUM('admin','editor','viewer') NOT NULL DEFAULT 'viewer',
  totp_secret   VARBINARY(512) NULL,
  created_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE sessions (
  id          CHAR(64) PRIMARY KEY,          -- sha256(token), the token itself is never stored
  user_id     BIGINT NOT NULL,
  csrf_token  CHAR(64) NOT NULL,
  ip          VARCHAR(64) NOT NULL DEFAULT '',
  user_agent  VARCHAR(255) NOT NULL DEFAULT '',
  created_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  expires_at  DATETIME(3) NOT NULL,
  INDEX idx_sessions_user (user_id),
  CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE settings (
  k VARCHAR(64) PRIMARY KEY,
  v LONGTEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE base_domains (
  id          BIGINT AUTO_INCREMENT PRIMARY KEY,
  domain      VARCHAR(253) NOT NULL UNIQUE,
  default_tls VARCHAR(32) NOT NULL DEFAULT '',
  is_default  BOOLEAN NOT NULL DEFAULT FALSE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE sites (
  id              CHAR(36) PRIMARY KEY,
  name            VARCHAR(128) NOT NULL,
  enabled         BOOLEAN NOT NULL DEFAULT TRUE,
  tls_mode        VARCHAR(32) NOT NULL DEFAULT '',
  lan_only        BOOLEAN NOT NULL DEFAULT FALSE,
  maintenance     BOOLEAN NOT NULL DEFAULT FALSE,
  container_name  VARCHAR(255) NOT NULL DEFAULT '',
  from_labels     BOOLEAN NOT NULL DEFAULT FALSE,
  upstreams       LONGTEXT NOT NULL,           -- JSON array of model.Upstream
  created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  INDEX idx_sites_container (container_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- One row per host: the UNIQUE key is the conflict check across sites.
CREATE TABLE site_hosts (
  host    VARCHAR(253) PRIMARY KEY,
  site_id CHAR(36) NOT NULL,
  pos     INT NOT NULL DEFAULT 0,
  INDEX idx_site_hosts_site (site_id),
  CONSTRAINT fk_site_hosts_site FOREIGN KEY (site_id) REFERENCES sites(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE config_versions (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  user_id    BIGINT NULL,
  username   VARCHAR(64) NOT NULL DEFAULT '',
  comment    VARCHAR(512) NOT NULL DEFAULT '',
  config     LONGTEXT NOT NULL,             -- generated Caddy JSON
  model      LONGTEXT NOT NULL,             -- snapshot of sites+settings for rollback
  sha256     CHAR(64) NOT NULL,
  status     ENUM('applied','failed') NOT NULL,
  error      TEXT NULL,
  INDEX idx_versions_status (status, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE audit_log (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  ts         DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  user_id    BIGINT NULL,
  username   VARCHAR(64) NOT NULL DEFAULT '',
  ip         VARCHAR(64) NOT NULL DEFAULT '',
  action     VARCHAR(64) NOT NULL,
  target     VARCHAR(255) NOT NULL DEFAULT '',
  details    TEXT NULL,
  version_id BIGINT NULL,
  INDEX idx_audit_ts (ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- +goose Down
DROP TABLE audit_log;
DROP TABLE config_versions;
DROP TABLE site_hosts;
DROP TABLE sites;
DROP TABLE base_domains;
DROP TABLE settings;
DROP TABLE sessions;
DROP TABLE users;
