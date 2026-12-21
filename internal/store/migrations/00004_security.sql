-- +goose Up
-- Stage 6: account state, TOTP, OIDC links and API tokens.
ALTER TABLE users
  ADD COLUMN disabled       BOOLEAN      NOT NULL DEFAULT FALSE AFTER role,
  ADD COLUMN totp_enabled   BOOLEAN      NOT NULL DEFAULT FALSE AFTER totp_secret,
  ADD COLUMN recovery_codes TEXT         NULL AFTER totp_enabled,      -- JSON array of sha256 hashes
  ADD COLUMN oidc_issuer    VARCHAR(255) NOT NULL DEFAULT '' AFTER recovery_codes,
  ADD COLUMN oidc_subject   VARCHAR(255) NOT NULL DEFAULT '' AFTER oidc_issuer,
  ADD COLUMN last_login     DATETIME(3)  NULL AFTER oidc_subject;
-- totp_secret holds the AES-GCM sealed secret (PANEL_SECRET_KEY_FILE).
CREATE INDEX idx_users_oidc ON users (oidc_issuer, oidc_subject);

CREATE TABLE api_tokens (
  id           BIGINT AUTO_INCREMENT PRIMARY KEY,
  user_id      BIGINT       NOT NULL,
  name         VARCHAR(64)  NOT NULL,
  token_hash   CHAR(64)     NOT NULL UNIQUE,  -- sha256 of the token; the token is shown once
  prefix       VARCHAR(16)  NOT NULL,         -- first characters, to recognise it in the list
  role         ENUM('admin','editor','viewer') NOT NULL DEFAULT 'viewer',
  created_at   DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_used_at DATETIME(3)  NULL,
  expires_at   DATETIME(3)  NULL,
  INDEX idx_tokens_user (user_id),
  CONSTRAINT fk_tokens_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- +goose Down
DROP TABLE api_tokens;
DROP INDEX idx_users_oidc ON users;
ALTER TABLE users DROP COLUMN disabled, DROP COLUMN totp_enabled, DROP COLUMN recovery_codes,
  DROP COLUMN oidc_issuer, DROP COLUMN oidc_subject, DROP COLUMN last_login;
