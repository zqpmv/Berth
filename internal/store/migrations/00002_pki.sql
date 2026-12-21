-- +goose Up
-- Uploaded PEM files and credentials. Private keys and secrets are encrypted
-- with AES-256-GCM (PANEL_SECRET_KEY_FILE); certificates may be stored plain.
CREATE TABLE blobs (
  id         CHAR(36) PRIMARY KEY,
  kind       ENUM('cert','key','secret') NOT NULL,
  name       VARCHAR(255) NOT NULL DEFAULT '',
  encrypted  BOOLEAN NOT NULL,
  data       LONGBLOB NOT NULL,
  sha256     CHAR(64) NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

ALTER TABLE sites
  ADD COLUMN ca_id             VARCHAR(32) NOT NULL DEFAULT '' AFTER tls_mode,
  ADD COLUMN issuer_id         VARCHAR(32) NOT NULL DEFAULT '' AFTER ca_id,
  ADD COLUMN cert_id           VARCHAR(36) NOT NULL DEFAULT '' AFTER issuer_id,
  ADD COLUMN fallback_internal BOOLEAN NOT NULL DEFAULT FALSE AFTER cert_id;

-- +goose Down
ALTER TABLE sites DROP COLUMN ca_id, DROP COLUMN issuer_id, DROP COLUMN cert_id, DROP COLUMN fallback_internal;
DROP TABLE blobs;
