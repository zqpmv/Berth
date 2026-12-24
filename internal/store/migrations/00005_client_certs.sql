-- +goose Up
-- Client certificates issued by the panel for mTLS. Only the certificate is
-- kept: the private key is handed out once and never stored. The list lives
-- outside the versioned model, so a rollback never brings a revoked
-- certificate back.
CREATE TABLE client_certs (
  id         BIGINT AUTO_INCREMENT PRIMARY KEY,
  name       VARCHAR(64)  NOT NULL,
  serial     VARCHAR(64)  NOT NULL UNIQUE,   -- hex
  cert_pem   TEXT         NOT NULL,
  not_before DATETIME(3)  NOT NULL,
  not_after  DATETIME(3)  NOT NULL,
  created_by VARCHAR(64)  NOT NULL DEFAULT '',
  created_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  revoked_at DATETIME(3)  NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- +goose Down
DROP TABLE client_certs;
