-- +goose Up
-- Envelope-encrypted per-user SMB credential vault (ADR-001).
-- Each row stores a per-record 32-byte DEK wrapped under a kid-tagged KEK
-- from FILEX_SECRET_KEYS / FILEX_SECRET_KEY. Never stores plaintext passwords.
CREATE TABLE IF NOT EXISTS user_smb_credentials (
    user_id               BIGINT NOT NULL PRIMARY KEY,
    smb_username          VARCHAR(255) NOT NULL DEFAULT '',
    encrypted_dek         TEXT NOT NULL,
    dek_key_id            VARCHAR(64) NOT NULL,
    ciphertext            TEXT NOT NULL,
    nonce                 TEXT NOT NULL,
    fallback_to_login     BOOLEAN NOT NULL DEFAULT TRUE,
    credential_generation BIGINT NOT NULL DEFAULT 1,
    last_verified_at      BIGINT NULL,
    updated_at            BIGINT NOT NULL,
    CONSTRAINT fk_user_smb_credentials_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- +goose Down
DROP TABLE IF EXISTS user_smb_credentials;
