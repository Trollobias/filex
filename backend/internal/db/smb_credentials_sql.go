package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/brf-tech/filex/backend/internal/model"
)

// UserSMBCredentialSQL implements the user_smb_credentials half of Store
// (migration 00152), written once for SQLite, MySQL, and Postgres.
// Timestamps are stored as Unix seconds.
type UserSMBCredentialSQL struct {
	Pool         *sql.DB
	Placeholders func(q string) string
}

func (p *UserSMBCredentialSQL) q(query string) string { return rebind(p.Placeholders, query) }

const smbCredSelect = `SELECT user_id, smb_username, encrypted_dek, dek_key_id, ciphertext, nonce,
        fallback_to_login, credential_generation, last_verified_at, updated_at
   FROM user_smb_credentials`

func scanUserSMBCredential(row interface{ Scan(dst ...any) error }) (*model.UserSMBCredential, error) {
	c := &model.UserSMBCredential{}
	var updated int64
	var verified sql.NullInt64
	if err := row.Scan(
		&c.UserID,
		&c.SMBUsername,
		&c.EncryptedDEK,
		&c.DEKKeyID,
		&c.Ciphertext,
		&c.Nonce,
		&c.FallbackToLogin,
		&c.CredentialGeneration,
		&verified,
		&updated,
	); err != nil {
		return nil, err
	}
	c.UpdatedAt = time.Unix(updated, 0).UTC()
	if verified.Valid {
		t := time.Unix(verified.Int64, 0).UTC()
		c.LastVerifiedAt = &t
	}
	return c, nil
}

// GetUserSMBCredential returns the user's SMB vault record, or sql.ErrNoRows.
func (p *UserSMBCredentialSQL) GetUserSMBCredential(ctx context.Context, userID int64) (*model.UserSMBCredential, error) {
	return scanUserSMBCredential(
		Conn(ctx, p.Pool).QueryRowContext(ctx, p.q(smbCredSelect+` WHERE user_id=?`), userID),
	)
}

// UpsertUserSMBCredential inserts a new vault record (generation 1) or updates
// an existing one (incrementing credential_generation so old SMB pool sessions
// are invalidated immediately). Uses dialect-portable UPDATE-then-INSERT.
func (p *UserSMBCredentialSQL) UpsertUserSMBCredential(ctx context.Context, in *model.UserSMBCredential) (*model.UserSMBCredential, error) {
	if in == nil || in.UserID <= 0 {
		return nil, errors.New("smb credentials: invalid user_id")
	}
	if in.EncryptedDEK == "" || in.DEKKeyID == "" || in.Ciphertext == "" || in.Nonce == "" {
		return nil, errors.New("smb credentials: incomplete envelope")
	}
	now := time.Now().UTC().Unix()
	conn := Conn(ctx, p.Pool)
	res, err := conn.ExecContext(ctx, p.q(`UPDATE user_smb_credentials
		SET smb_username=?, encrypted_dek=?, dek_key_id=?, ciphertext=?, nonce=?,
		    fallback_to_login=?, credential_generation=credential_generation+1, updated_at=?
		WHERE user_id=?`),
		in.SMBUsername, in.EncryptedDEK, in.DEKKeyID, in.Ciphertext, in.Nonce,
		in.FallbackToLogin, now, in.UserID,
	)
	if err != nil {
		return nil, fmt.Errorf("update user_smb_credentials: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		if _, err := conn.ExecContext(ctx, p.q(`INSERT INTO user_smb_credentials
			(user_id, smb_username, encrypted_dek, dek_key_id, ciphertext, nonce,
			 fallback_to_login, credential_generation, last_verified_at, updated_at)
			VALUES (?,?,?,?,?,?,?,1,NULL,?)`),
			in.UserID, in.SMBUsername, in.EncryptedDEK, in.DEKKeyID, in.Ciphertext, in.Nonce,
			in.FallbackToLogin, now,
		); err != nil {
			// Handle rare concurrent insert race by retrying the update once.
			if _, uerr := conn.ExecContext(ctx, p.q(`UPDATE user_smb_credentials
				SET smb_username=?, encrypted_dek=?, dek_key_id=?, ciphertext=?, nonce=?,
				    fallback_to_login=?, credential_generation=credential_generation+1, updated_at=?
				WHERE user_id=?`),
				in.SMBUsername, in.EncryptedDEK, in.DEKKeyID, in.Ciphertext, in.Nonce,
				in.FallbackToLogin, now, in.UserID,
			); uerr != nil {
				return nil, fmt.Errorf("insert user_smb_credentials: %w", err)
			}
		}
	}
	return p.GetUserSMBCredential(ctx, in.UserID)
}

// DeleteUserSMBCredential removes a user's stored SMB vault credential.
func (p *UserSMBCredentialSQL) DeleteUserSMBCredential(ctx context.Context, userID int64) error {
	_, err := Conn(ctx, p.Pool).ExecContext(ctx, p.q(`DELETE FROM user_smb_credentials WHERE user_id=?`), userID)
	if err != nil {
		return fmt.Errorf("delete user_smb_credentials: %w", err)
	}
	return nil
}

// TouchUserSMBCredentialVerified records when a vault credential last passed SMB auth.
func (p *UserSMBCredentialSQL) TouchUserSMBCredentialVerified(ctx context.Context, userID int64, at time.Time) error {
	_, err := Conn(ctx, p.Pool).ExecContext(ctx, p.q(`UPDATE user_smb_credentials SET last_verified_at=? WHERE user_id=?`),
		at.UTC().Unix(), userID)
	if err != nil {
		return fmt.Errorf("touch user_smb_credentials: %w", err)
	}
	return nil
}

// CountUserSMBCredentials counts stored per-user SMB vault records.
func (p *UserSMBCredentialSQL) CountUserSMBCredentials(ctx context.Context) (int64, error) {
	var n int64
	if err := Conn(ctx, p.Pool).QueryRowContext(ctx, `SELECT COUNT(*) FROM user_smb_credentials`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count user_smb_credentials: %w", err)
	}
	return n, nil
}
