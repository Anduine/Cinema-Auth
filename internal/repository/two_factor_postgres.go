package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"auth-service/internal/domain"

	"github.com/google/uuid"
)

func (r *postgresAuthRepo) GetTwoFactorConfig(ctx context.Context, userID uuid.UUID) (*domain.TwoFactorConfig, error) {
	query := `
		SELECT user_id, is_enabled, method, created_at, updated_at
		FROM auth.user_two_factor_config
		WHERE user_id = $1
	`

	cfg := &domain.TwoFactorConfig{}
	err := r.db.QueryRowContext(ctx, query, userID).Scan(
		&cfg.UserID, &cfg.IsEnabled, &cfg.Method,
		&cfg.CreatedAt, &cfg.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrTwoFactorConfigNotFound
		}
		return nil, err
	}

	return cfg, nil
}

func (r *postgresAuthRepo) UpsertTwoFactorConfig(ctx context.Context, cfg *domain.TwoFactorConfig) error {
	query := `
		INSERT INTO auth.user_two_factor_config (user_id, is_enabled, method, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (user_id) DO UPDATE
		SET is_enabled = EXCLUDED.is_enabled,
		    method = EXCLUDED.method,
		    updated_at = EXCLUDED.updated_at
	`

	now := time.Now().UTC()

	_, err := r.db.ExecContext(ctx, query,
		cfg.UserID, cfg.IsEnabled, cfg.Method, now, now,
	)
	return err
}
