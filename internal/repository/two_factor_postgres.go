package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"auth-service/internal/domain"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	pgUniqueViolation        = "23505"
	telegramChatIDConstraint = "uq_two_factor_telegram_chat"
)

func (r *postgresAuthRepo) GetTwoFactorConfig(ctx context.Context, userID uuid.UUID) (*domain.TwoFactorConfig, error) {
	query := `
		SELECT user_id, is_enabled, method, created_at, updated_at,
			telegram_chat_id, telegram_username, telegram_linked_at
		FROM auth.user_two_factor_config
		WHERE user_id = $1
	`

	cfg := &domain.TwoFactorConfig{}
	err := r.db.QueryRowContext(ctx, query, userID).Scan(
		&cfg.UserID, &cfg.IsEnabled, &cfg.Method,
		&cfg.CreatedAt, &cfg.UpdatedAt,
		&cfg.TelegramChatID, &cfg.TelegramUsername, &cfg.TelegramLinkedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrTwoFactorConfigNotFound
		}
		return nil, err
	}

	return cfg, nil
}

// UpsertTwoFactorConfig записує всі дати в UTC.
func (r *postgresAuthRepo) UpsertTwoFactorConfig(ctx context.Context, cfg *domain.TwoFactorConfig) error {
	query := `
		INSERT INTO auth.user_two_factor_config (
			user_id, is_enabled, method, created_at, updated_at,
			telegram_chat_id, telegram_username, telegram_linked_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (user_id) DO UPDATE
		SET is_enabled = EXCLUDED.is_enabled,
		    method = EXCLUDED.method,
		    updated_at = EXCLUDED.updated_at,
		    telegram_chat_id = EXCLUDED.telegram_chat_id,
		    telegram_username = EXCLUDED.telegram_username,
		    telegram_linked_at = EXCLUDED.telegram_linked_at
		RETURNING created_at, updated_at
	`

	now := time.Now().UTC()

	var linkedAt *time.Time
	if cfg.TelegramLinkedAt != nil {
		utc := cfg.TelegramLinkedAt.UTC()
		linkedAt = &utc
	}

	err := r.db.QueryRowContext(ctx, query,
		cfg.UserID, cfg.IsEnabled, cfg.Method, now, now,
		cfg.TelegramChatID, cfg.TelegramUsername, linkedAt,
	).Scan(&cfg.CreatedAt, &cfg.UpdatedAt)

	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == pgUniqueViolation && pqErr.Constraint == telegramChatIDConstraint {
		return domain.ErrTelegramAlreadyLinked
	}
	return err
}

func (r *postgresAuthRepo) IsTelegramLinkedToOther(ctx context.Context, chatID int64, userID uuid.UUID) (bool, error) {
	query := `
		SELECT EXISTS(
			SELECT 1 FROM auth.user_two_factor_config
			WHERE telegram_chat_id = $1 AND user_id <> $2
		)
	`

	var linked bool
	err := r.db.QueryRowContext(ctx, query, chatID, userID).Scan(&linked)
	return linked, err
}
