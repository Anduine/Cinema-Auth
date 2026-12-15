package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"auth-service/internal/domain"

	"github.com/google/uuid"
)

func (r *postgresAuthRepo) GetSessionByTokenHash(ctx context.Context, hash string) (*domain.Session, error) {
	query := `
		SELECT id, user_id, family_id, token_hash, user_agent, client_ip, expires_at, created_at
		FROM auth.sessions
		WHERE token_hash = $1
	`

	session := &domain.Session{}
	err := r.db.QueryRowContext(ctx, query, hash).Scan(
		&session.ID, &session.UserID, &session.FamilyID, &session.TokenHash,
		&session.UserAgent, &session.ClientIP,
		&session.ExpiresAt, &session.CreatedAt,
	)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrSessionNotFound
		}
		return nil, err
	}

	return session, nil
}

// GetActiveSessions: паралельні оновлення можуть лишити в ланцюжку кілька чинних токенів, тому береться найновіший.
// Приведення created_at до timestamptz враховує часовий пояс БД, у якому його записав DEFAULT.
func (r *postgresAuthRepo) GetActiveSessions(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID) ([]domain.ActiveSession, error) {
	query := `
		SELECT family_id, user_agent, client_ip, last_active_at, is_current
		FROM (
			SELECT DISTINCT ON (family_id)
				family_id, user_agent, client_ip,
				created_at::timestamptz AS last_active_at,
				family_id IS NOT DISTINCT FROM (SELECT family_id FROM auth.sessions WHERE id = $2) AS is_current
			FROM auth.sessions
			WHERE user_id = $1 AND rotated_at IS NULL AND expires_at > $3
			ORDER BY family_id, created_at DESC, id DESC
		) AS active
		ORDER BY is_current DESC, last_active_at DESC, family_id DESC
	`

	rows, err := r.db.QueryContext(ctx, query, userID, currentSessionID, time.Now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sessions := []domain.ActiveSession{}
	for rows.Next() {
		var session domain.ActiveSession
		if err := rows.Scan(
			&session.ID, &session.UserAgent, &session.ClientIP,
			&session.LastActiveAt, &session.IsCurrent,
		); err != nil {
			return nil, err
		}
		sessions = append(sessions, session)
	}

	return sessions, rows.Err()
}

func (r *postgresAuthRepo) CreateSession(ctx context.Context, session *domain.Session) error {
	query := `
		INSERT INTO auth.sessions (id, user_id, family_id, token_hash, user_agent, client_ip, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`

	_, err := r.db.ExecContext(
		ctx, query,
		session.ID, session.UserID, session.FamilyID, session.TokenHash,
		session.UserAgent, session.ClientIP, session.ExpiresAt,
	)

	return err
}

// MarkSessionRotated атомарний: за паралельних запитів rotated_at встановлює лише перший.
func (r *postgresAuthRepo) MarkSessionRotated(ctx context.Context, sessionID uuid.UUID, gracePeriod time.Duration) (bool, error) {
	query := `
		UPDATE auth.sessions
		SET rotated_at = COALESCE(rotated_at, now())
		WHERE id = $1
		RETURNING rotated_at >= now() - make_interval(secs => $2)
	`

	var withinGrace bool
	err := r.db.QueryRowContext(ctx, query, sessionID, gracePeriod.Seconds()).Scan(&withinGrace)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, domain.ErrSessionNotFound
		}
		return false, err
	}

	return withinGrace, nil
}

func (r *postgresAuthRepo) DeleteSessionFamily(ctx context.Context, sessionID uuid.UUID) error {
	query := `
		DELETE FROM auth.sessions
		WHERE family_id = (SELECT family_id FROM auth.sessions WHERE id = $1)
	`

	_, err := r.db.ExecContext(ctx, query, sessionID)
	return err
}

func (r *postgresAuthRepo) DeleteUserSessionFamily(ctx context.Context, userID uuid.UUID, familyID uuid.UUID) error {
	query := `DELETE FROM auth.sessions WHERE user_id = $1 AND family_id = $2`

	_, err := r.db.ExecContext(ctx, query, userID, familyID)
	return err
}

// DeleteOtherSessionFamilies порівнює саме family_id: сесія з access токена могла вже пройти ротацію.
// IS DISTINCT FROM: якщо поточної сесії вже немає, видаляються всі.
func (r *postgresAuthRepo) DeleteOtherSessionFamilies(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID) error {
	query := `
		DELETE FROM auth.sessions
		WHERE user_id = $1
			AND family_id IS DISTINCT FROM (SELECT family_id FROM auth.sessions WHERE id = $2)
	`

	_, err := r.db.ExecContext(ctx, query, userID, currentSessionID)
	return err
}

func (r *postgresAuthRepo) DeleteStaleSessions(ctx context.Context, userID uuid.UUID, rotatedRetention time.Duration) error {
	query := `
		DELETE FROM auth.sessions
		WHERE user_id = $1
			AND (expires_at < $2 OR rotated_at < now() - make_interval(secs => $3))
	`

	_, err := r.db.ExecContext(ctx, query, userID, time.Now(), rotatedRetention.Seconds())
	return err
}
