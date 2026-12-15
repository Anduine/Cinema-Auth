package repository

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"auth-service/internal/domain"

	"github.com/google/uuid"
)

type postgresAuthRepo struct {
	db *sql.DB
}

func NewPostgresAuthRepo(db *sql.DB) domain.IAuthRepository {
	return &postgresAuthRepo{db: db}
}

func (r *postgresAuthRepo) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	var exists bool
	query := `SELECT EXISTS(SELECT 1 FROM auth.users WHERE email = $1)`
	err := r.db.QueryRowContext(ctx, query, email).Scan(&exists)
	return exists, err
}

func (r *postgresAuthRepo) GetUserByEmail(ctx context.Context, email string) (*domain.User, error) {
	query := `
		SELECT id, username, email, password_hash, role
		FROM auth.users
		WHERE email = $1
	`

	user := &domain.User{}
	err := r.db.QueryRowContext(ctx, query, email).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash,
		&user.Role,
	)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrUserNotFound
		}
		return nil, err
	}

	return user, nil
}

func (r *postgresAuthRepo) GetUserByID(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	query := `
		SELECT id, username, email, password_hash, role, created_at, updated_at
		FROM auth.users
		WHERE id = $1
	`

	user := &domain.User{}
	err := r.db.QueryRowContext(ctx, query, id).Scan(
		&user.ID, &user.Username, &user.Email, &user.PasswordHash,
		&user.Role, &user.CreatedAt, &user.UpdatedAt,
	)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrUserNotFound
		}
		return nil, err
	}

	return user, nil
}

func (r *postgresAuthRepo) CreateUser(ctx context.Context, user *domain.User) error {
	query := `
		INSERT INTO auth.users (id, username, email, password_hash, role, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (email) DO NOTHING
	`

	now := time.Now().UTC()

	resUser, err := r.db.ExecContext(ctx, query,
		user.ID, user.Username, user.Email,
		user.PasswordHash, user.Role, now, now,
	)
	if err != nil {
		return err
	}

	rowsAffected, _ := resUser.RowsAffected()

	if rowsAffected == 0 {
		return domain.ErrUserAlreadyExist
	}
	return nil
}

func (r *postgresAuthRepo) ChangePassword(ctx context.Context, id uuid.UUID, passwordHash string) error {
	query := `
		UPDATE auth.users
		SET password_hash = $1
		WHERE id = $2
	`

	res, err := r.db.ExecContext(ctx, query, passwordHash, id)
	if err != nil {
		return err
	}

	rows, _ := res.RowsAffected()
	if rows == 0 {
		return domain.ErrUserNotFound
	}

	return nil
}

func (r *postgresAuthRepo) DeleteUser(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM auth.users WHERE id = $1`, id)
	return err
}
