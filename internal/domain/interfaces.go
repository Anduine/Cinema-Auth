package domain

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
)

type IAuthRepository interface {
	ExistsByEmail(ctx context.Context, email string) (bool, error)

	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (*User, error)
	CreateUser(ctx context.Context, user *User) error
	DeleteUser(ctx context.Context, id uuid.UUID) error

	GetSessionByTokenHash(ctx context.Context, hash string) (*Session, error)
	CreateSession(ctx context.Context, session *Session) error
	DeleteSession(ctx context.Context, sessionID uuid.UUID) error
	DeleteAllExceptSessions(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID) error
}

type VerificationStore interface {
	SetCooldown(ctx context.Context, email string, ttl time.Duration) (bool, error)
	SaveCode(ctx context.Context, email, code string, ttl time.Duration) error
	VerifyAndConsumeCode(ctx context.Context, email, code string) error
	SaveRegistrationToken(ctx context.Context, token, email string, ttl time.Duration) error
	ConsumeRegistrationToken(ctx context.Context, token string) (string, error)
}

// http client for interaction service
type InteractionClient interface {
	CreateProfile(ctx context.Context, req CreateProfileRequest) error
}

type IAuthService interface {
	Register(ctx context.Context, input RegisterInput, userAgent, clientIP string) (*User, *TokenPair, error)
	Login(ctx context.Context, input LoginInput, userAgent, clientIP string) (*User, *TokenPair, error)
	RefreshTokens(ctx context.Context, refreshToken string, userAgent, clientIP string) (*TokenPair, error)
	Logout(ctx context.Context, refreshToken string) error
	GetProfile(ctx context.Context, userID uuid.UUID) (*User, error)
	RevokeOtherSessions(ctx context.Context, userID, currentSessionID uuid.UUID) error
}

type IAuthHandler interface {
	Register(w http.ResponseWriter, r *http.Request)
	Login(w http.ResponseWriter, r *http.Request)
	Logout(w http.ResponseWriter, r *http.Request)
	GetMe(w http.ResponseWriter, r *http.Request)
	Refresh(w http.ResponseWriter, r *http.Request)
	RevokeAllSessions(w http.ResponseWriter, r *http.Request)
}
