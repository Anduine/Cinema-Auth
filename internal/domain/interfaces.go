package domain

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
)

type IAuthRepository interface {
	ExistsByEmail(ctx context.Context, email string) (bool, error)
	ChangePassword(ctx context.Context, id uuid.UUID, hashPassword string) error

	GetUserByEmail(ctx context.Context, email string) (*User, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (*User, error)
	CreateUser(ctx context.Context, user *User) error
	DeleteUser(ctx context.Context, id uuid.UUID) error

	GetSessionByTokenHash(ctx context.Context, hash string) (*Session, error)
	// GetActiveSessions повертає по одному запису на ланцюжок сесій, поточний — першим.
	GetActiveSessions(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID) ([]ActiveSession, error)
	CreateSession(ctx context.Context, session *Session) error
	// MarkSessionRotated позначає токен використаним і повертає false, якщо це сталося раніше ніж gracePeriod тому.
	MarkSessionRotated(ctx context.Context, sessionID uuid.UUID, gracePeriod time.Duration) (bool, error)
	DeleteSessionFamily(ctx context.Context, sessionID uuid.UUID) error
	// DeleteUserSessionFamily видаляє ланцюжок за family_id, лише якщо він належить користувачу.
	DeleteUserSessionFamily(ctx context.Context, userID uuid.UUID, familyID uuid.UUID) error
	DeleteOtherSessionFamilies(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID) error
	DeleteStaleSessions(ctx context.Context, userID uuid.UUID, rotatedRetention time.Duration) error

	GetTwoFactorConfig(ctx context.Context, userID uuid.UUID) (*TwoFactorConfig, error)
	// UpsertTwoFactorConfig повертає ErrTelegramAlreadyLinked, якщо цей чат належить іншому користувачу.
	UpsertTwoFactorConfig(ctx context.Context, cfg *TwoFactorConfig) error
	IsTelegramLinkedToOther(ctx context.Context, chatID int64, userID uuid.UUID) (bool, error)
}

type VerificationStore interface {
	SetCooldown(ctx context.Context, email string, ttl time.Duration) (bool, error)
	SaveCode(ctx context.Context, email, code string, ttl time.Duration) error
	VerifyAndConsumeCode(ctx context.Context, email, code string) error
	SaveRegistrationToken(ctx context.Context, token, email string, ttl time.Duration) error
	ConsumeRegistrationToken(ctx context.Context, token string) (string, error)

	// Двофакторна аутентифікація (код при вході) — сесія зв'язана з sessionID
	SetTwoFactorSession(ctx context.Context, sessionID string, userID uuid.UUID, ttl time.Duration) error
	GetTwoFactorSessionUserID(ctx context.Context, sessionID string) (uuid.UUID, error)
	SaveTwoFactorCode(ctx context.Context, sessionID, code string, ttl time.Duration) error
	VerifyAndConsumeTwoFactorCode(ctx context.Context, sessionID string, userID uuid.UUID, code string) error
	DeleteTwoFactorSession(ctx context.Context, sessionID string) error

	// AcquireTwoFactorSend повертає false, якщо код цьому користувачу надсилали менше ніж cooldown тому.
	AcquireTwoFactorSend(ctx context.Context, userID uuid.UUID, cooldown time.Duration) (bool, error)
	ReleaseTwoFactorSend(ctx context.Context, userID uuid.UUID) error

	// Налаштування Двофакторної аутентифікації (підтвердження увімкнення) — зв'язано з userID
	SaveTwoFactorPending(ctx context.Context, userID uuid.UUID, pending TwoFactorPending, code string, ttl time.Duration) error
	// GetTwoFactorPending повертає ErrTwoFactorSetupNotPending, якщо код не очікується.
	GetTwoFactorPending(ctx context.Context, userID uuid.UUID) (*TwoFactorPending, error)
	VerifyTwoFactorPendingCode(ctx context.Context, userID uuid.UUID, code string) error

	// Прив'язка Telegram: зберігається лише хеш одноразового токена з посилання
	SaveTelegramLink(ctx context.Context, userID uuid.UUID, tokenHash string, ttl time.Duration) error
	// ConsumeTelegramLink гасить токен, але HasTelegramLink лишається true до виклику ReleaseTelegramLink.
	ConsumeTelegramLink(ctx context.Context, tokenHash string) (uuid.UUID, error)
	ReleaseTelegramLink(ctx context.Context, userID uuid.UUID) error
	HasTelegramLink(ctx context.Context, userID uuid.UUID) (bool, error)

	// ResetTwoFactorSetup скасовує розпочате увімкнення будь-яким методом.
	ResetTwoFactorSetup(ctx context.Context, userID uuid.UUID) error
}

// http client for interaction service
type InteractionClient interface {
	CreateProfile(ctx context.Context, req CreateProfileRequest) error
}

type IAuthService interface {
	Register(ctx context.Context, input RegisterInput, userAgent, clientIP string) (*User, *TokenPair, error)
	Login(ctx context.Context, input LoginInput, userAgent, clientIP string) (*LoginResult, error)
	VerifyTwoFactor(ctx context.Context, sessionID, code, userAgent, clientIP string) (*User, *TokenPair, error)
	RefreshTokens(ctx context.Context, refreshToken string, userAgent, clientIP string) (*TokenPair, error)
	Logout(ctx context.Context, sessionID uuid.UUID) error
	GetProfile(ctx context.Context, userID uuid.UUID) (*User, error)
	ChangePassword(ctx context.Context, userID uuid.UUID, input *ChangePasswordInput) error
	GetActiveSessions(ctx context.Context, userID, currentSessionID uuid.UUID) ([]ActiveSession, error)
	RevokeSession(ctx context.Context, userID, familyID uuid.UUID) error
	RevokeOtherSessions(ctx context.Context, userID, currentSessionID uuid.UUID) error

	GetTwoFactorConfig(ctx context.Context, userID uuid.UUID) (*TwoFactorConfig, error)
	UpdateTwoFactorConfig(ctx context.Context, userID uuid.UUID, input UpdateTwoFactorConfigInput) (*TwoFactorConfig, error)
	VerifyTwoFactorSetup(ctx context.Context, userID uuid.UUID, code string) (*TwoFactorConfig, error)
	ResendTwoFactorCode(ctx context.Context, sessionID string) (*LoginResult, error)
	InitTelegramLink(ctx context.Context, userID uuid.UUID, password string) (*TelegramLink, error)
	ConfirmTelegramLink(ctx context.Context, input ConfirmTelegramInput) error
	GetTelegramSetupStatus(ctx context.Context, userID uuid.UUID) (*TelegramSetupStatus, error)
}

type IAuthHandler interface {
	Register(w http.ResponseWriter, r *http.Request)
	Login(w http.ResponseWriter, r *http.Request)
	VerifyTwoFactor(w http.ResponseWriter, r *http.Request)
	Logout(w http.ResponseWriter, r *http.Request)
	GetMe(w http.ResponseWriter, r *http.Request)
	Refresh(w http.ResponseWriter, r *http.Request)
	GetSessions(w http.ResponseWriter, r *http.Request)
	RevokeSession(w http.ResponseWriter, r *http.Request)
	RevokeAllSessions(w http.ResponseWriter, r *http.Request)

	GetTwoFactorConfig(w http.ResponseWriter, r *http.Request)
	UpdateTwoFactorConfig(w http.ResponseWriter, r *http.Request)
	VerifyTwoFactorSetup(w http.ResponseWriter, r *http.Request)
}
