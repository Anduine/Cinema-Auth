package domain

import (
	"time"

	"github.com/google/uuid"
)

const (
	RoleUser  = "user"
	RoleAdmin = "admin"

	TwoFactorMethodEmail    = "email"
	TwoFactorMethodTelegram = "telegram"

	MinPasswordLength = 6
	MaxPasswordBytes  = 72 // обмеження bcrypt
)

type User struct {
	ID           uuid.UUID `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

type Session struct {
	ID        uuid.UUID
	UserID    uuid.UUID
	FamilyID  uuid.UUID // спільний для всіх сесій, отриманих ротацією після одного входу
	TokenHash string
	UserAgent string
	ClientIP  string
	ExpiresAt time.Time
	CreatedAt time.Time
}

type TokenPair struct {
	AccessToken  string
	RefreshToken string
}

// TwoFactorConfig — конфігурація двохфакторної аутентифікації користувача.
type TwoFactorConfig struct {
	UserID    uuid.UUID `json:"userId"`
	IsEnabled bool      `json:"isEnabled"`
	Method    string    `json:"method"` // 'email' | 'telegram'
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// LoginResult — результат входу. Якщо RequiresTwoFA == true, токени ще не видаються,
// і клієнт має пройти крок з кодом (TwoFASessionID).
type LoginResult struct {
	User           *User      `json:"user"`
	Tokens         *TokenPair `json:"tokens,omitempty"`
	RequiresTwoFA  bool       `json:"requiresTwoFA"`
	TwoFASessionID string     `json:"twoFaSessionId,omitempty"`
	TTLSeconds     int        `json:"ttlSeconds,omitempty"`
}
