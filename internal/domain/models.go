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

	// Стан прив'язки Telegram
	TelegramSetupNone         = "none"          // прив'язку не розпочато або її час вийшов
	TelegramSetupWaitingStart = "waiting_start" // чекаємо, поки користувач натисне Start
	TelegramSetupCodeSent     = "code_sent"     // бот надіслав код, його треба ввести на сайті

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

// ActiveSession — один вхід користувача (ланцюжок ротацій), а не окремий refresh токен.
type ActiveSession struct {
	ID           uuid.UUID `json:"id"` // family_id: не змінюється при оновленні токенів
	UserAgent    string    `json:"userAgent"`
	ClientIP     string    `json:"clientIp"`
	LastActiveAt time.Time `json:"lastActiveAt"` // останній вхід або оновлення токенів
	IsCurrent    bool      `json:"isCurrent"`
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

	// Заповнені лише для методу telegram
	TelegramChatID   *int64     `json:"-"`
	TelegramUsername *string    `json:"telegramUsername,omitempty"`
	TelegramLinkedAt *time.Time `json:"telegramLinkedAt,omitempty"`
}

// TwoFactorPending — розпочате, але ще не підтверджене кодом увімкнення.
type TwoFactorPending struct {
	Method           string `json:"method"`
	TelegramChatID   int64  `json:"telegramChatId,omitempty"`
	TelegramUsername string `json:"telegramUsername,omitempty"`
}

// TwoFactorCodeEvent — подія auth.event.2fa для notification.
type TwoFactorCodeEvent struct {
	Channel   string    `json:"channel"` // 'email' | 'telegram'
	Email     string    `json:"email"`
	ChatID    int64     `json:"chatId,omitempty"`
	Username  string    `json:"username"`
	Code      string    `json:"code"`
	TTL       string    `json:"ttl"`
	ExpiresAt time.Time `json:"expiresAt"` // UTC
}

// TelegramLink — посилання, за яким користувач відкриває бота.
type TelegramLink struct {
	URL        string `json:"url"`
	TTLSeconds int    `json:"ttlSeconds"`
}

type TelegramSetupStatus struct {
	Status string `json:"status"`
}

// LoginResult — результат входу. Якщо RequiresTwoFA == true, токени ще не видаються,
// і клієнт має пройти крок з кодом (TwoFASessionID).
type LoginResult struct {
	User           *User      `json:"user"`
	Tokens         *TokenPair `json:"tokens,omitempty"`
	RequiresTwoFA  bool       `json:"requiresTwoFA"`
	TwoFASessionID string     `json:"twoFaSessionId,omitempty"`
	TTLSeconds     int        `json:"ttlSeconds,omitempty"`
	TwoFAMethod    string     `json:"twoFaMethod,omitempty"`
	ResendAfter    int        `json:"resendAfterSeconds,omitempty"`
}
