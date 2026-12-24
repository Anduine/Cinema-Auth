package domain

import "github.com/google/uuid"

type LoginInput struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type RegisterInput struct {
	RegistrationToken string `json:"registrationToken"`
	Username          string `json:"username"`
	Email             string `json:"email"`
	Password          string `json:"password"`
	FirstName         string `json:"firstName"`
	LastName          string `json:"lastName"`
}

type ChangePasswordInput struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

type SendCodeInput struct {
	Email string `json:"email"`
}

type VerifyCodeInput struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type CreateProfileRequest struct {
	UserID    uuid.UUID `json:"userId"`
	Username  string    `json:"username"`
	Email     string    `json:"email"`
	FirstName string    `json:"firstName"`
	LastName  string    `json:"lastName"`
}

type UpdateTwoFactorConfigInput struct {
	IsEnabled bool   `json:"isEnabled"`
	Method    string `json:"method"` // увімкнення: лише 'email', telegram вмикається через /2fa/telegram/init
	Password  string `json:"password"`
}

type InitTelegramInput struct {
	Password string `json:"password"`
}

// ConfirmTelegramInput надсилає notification, коли користувач натиснув Start у боті.
type ConfirmTelegramInput struct {
	Token    string `json:"token"`
	ChatID   int64  `json:"chatId"`
	Username string `json:"username"`
}

type ResendTwoFactorInput struct {
	SessionID string `json:"sessionId"`
}

type VerifyTwoFactorInput struct {
	SessionID string `json:"sessionId"`
	Code      string `json:"code"`
}

type VerifyTwoFactorSetupInput struct {
	Code string `json:"code"`
}
