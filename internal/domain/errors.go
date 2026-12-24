package domain

import "errors"

var (
	ErrUserNotFound      = errors.New("user not found in DB")
	ErrUserAlreadyExist  = errors.New("user already exist in DB")
	ErrInvalidCode       = errors.New("invalid or expired verification code")
	ErrTooManyAttempts   = errors.New("too many verification attempts")
	ErrRateLimitExceeded = errors.New("please wait before requesting a new code")
	ErrInvalidRegToken   = errors.New("invalid or expired registration token")
	ErrSamePassword      = errors.New("new password is the same as the previous one")
	ErrWrongPassword     = errors.New("current password is incorrect")

	ErrSessionNotFound     = errors.New("session not found")
	ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")
	ErrRefreshTokenReused  = errors.New("refresh token has already been used")

	ErrTwoFactorConfigNotFound  = errors.New("two-factor config not found")
	ErrTwoFactorRequired        = errors.New("two-factor authentication is required")
	ErrInvalidTwoFactorSession  = errors.New("invalid or expired two-factor session")
	ErrInvalidTwoFactorCode     = errors.New("invalid or expired two-factor code")
	ErrTooManyTwoFactorAttempts = errors.New("too many two-factor verification attempts")
	ErrTwoFactorSetupNotPending = errors.New("two-factor setup verification is not pending")
	ErrTwoFactorNotEnabled      = errors.New("two-factor authentication is not enabled")

	ErrTelegramNotConfigured = errors.New("telegram bot is not configured")
	ErrInvalidTelegramLink   = errors.New("invalid or expired telegram link token")
	ErrTelegramAlreadyLinked = errors.New("telegram account is already linked to another user")
)
