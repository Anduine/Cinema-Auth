package domain

import "errors"

var (
	ErrUserNotFound      = errors.New("user not found in DB")
	ErrUserAlreadyExist  = errors.New("user already exist in DB")
	ErrInvalidCode       = errors.New("invalid or expired verification code")
	ErrTooManyAttempts   = errors.New("too many verification attempts")
	ErrRateLimitExceeded = errors.New("please wait before requesting a new code")
	ErrInvalidRegToken   = errors.New("invalid or expired registration token")
)
