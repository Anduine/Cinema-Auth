package domain

type UserResponse struct {
	Message string `json:"message"`
	Data    *User  `json:"data"`
}

type SendCodeResponse struct {
	Message    string `json:"message"`
	TtlSeconds int    `json:"ttlSeconds"`
}

type LoginResponse struct {
	Message       string     `json:"message"`
	User          *User      `json:"user,omitempty"`
	RequiresTwoFA bool       `json:"requiresTwoFA"`
	Tokens        *TokenPair `json:"tokens,omitempty"`
}

type LoginVerifyCodeResponse struct {
	Message        string `json:"message"`
	RequiresTwoFA  bool   `json:"requiresTwoFA"`
	TwoFASessionID string `json:"twoFaSessionId"`
	TTLSeconds     int    `json:"ttlSeconds"`
	Email          string `json:"email"`
	TwoFAMethod    string `json:"twoFaMethod"`
	ResendAfter    int    `json:"resendAfterSeconds"`
}

type ResendTwoFactorResponse struct {
	Message     string `json:"message"`
	TTLSeconds  int    `json:"ttlSeconds"`
	ResendAfter int    `json:"resendAfterSeconds"`
}

type TelegramLinkResponse struct {
	Message string        `json:"message"`
	Data    *TelegramLink `json:"data"`
}

type TelegramSetupStatusResponse struct {
	Message string               `json:"message"`
	Data    *TelegramSetupStatus `json:"data"`
}

type SessionsResponse struct {
	Message string          `json:"message"`
	Data    []ActiveSession `json:"data"`
}

type TwoFactorConfigResponse struct {
	Message string           `json:"message"`
	Data    *TwoFactorConfig `json:"data"`
}
