package domain

type UserResponse struct {
	Message string `json:"message"`
	Data    *User  `json:"data"`
}

type SendCodeResponse struct {
	Message    string `json:"message"`
	TtlSeconds int    `json:"ttlSeconds"`
}
