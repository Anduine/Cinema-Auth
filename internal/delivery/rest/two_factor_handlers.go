package rest

import (
	"auth-service/internal/domain"
	"auth-service/internal/lib/responseHTTP"
	"auth-service/pkg/middleware"
	"errors"
	"log/slog"
	"net/http"

	"github.com/google/uuid"
)

func (h *AuthHandler) SendCodeForRegister(w http.ResponseWriter, r *http.Request) {
	var input domain.SendCodeInput

	err := responseHTTP.DecodeJSONBody(r, &input)
	if err != nil {
		slog.Debug("SendCodeForRegister: Невірний формат:", "error", err.Error())
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	ttlSeconds, err := h.service.SendCode(r.Context(), input)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrUserAlreadyExist):
			responseHTTP.JSONError(w, "Користувач з таким email вже існує", http.StatusConflict)
		case errors.Is(err, domain.ErrRateLimitExceeded):
			responseHTTP.JSONError(w, "Зачекайте перед повторною відправкою коду", http.StatusTooManyRequests)
		default:
			slog.Error("SendCodeForRegister error", "error", err)
			responseHTTP.JSONError(w, "Помилка при відправленні коду", http.StatusInternalServerError)
		}
		return
	}

	slog.Debug("SendCodeForRegister: Код успішно відправлено:", "ttl", ttlSeconds)

	resp := &domain.SendCodeResponse{
		Message:    "Код успішно відправлено",
		TtlSeconds: ttlSeconds,
	}

	responseHTTP.JSONResp(w, resp, http.StatusOK)
}

func (h *AuthHandler) VerifyCodeForRegister(w http.ResponseWriter, r *http.Request) {
	var input domain.VerifyCodeInput
	if err := responseHTTP.DecodeJSONBody(r, &input); err != nil {
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	regToken, err := h.service.VerifyCode(r.Context(), input)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidCode):
			responseHTTP.JSONError(w, "Невірний або прострочений код", http.StatusBadRequest)
		case errors.Is(err, domain.ErrTooManyAttempts):
			responseHTTP.JSONError(w, "Перевищено кількість спроб. Запитайте новий код", http.StatusTooManyRequests)
		default:
			slog.Error("VerifyCodeForRegister error", "error", err)
			responseHTTP.JSONError(w, "Помилка перевірки коду", http.StatusInternalServerError)
		}
		return
	}

	responseHTTP.JSONResp(w, map[string]any{
		"message": "Пошту підтверджено",
		"data":    map[string]string{"registrationToken": regToken},
	}, http.StatusOK)
}

func (h *AuthHandler) VerifyCodeForLogin(w http.ResponseWriter, r *http.Request) {
	var input domain.VerifyTwoFactorInput
	if err := responseHTTP.DecodeJSONBody(r, &input); err != nil {
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	if input.SessionID == "" || input.Code == "" {
		responseHTTP.JSONError(w, "sessionId і код обов'язкові", http.StatusBadRequest)
		return
	}

	user, tokens, err := h.service.VerifyTwoFactor(r.Context(), input.SessionID, input.Code, r.UserAgent(), r.RemoteAddr)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidTwoFactorSession):
			responseHTTP.JSONError(w, "Сесія Двофакторної аутентифікації недійсна або прострочена", http.StatusUnauthorized)
		case errors.Is(err, domain.ErrInvalidTwoFactorCode), errors.Is(err, domain.ErrTooManyTwoFactorAttempts):
			responseHTTP.JSONError(w, "Невірний або прострочений код", http.StatusBadRequest)
		default:
			slog.Error("VerifyTwoFactor error", "error", err)
			responseHTTP.JSONError(w, "Помилка перевірки коду Двофакторної аутентифікації", http.StatusInternalServerError)
		}
		return
	}

	h.setTokenCookies(w, tokens)
	responseHTTP.JSONResp(w, &domain.LoginResponse{
		Message: "Двофакторну аутентифікацію підтверджено",
		User:    user,
		Tokens:  tokens,
	}, http.StatusOK)
}

func (h *AuthHandler) GetTwoFactorConfig(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	if userID == uuid.Nil {
		slog.Debug("GetTwoFactorConfig: Неправильний ID:", "userID", userID)
		responseHTTP.JSONRespMessage(w, "Неправильний ID у токені", http.StatusUnauthorized)
		return
	}

	cfg, err := h.service.GetTwoFactorConfig(r.Context(), userID)
	if err != nil {
		slog.Debug("GetTwoFactorConfig: помилка:", "error", err.Error())
		responseHTTP.JSONError(w, "Помилка при отриманні налаштувань Двофакторної аутентифікації", http.StatusInternalServerError)
		return
	}

	responseHTTP.JSONResp(w, &domain.TwoFactorConfigResponse{
		Message: "Налаштування Двофакторної аутентифікації",
		Data:    cfg,
	}, http.StatusOK)
}

func (h *AuthHandler) UpdateTwoFactorConfig(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	if userID == uuid.Nil {
		slog.Debug("UpdateTwoFactorConfig: Неправильний ID:", "userID", userID)
		responseHTTP.JSONRespMessage(w, "Неправильний ID у токені", http.StatusUnauthorized)
		return
	}

	var input domain.UpdateTwoFactorConfigInput
	if err := responseHTTP.DecodeJSONBody(r, &input); err != nil {
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	if input.Method != "" && input.Method != domain.TwoFactorMethodEmail &&
		input.Method != domain.TwoFactorMethodTelegram && input.Method != domain.TwoFactorMethodSMS {
		slog.Debug("UpdateTwoFactorConfig: Непідтримуваний метод:", "method", input.Method)
		responseHTTP.JSONError(w, "Непідтримуваний метод двофакторної аутентифікації", http.StatusBadRequest)
		return
	}

	cfg, err := h.service.UpdateTwoFactorConfig(r.Context(), userID, input)
	if err != nil {
		slog.Error("UpdateTwoFactorConfig error", "error", err)
		responseHTTP.JSONError(w, "Помилка при оновленні налаштувань двофакторної аутентифікації", http.StatusInternalServerError)
		return
	}

	// Якщо увімкнення — потребує підтвердження коду з пошти.
	requiresVerification := input.IsEnabled && !cfg.IsEnabled

	if requiresVerification {
		responseHTTP.JSONResp(w, map[string]any{
			"message":              "На пошту надіслано код для підтвердження увімкнення Двофакторної аутентифікації.",
			"requiresVerification": true,
		}, http.StatusOK)
		return
	}

	responseHTTP.JSONResp(w, &domain.TwoFactorConfigResponse{
		Message: "Налаштування Двофакторної аутентифікації оновлено",
		Data:    cfg,
	}, http.StatusOK)
}

func (h *AuthHandler) VerifyTwoFactorSetup(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	if userID == uuid.Nil {
		slog.Debug("VerifyTwoFactorSetup: Неправильний ID:", "userID", userID)
		responseHTTP.JSONRespMessage(w, "Неправильний ID у токені", http.StatusUnauthorized)
		return
	}

	var input domain.VerifyTwoFactorSetupInput
	if err := responseHTTP.DecodeJSONBody(r, &input); err != nil {
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	cfg, err := h.service.VerifyTwoFactorSetup(r.Context(), userID, input.Code)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidTwoFactorCode):
			responseHTTP.JSONError(w, "Невірний або прострочений код", http.StatusBadRequest)
		case errors.Is(err, domain.ErrTooManyTwoFactorAttempts):
			responseHTTP.JSONError(w, "Перевищено кількість спроб. Запитайте новий код", http.StatusTooManyRequests)
		case errors.Is(err, domain.ErrTwoFactorSetupNotPending):
			responseHTTP.JSONError(w, "Код більше не дійсний. Запитайте новий код", http.StatusBadRequest)
		default:
			slog.Error("VerifyTwoFactorSetup error", "error", err)
			responseHTTP.JSONError(w, "Помилка підтвердження налаштувань Двофакторної аутентифікації", http.StatusInternalServerError)
		}
		return
	}

	responseHTTP.JSONResp(w, &domain.TwoFactorConfigResponse{
		Message: "Двофакторну аутентифікацію увімкнено",
		Data:    cfg,
	}, http.StatusOK)
}
