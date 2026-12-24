package rest

import (
	"errors"
	"log/slog"
	"net/http"

	"auth-service/internal/domain"
	"auth-service/internal/lib/responseHTTP"
	"auth-service/pkg/middleware"

	"github.com/google/uuid"
)

func (h *AuthHandler) ResendTwoFactorCode(w http.ResponseWriter, r *http.Request) {
	var input domain.ResendTwoFactorInput
	if err := responseHTTP.DecodeJSONBody(r, &input); err != nil || input.SessionID == "" {
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	result, err := h.service.ResendTwoFactorCode(r.Context(), input.SessionID)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidTwoFactorSession):
			responseHTTP.JSONError(w, "Час входу вийшов. Увійдіть ще раз", http.StatusUnauthorized)
		case errors.Is(err, domain.ErrRateLimitExceeded):
			responseHTTP.JSONError(w, "Зачекайте перед повторною відправкою коду", http.StatusTooManyRequests)
		default:
			slog.Error("ResendTwoFactorCode error", "error", err)
			responseHTTP.JSONError(w, "Помилка при відправленні коду", http.StatusInternalServerError)
		}
		return
	}

	responseHTTP.JSONResp(w, &domain.ResendTwoFactorResponse{
		Message:     "Новий код надіслано",
		TTLSeconds:  result.TTLSeconds,
		ResendAfter: result.ResendAfter,
	}, http.StatusOK)
}

func (h *AuthHandler) InitTelegramLink(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	if userID == uuid.Nil {
		responseHTTP.JSONError(w, "Неправильний ID у токені", http.StatusUnauthorized)
		return
	}

	var input domain.InitTelegramInput
	if err := responseHTTP.DecodeJSONBody(r, &input); err != nil {
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	link, err := h.service.InitTelegramLink(r.Context(), userID, input.Password)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrWrongPassword):
			responseHTTP.JSONError(w, "Невірний пароль", http.StatusBadRequest)
		case errors.Is(err, domain.ErrTelegramNotConfigured):
			slog.Error("InitTelegramLink: не задано TELEGRAM_BOT_USERNAME")
			responseHTTP.JSONError(w, "Підтвердження через Telegram тимчасово недоступне", http.StatusServiceUnavailable)
		default:
			slog.Error("InitTelegramLink error", "error", err)
			responseHTTP.JSONError(w, "Не вдалося створити посилання на Telegram", http.StatusInternalServerError)
		}
		return
	}

	responseHTTP.JSONResp(w, &domain.TelegramLinkResponse{
		Message: "Відкрийте посилання та натисніть Start",
		Data:    link,
	}, http.StatusOK)
}

func (h *AuthHandler) GetTelegramSetupStatus(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	if userID == uuid.Nil {
		responseHTTP.JSONError(w, "Неправильний ID у токені", http.StatusUnauthorized)
		return
	}

	status, err := h.service.GetTelegramSetupStatus(r.Context(), userID)
	if err != nil {
		slog.Error("GetTelegramSetupStatus error", "error", err)
		responseHTTP.JSONError(w, "Не вдалося перевірити стан прив'язки", http.StatusInternalServerError)
		return
	}

	responseHTTP.JSONResp(w, &domain.TelegramSetupStatusResponse{
		Message: "Стан прив'язки Telegram",
		Data:    status,
	}, http.StatusOK)
}

// ConfirmTelegramLink — внутрішній ендпоінт для notification.
func (h *AuthHandler) ConfirmTelegramLink(w http.ResponseWriter, r *http.Request) {
	var input domain.ConfirmTelegramInput
	if err := responseHTTP.DecodeJSONBody(r, &input); err != nil || input.Token == "" || input.ChatID == 0 {
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	if err := h.service.ConfirmTelegramLink(r.Context(), input); err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidTelegramLink):
			responseHTTP.JSONError(w, "Посилання недійсне або прострочене", http.StatusNotFound)
		case errors.Is(err, domain.ErrTelegramAlreadyLinked):
			responseHTTP.JSONError(w, "Цей Telegram вже прив'язано до іншого акаунта", http.StatusConflict)
		default:
			slog.Error("ConfirmTelegramLink error", "error", err)
			responseHTTP.JSONError(w, "Помилка прив'язки Telegram", http.StatusInternalServerError)
		}
		return
	}

	responseHTTP.JSONRespMessage(w, "Код підтвердження надіслано", http.StatusOK)
}
