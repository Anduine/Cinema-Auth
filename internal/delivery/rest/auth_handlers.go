package rest

import (
	"errors"
	"log/slog"
	"net/http"
	"time"
	"unicode/utf8"

	"auth-service/internal/domain"
	"auth-service/internal/lib/clientIP"
	"auth-service/internal/lib/responseHTTP"
	"auth-service/internal/service"
	"auth-service/pkg/middleware"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

const (
	accessTokenCookie  = "access_token"
	refreshTokenCookie = "refresh_token"
)

type AuthHandler struct {
	service         *service.AuthService
	accessTokenTTL  time.Duration
	refreshTokenTTL time.Duration
	cookieSecure    bool
}

func NewAuthHandler(service *service.AuthService, accessTokenTTL time.Duration, refreshTokenTTL time.Duration, cookieSecure bool) *AuthHandler {
	return &AuthHandler{service: service, accessTokenTTL: accessTokenTTL, refreshTokenTTL: refreshTokenTTL, cookieSecure: cookieSecure}
}

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var input domain.RegisterInput

	err := responseHTTP.DecodeJSONBody(r, &input)
	if err != nil {
		slog.Debug("Register: Невірний формат:", "error", err.Error())
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	if input.RegistrationToken == "" {
		slog.Debug("Register: відсутній registrationToken")
		responseHTTP.JSONError(w, "Токен реєстрації обов'язковий", http.StatusBadRequest)
		return
	}

	userAgent := r.UserAgent()
	clientIP := clientIP.FromRequest(r)

	user, tokens, err := h.service.Register(r.Context(), input, userAgent, clientIP)
	if err != nil {
		switch {
		case errors.Is(err, domain.ErrInvalidRegToken):
			slog.Debug("Register: Сесія реєстрації закінчилася:", "error", err.Error())
			responseHTTP.JSONError(w, "Сесія реєстрації закінчилася, почніть спочатку", http.StatusUnauthorized)
		case errors.Is(err, domain.ErrUserAlreadyExist):
			slog.Debug("Register: Користувач з таким username або email вже існує:", "error", err.Error())
			responseHTTP.JSONError(w, "Користувач з таким username або email вже існує", http.StatusConflict)
		default:
			slog.Debug("Register: Помилка при реєстрації:", "error", err.Error())
			responseHTTP.JSONError(w, "Помилка при реєстрації", http.StatusInternalServerError)
		}
		return
	}

	resp := &domain.UserResponse{
		Message: "Успішна реєстрація",
		Data:    user,
	}

	h.setTokenCookies(w, tokens)
	responseHTTP.JSONResp(w, resp, http.StatusCreated)
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var input domain.LoginInput

	err := responseHTTP.DecodeJSONBody(r, &input)
	if err != nil {
		slog.Debug("Login: Невірний формат:", "error", err.Error())
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	userAgent := r.UserAgent()
	clientIP := clientIP.FromRequest(r)

	result, err := h.service.Login(r.Context(), input, userAgent, clientIP)
	if err != nil {
		slog.Debug("Login: Помилка при логіні користувача:", "error", err.Error())
		if errors.Is(err, domain.ErrRateLimitExceeded) {
			responseHTTP.JSONError(w, "Код щойно надіслано. Зачекайте пів хвилини та спробуйте знову", http.StatusTooManyRequests)
			return
		}
		responseHTTP.JSONError(w, "Неправильний email або пароль", http.StatusUnauthorized)
		return
	}

	if result.RequiresTwoFA {
		message := "На пошту надіслано код підтвердження входу."
		if result.TwoFAMethod == domain.TwoFactorMethodTelegram {
			message = "У Telegram надіслано код підтвердження входу."
		}

		responseHTTP.JSONResp(w, &domain.LoginVerifyCodeResponse{
			Message:        message,
			RequiresTwoFA:  true,
			TwoFASessionID: result.TwoFASessionID,
			TTLSeconds:     result.TTLSeconds,
			Email:          result.User.Email,
			TwoFAMethod:    result.TwoFAMethod,
			ResendAfter:    result.ResendAfter,
		}, http.StatusOK)
		return
	}

	resp := &domain.LoginResponse{
		Message:       "Успішний вхід",
		User:          result.User,
		RequiresTwoFA: result.RequiresTwoFA,
		Tokens:        result.Tokens,
	}

	slog.Debug("Login: Успішний вхід", "userID", result.User.ID, "clientIP", clientIP, "userAgent", userAgent)
	h.setTokenCookies(w, result.Tokens)
	responseHTTP.JSONResp(w, resp, http.StatusOK)
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	if err := h.service.Logout(r.Context(), middleware.SessionIDFromRequest(r)); err != nil {
		slog.Error("Logout: Помилка при видаленні сесії:", "error", err.Error())
	}

	h.clearTokenCookies(w)
	slog.Debug("Logout: Успішний вихід")
	responseHTTP.JSONRespMessage(w, "Успішний вихід", http.StatusOK)
}

func (h *AuthHandler) GetMe(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	if userID == uuid.Nil {
		slog.Debug("GetMe: Неправильний ID:", "userID", userID)
		responseHTTP.JSONRespMessage(w, "Неправильний ID у токені", http.StatusNotFound)
		return
	}

	user, err := h.service.GetProfile(r.Context(), userID)
	if err != nil {
		slog.Debug("GetMe: Користувача не знайдено:", "userID", userID, "error", err.Error())
		responseHTTP.JSONRespMessage(w, "Користувача не знайдено", http.StatusNotFound)
		return
	}

	resp := domain.UserResponse{
		Data: &domain.User{
			ID:       user.ID,
			Username: user.Username,
			Email:    user.Email,
			Role:     user.Role,
		},
	}

	responseHTTP.JSONResp(w, resp, http.StatusOK)
}

func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	if userID == uuid.Nil {
		slog.Debug("ChangePassword: Неправильний ID:", "userID", userID)
		responseHTTP.JSONRespMessage(w, "Неправильний ID у токені", http.StatusNotFound)
		return
	}

	input := &domain.ChangePasswordInput{}
	if err := responseHTTP.DecodeJSONBody(r, input); err != nil {
		slog.Debug("ChangePassword: Невірний формат:", "error", err.Error())
		responseHTTP.JSONError(w, "Невірний формат даних", http.StatusBadRequest)
		return
	}

	if utf8.RuneCountInString(input.NewPassword) < domain.MinPasswordLength {
		slog.Debug("ChangePassword: Новий пароль закороткий", "userID", userID)
		responseHTTP.JSONError(w, "Новий пароль має містити мінімум 6 символів", http.StatusBadRequest)
		return
	}

	if len(input.NewPassword) > domain.MaxPasswordBytes {
		slog.Debug("ChangePassword: Новий пароль задовгий", "userID", userID)
		responseHTTP.JSONError(w, "Новий пароль задовгий", http.StatusBadRequest)
		return
	}

	err := h.service.ChangePassword(r.Context(), userID, input)
	if err != nil {
		slog.Debug("ChangePassword: Помилка при оновлені паролю:", "userID", userID, "error", err.Error())
		switch {
		case errors.Is(err, domain.ErrWrongPassword):
			// Саме 400, а не 401: 401 клієнт трактує як протермінований токен і запускає refresh
			responseHTTP.JSONError(w, "Невірний поточний пароль", http.StatusBadRequest)
		case errors.Is(err, domain.ErrSamePassword):
			responseHTTP.JSONError(w, "Новий пароль повторює поточний", http.StatusBadRequest)
		default:
			responseHTTP.JSONError(w, "Помилка при оновлені паролю", http.StatusInternalServerError)
		}
		return
	}

	slog.Debug("ChangePassword: пароль оновлено:", "userID", userID)
	responseHTTP.JSONRespMessage(w, "Пароль оновлено", http.StatusOK)
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(refreshTokenCookie)
	if err != nil {
		slog.Debug("Refresh: Refresh токен відсутній:", "error", err.Error())
		responseHTTP.JSONError(w, "Refresh токен відсутній", http.StatusUnauthorized)
		return
	}

	userAgent := r.UserAgent()
	clientIP := clientIP.FromRequest(r)

	tokens, err := h.service.RefreshTokens(r.Context(), cookie.Value, userAgent, clientIP)
	if err != nil {
		// Тимчасовий збій не повинен розлогінювати: куки лишаються, клієнт спробує ще раз
		if !errors.Is(err, domain.ErrInvalidRefreshToken) && !errors.Is(err, domain.ErrRefreshTokenReused) {
			slog.Error("Refresh: Не вдалося оновити токени:", "error", err.Error())
			responseHTTP.JSONError(w, "Не вдалося оновити токени, спробуйте пізніше", http.StatusServiceUnavailable)
			return
		}

		h.clearTokenCookies(w)
		slog.Debug("Refresh: Помилка при рефреші токену:", "error", err.Error())
		responseHTTP.JSONError(w, "Помилка при рефреші токену", http.StatusUnauthorized)
		return
	}

	h.setTokenCookies(w, tokens)
	slog.Debug("Refresh: токени оновлено:", "clientIP", clientIP)
	responseHTTP.JSONRespMessage(w, "Токени оновлено", http.StatusOK)
}

func (h *AuthHandler) GetSessions(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	sessionID := middleware.SessionIDFromRequest(r)

	if userID == uuid.Nil || sessionID == uuid.Nil {
		slog.Debug("GetSessions: Помилка авторизації:", "userID", userID, "sessionID", sessionID)
		responseHTTP.JSONError(w, "Помилка авторизації", http.StatusUnauthorized)
		return
	}

	sessions, err := h.service.GetActiveSessions(r.Context(), userID, sessionID)
	if err != nil {
		slog.Error("GetSessions: Помилка при отриманні сесій:", "userID", userID, "error", err.Error())
		responseHTTP.JSONError(w, "Помилка при отриманні сесій", http.StatusInternalServerError)
		return
	}

	responseHTTP.JSONResp(w, &domain.SessionsResponse{
		Message: "Активні сесії",
		Data:    sessions,
	}, http.StatusOK)
}

func (h *AuthHandler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	if userID == uuid.Nil {
		slog.Debug("RevokeSession: Помилка авторизації")
		responseHTTP.JSONError(w, "Помилка авторизації", http.StatusUnauthorized)
		return
	}

	familyID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		slog.Debug("RevokeSession: Неправильний ID сесії:", "error", err.Error())
		responseHTTP.JSONError(w, "Неправильний ID сесії", http.StatusBadRequest)
		return
	}

	if err := h.service.RevokeSession(r.Context(), userID, familyID); err != nil {
		slog.Error("RevokeSession: Помилка при завершенні сеансу:", "userID", userID, "familyID", familyID, "error", err.Error())
		responseHTTP.JSONError(w, "Помилка при завершенні сеансу", http.StatusInternalServerError)
		return
	}

	slog.Debug("RevokeSession: Сеанс завершено", "userID", userID, "familyID", familyID)
	responseHTTP.JSONRespMessage(w, "Сеанс успішно завершено", http.StatusOK)
}

func (h *AuthHandler) RevokeAllSessions(w http.ResponseWriter, r *http.Request) {
	userID := middleware.UserIDFromRequest(r)
	sessionID := middleware.SessionIDFromRequest(r)

	if userID == uuid.Nil || sessionID == uuid.Nil {
		slog.Debug("RevokeAllSessions: Помилка авторизації:", "userID", userID, "sessionID", sessionID)
		responseHTTP.JSONRespMessage(w, "Помилка авторизації", http.StatusUnauthorized)
		return
	}

	err := h.service.RevokeOtherSessions(r.Context(), userID, sessionID)
	if err != nil {
		slog.Debug("RevokeAllSessions: Помилка при завершенні сеансів:", "userID", userID, "sessionID", sessionID)
		responseHTTP.JSONRespMessage(w, "Помилка при завершенні сеансів", http.StatusInternalServerError)
		return
	}

	slog.Debug("RevokeAllSessions: Усі інші сеанси успішно завершено", "userID", userID, "sessionID", sessionID)
	responseHTTP.JSONRespMessage(w, "Усі інші сеанси успішно завершено", http.StatusOK)
}

func (h *AuthHandler) setTokenCookies(w http.ResponseWriter, tokens *domain.TokenPair) {
	h.setCookie(w, accessTokenCookie, tokens.AccessToken, "/", int(h.accessTokenTTL.Seconds()))

	// Шлях "/", щоб сервер Next.js міг оновити токени до рендера сторінки
	h.setCookie(w, refreshTokenCookie, tokens.RefreshToken, "/", int(h.refreshTokenTTL.Seconds()))
}

func (h *AuthHandler) clearTokenCookies(w http.ResponseWriter) {
	h.setCookie(w, accessTokenCookie, "", "/", -1)
	h.setCookie(w, refreshTokenCookie, "", "/", -1)
}

func (h *AuthHandler) setCookie(w http.ResponseWriter, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		HttpOnly: true,
		Secure:   h.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		Path:     path,
		MaxAge:   maxAge,
	})
}
