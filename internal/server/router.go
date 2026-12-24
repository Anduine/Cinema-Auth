package server

import (
	"log/slog"
	"net/http"

	"auth-service/internal/delivery/rest"
	"auth-service/internal/lib/responseHTTP"
	"auth-service/pkg/jwt"
	"auth-service/pkg/middleware"

	"github.com/go-chi/chi/v5"
)

func NewRouter(h *rest.AuthHandler, jwtManager *jwt.Manager, internalAPIKey string) *chi.Mux {
	r := chi.NewMux()

	r.Route("/api/v1/auth", func(r chi.Router) {

		// r.Use(middleware.RequestID)
		// r.Use(middleware.RealIP)
		// r.Use(middleware.Logger)
		// r.Use(middleware.Recoverer)

		r.Group(func(public chi.Router) {
			public.Route("/register", func(register chi.Router) {
				register.Post("/", h.Register)

				register.Post("/send-code", h.SendCodeForRegister)

				register.Post("/verify-code", h.VerifyCodeForRegister)
			})

			public.Post("/login", h.Login)
			public.Post("/verify-2fa", h.VerifyCodeForLogin)
			public.Post("/2fa/resend", h.ResendTwoFactorCode)

			// Оновлення access токена за допомогою refresh токена з куки
			public.Post("/refresh", h.Refresh)
		})

		r.Group(func(protected chi.Router) {
			protected.Use(middleware.AuthMiddleware(jwtManager))

			protected.Post("/logout", h.Logout)

			protected.Get("/me", h.GetMe)

			protected.Post("/password-change", h.ChangePassword)

			// Активні сесії користувача
			protected.Get("/sessions", h.GetSessions)
			// Завершити всі інші сесії (крім поточної)
			protected.Post("/sessions/revoke-all", h.RevokeAllSessions)
			// Завершити одну сесію
			protected.Delete("/sessions/{id}", h.RevokeSession)

			protected.Route("/2fa", func(twoFactor chi.Router) {
				twoFactor.Get("/config", h.GetTwoFactorConfig)
				twoFactor.Post("/config", h.UpdateTwoFactorConfig)
				twoFactor.Post("/verify-setup", h.VerifyTwoFactorSetup)

				// Прив'язка Telegram
				twoFactor.Get("/status", h.GetTelegramSetupStatus)
				twoFactor.Post("/telegram/init", h.InitTelegramLink)
			})
		})
	})

	// Запити від інших сервісів. api-gateway цей шлях не проксує.
	r.Route("/api/v1/internal/auth", func(internal chi.Router) {
		internal.Use(middleware.InternalAuthMiddleware(internalAPIKey))

		internal.Post("/2fa/telegram/confirm", h.ConfirmTelegramLink)
	})

	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		responseHTTP.JSONRespMessage(w, "Healthy", http.StatusOK)
	})

	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		slog.Debug("Маршрут не знайдено:", "method", r.Method, "path", r.URL.Path)
		responseHTTP.JSONError(w, "Маршрут не знайдено", http.StatusNotFound)
	})

	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		slog.Debug("Заборонений метод:", "method", r.Method, "path", r.URL.Path)
		responseHTTP.JSONError(w, "Заборонений метод", http.StatusMethodNotAllowed)
	})

	return r
}
