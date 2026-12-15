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

func NewRouter(h *rest.AuthHandler, jwtManager *jwt.Manager) *chi.Mux {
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

			// Завершити одну сесію
			protected.Delete("/sessions/{id}", h.RevokeSession)

			// Завершити всі інші сесії (крім поточної)
			protected.Post("/sessions/revoke-all", h.RevokeAllSessions)

			// Налаштування Двофакторної аутентифікації
			protected.Get("/2fa/config", h.GetTwoFactorConfig)
			protected.Post("/2fa/config", h.UpdateTwoFactorConfig)
			protected.Post("/2fa/verify-setup", h.VerifyTwoFactorSetup)
		})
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
