package middleware

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
)

func InternalAuthMiddleware(expectedKey string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			providedKey := r.Header.Get("X-Internal-Key")

			if expectedKey == "" || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
				slog.Debug("InternalAuthMiddleware: невірний X-Internal-Key", "path", r.URL.Path)
				http.Error(w, `{"message": "Доступ заборонено"}`, http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}
