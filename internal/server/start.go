package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"
)

func StartServer(ctx context.Context, port string, timeout time.Duration, router http.Handler) {
	server := &http.Server{
		Addr:    fmt.Sprintf(":%s", port),
		Handler: router,
	}

	server.SetKeepAlivesEnabled(true)
	server.ReadHeaderTimeout = timeout

	go func() {
		slog.Info("Сервіс auth працює на порту: " + port)
		err := server.ListenAndServe()
		if err != nil && err != http.ErrServerClosed {
			slog.Error("Помилка http сервера: ", slog.Any("error", err))
		}
	}()

	<-ctx.Done()
}
