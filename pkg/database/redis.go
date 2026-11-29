package database

import (
	"auth-service/internal/config"
	"context"
	"log/slog"
	"os"

	"github.com/redis/go-redis/v9"
)

func NewRedisConnection(cfg *config.Redis) *redis.Client {
	rdb := redis.NewClient(&redis.Options{
		Addr:         cfg.Address,
		Password:     cfg.Password,
		DB:           cfg.DB,
		MaxRetries:   cfg.MaxRetries,
		ReadTimeout:  cfg.ReadTimeout,
		WriteTimeout: cfg.WriteTimeout,
	})

	err := rdb.Ping(context.Background()).Err()
	if err != nil {
		slog.Error("Не вдалося підключитися до Redis:", "addr", cfg.Address, "error", err)
		os.Exit(1)
	}
	slog.Info("Успішне підключення до Redis")

	return rdb
}
