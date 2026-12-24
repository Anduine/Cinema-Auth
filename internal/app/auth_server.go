package app

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"auth-service/internal/config"
	"auth-service/internal/delivery/rest"
	"auth-service/internal/infrastructure/interaction"
	"auth-service/internal/repository"
	"auth-service/internal/server"
	"auth-service/internal/service"
	"auth-service/pkg/broker/rabbitmq"
	"auth-service/pkg/database"
	"auth-service/pkg/jwt"
)

func Run(cfg *config.Config) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db := database.NewPostgresConnection(&cfg.DB)
	defer db.Close()

	rdb := database.NewRedisConnection(&cfg.Redis)
	defer rdb.Close()

	rabbitCM := rabbitmq.NewConnectionManager(ctx, cfg.RabbitMQ.URL)
	defer rabbitCM.Close()

	producer := rabbitmq.NewProducer(rabbitCM)
	defer producer.Close()

	interactionClient := interaction.NewHTTPClient(
		cfg.ApiGatewayURL,
		cfg.InternalAPIKey,
	)

	jwtManager := jwt.NewManager(cfg.Tokens.SecretJWTKey, cfg.Tokens.AccessTokenTTL)
	authRepo := repository.NewPostgresAuthRepo(db)
	verifyStore := repository.NewVerificationStore(rdb)

	authService := service.NewAuthService(
		authRepo,
		verifyStore,
		interactionClient,
		producer,
		jwtManager,
		cfg.Telegram.BotUsername,
	)

	handler := rest.NewAuthHandler(authService, cfg.Tokens.AccessTokenTTL, cfg.Tokens.RefreshTokenTTL, cfg.Tokens.CookieSecure)
	router := server.NewRouter(handler, jwtManager, cfg.InternalAPIKey)

	server.StartServer(ctx, cfg.Port, cfg.Timeout, router)

	<-ctx.Done()
	slog.Info("Зупинка сервісу auth...")

	_, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()
}
