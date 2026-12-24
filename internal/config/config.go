package config

import (
	"bytes"
	"errors"
	"flag"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/ilyakaznacheev/cleanenv"
	"github.com/joho/godotenv"
)

const defaultConfigPath = "./configs/config.yaml"

type Config struct {
	Port           string         `yaml:"port" env:"PORT" env-default:"8080"`
	Timeout        time.Duration  `yaml:"timeout" env:"TIMEOUT" env-default:"5s"`
	ApiGatewayURL  string         `yaml:"api_gateway_url" env:"API_GATEWAY_URL"`
	InternalAPIKey string         `yaml:"internal_api_key" env:"INTERNAL_API_KEY"`
	Logger         LoggerConfig   `yaml:"logger"`
	Tokens         TokensConfig   `yaml:"tokens"`
	DB             DBConfig       `yaml:"db"`
	RabbitMQ       RabbitMQConfig `yaml:"rabbitmq"`
	Redis          Redis          `yaml:"redis"`
	Telegram       TelegramConfig `yaml:"telegram"`
}

type LoggerConfig struct {
	Env         string `yaml:"env" env:"ENV" env-default:"local"`
	LogLevel    string `yaml:"log_level" env:"LOG_LEVEL" env-default:"info"`
	LogTimeZone int    `yaml:"log_time_zone" env:"LOG_TIME_ZONE" env-default:"0"`
}

type TokensConfig struct {
	SecretJWTKey    string        `yaml:"secret_jwt_key" env:"SECRET_JWT_KEY"`
	AccessTokenTTL  time.Duration `yaml:"access_token_ttl" env:"ACCESS_TOKEN_TTL"`
	RefreshTokenTTL time.Duration `yaml:"refresh_token_ttl" env:"REFRESH_TOKEN_TTL"`
	CookieSecure    bool          `yaml:"cookie_secure" env:"COOKIE_SECURE" env-default:"false"` // true для HTTPS
}

type DBConfig struct {
	Host     string `yaml:"host" env:"DB_HOST"`
	DBName   string `yaml:"db_name" env:"DB_NAME"`
	User     string `yaml:"user" env:"DB_USER"`
	Password string `yaml:"password" env:"DB_PASSWORD"`
}

type RabbitMQConfig struct {
	URL      string `yaml:"url" env:"RABBITMQ_URL"`
	Host     string `yaml:"url" env:"RABBITMQ_HOST"`
	User     string `yaml:"user" env:"RABBITMQ_USER"`
	Password string `yaml:"password" env:"RABBITMQ_PASSWORD"`
}

type Redis struct {
	Address      string        `yaml:"host" env:"REDIS_ADDRESS"`
	DB           int           `yaml:"db" env:"REDIS_DB"`
	Password     string        `yaml:"password" env:"REDIS_PASSWORD"`
	MaxRetries   int           `yaml:"max_retries" env:"REDIS_MAX_RETRIES" env-default:"3"`
	ReadTimeout  time.Duration `yaml:"read_timeout" env:"REDIS_READ_TIMEOUT" env-default:"10s"`
	WriteTimeout time.Duration `yaml:"write_timeout" env:"REDIS_WRITE_TIMEOUT" env-default:"10s"`
}

type TelegramConfig struct {
	BotUsername string `yaml:"bot_username" env:"TELEGRAM_BOT_USERNAME"` // без @
}

// hierarchy: environment > .env > yaml-file > env-default.
func MustLoadConfig() *Config {
	loadDotEnv()

	var cfg Config

	path := fetchConfigPath()

	envLoaded := false

	switch {
	case path == "":
		slog.Info("config path is empty, reading environment variables only")
	case !hasConfigContent(path):
		slog.Info("config file is missing or empty, reading environment variables only", "path", path)
	default:
		if err := cleanenv.ReadConfig(path, &cfg); err != nil {
			slog.Error("failed to read config file, falling back to environment variables", "path", path, "err", err)
			break
		}
		envLoaded = true
	}

	if !envLoaded {
		readEnv(&cfg)
	}

	cfg.validate()

	return &cfg
}

func readEnv(cfg *Config) {
	if err := cleanenv.ReadEnv(cfg); err != nil {
		slog.Error("failed to read environment variables", "err", err)
	}
}

func loadDotEnv() {
	if err := godotenv.Load(); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			slog.Info(".env file not found, using process environment")
			return
		}
		slog.Warn("failed to load .env file, using process environment", "err", err)
	}
}

func hasConfigContent(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Warn("failed to read config file", "path", path, "err", err)
		}
		return false
	}

	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // UTF-8 BOM

	return len(bytes.TrimSpace(data)) > 0
}

func (c *Config) validate() {
	for _, setting := range []struct {
		env   string
		value string
	}{
		{"API_GATEWAY_URL", c.ApiGatewayURL},
		{"SECRET_JWT_KEY", c.Tokens.SecretJWTKey},
		{"INTERNAL_API_KEY", c.InternalAPIKey},
		{"DB_HOST", c.DB.Host},
		{"DB_NAME", c.DB.DBName},
		{"DB_USER", c.DB.User},
		{"DB_PASSWORD", c.DB.Password},
		{"RABBITMQ_URL", c.RabbitMQ.URL},
		{"REDIS_ADDRESS", c.Redis.Address},
		{"TELEGRAM_BOT_USERNAME", c.Telegram.BotUsername},
	} {
		if setting.value == "" {
			slog.Warn("setting is empty", "env", setting.env)
		}
	}
}

func fetchConfigPath() string {
	var result string

	// --config="path/to/config.yaml"
	flag.StringVar(&result, "config", "", "path to config file")
	flag.Parse()

	if result == "" {
		result = os.Getenv("CONFIG_PATH")
	}

	if result == "" {
		result = defaultConfigPath
	}

	return result
}
