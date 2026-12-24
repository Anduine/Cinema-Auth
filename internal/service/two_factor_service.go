package service

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"auth-service/internal/domain"
	"auth-service/pkg/broker"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const (
	twoFactorSessionTTL   = 5 * time.Minute  // час життя сесії перевірки коду при вході
	twoFactorPendingTTL   = 10 * time.Minute // час життя підтвердження увімкнення Двофакторної аутентифікації
	telegramLinkTTL       = 10 * time.Minute // час життя посилання на бота
	twoFactorSendCooldown = 30 * time.Second // пауза між надсиланнями коду одному користувачу
)

func (s *AuthService) VerifyTwoFactor(ctx context.Context, sessionID, code, userAgent, clientIP string) (*domain.User, *domain.TokenPair, error) {
	userID, err := s.verifyStore.GetTwoFactorSessionUserID(ctx, sessionID)
	if err != nil {
		return nil, nil, err
	}

	if err := s.verifyStore.VerifyAndConsumeTwoFactorCode(ctx, sessionID, userID, code); err != nil {
		return nil, nil, err
	}

	// Сесія більше не потрібна — видаляємо.
	_ = s.verifyStore.DeleteTwoFactorSession(ctx, sessionID)
	_ = s.verifyStore.ReleaseTwoFactorSend(ctx, userID)

	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, nil, fmt.Errorf("користувача не знайдено: %w", err)
	}

	pair, err := s.createSession(ctx, user, userAgent, clientIP)
	if err != nil {
		return nil, nil, err
	}

	return user, pair, nil
}

func (s *AuthService) GetTwoFactorConfig(ctx context.Context, userID uuid.UUID) (*domain.TwoFactorConfig, error) {
	cfg, err := s.repo.GetTwoFactorConfig(ctx, userID)
	if err != nil {
		if errors.Is(err, domain.ErrTwoFactorConfigNotFound) {
			return &domain.TwoFactorConfig{
				UserID:    userID,
				IsEnabled: false,
				Method:    domain.TwoFactorMethodEmail,
			}, nil
		}
		return nil, err
	}
	return cfg, nil
}

// UpdateTwoFactorConfig вимикає 2FA або починає її увімкнення через пошту.
// Для Telegram увімкнення починається з InitTelegramLink.
func (s *AuthService) UpdateTwoFactorConfig(ctx context.Context, userID uuid.UUID, input domain.UpdateTwoFactorConfigInput) (*domain.TwoFactorConfig, error) {
	user, err := s.checkPassword(ctx, userID, input.Password)
	if err != nil {
		return nil, err
	}

	if !input.IsEnabled {
		if err := s.verifyStore.ResetTwoFactorSetup(ctx, userID); err != nil {
			return nil, err
		}

		// Прив'язка Telegram при вимкненні теж видаляється
		cfg := &domain.TwoFactorConfig{UserID: userID, IsEnabled: false, Method: domain.TwoFactorMethodEmail}
		if err := s.repo.UpsertTwoFactorConfig(ctx, cfg); err != nil {
			return nil, err
		}
		return cfg, nil
	}

	if err := s.acquireSend(ctx, userID); err != nil {
		return nil, err
	}
	if err := s.verifyStore.ResetTwoFactorSetup(ctx, userID); err != nil {
		return nil, err
	}

	pending := domain.TwoFactorPending{Method: domain.TwoFactorMethodEmail}
	if err := s.startTwoFactorPending(ctx, user, pending); err != nil {
		return nil, err
	}

	// Конфіг ще не увімкнено в БД — очікує підтвердження коду.
	return &domain.TwoFactorConfig{
		UserID:    userID,
		IsEnabled: false,
		Method:    domain.TwoFactorMethodEmail,
	}, nil
}

// InitTelegramLink видає одноразове посилання на бота. Попереднє посилання перестає діяти.
func (s *AuthService) InitTelegramLink(ctx context.Context, userID uuid.UUID, password string) (*domain.TelegramLink, error) {
	if s.telegramBot == "" {
		return nil, domain.ErrTelegramNotConfigured
	}

	if _, err := s.checkPassword(ctx, userID, password); err != nil {
		return nil, err
	}

	// 32 байти в base64url — 43 символи, Telegram дозволяє до 64
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)

	if err := s.verifyStore.ResetTwoFactorSetup(ctx, userID); err != nil {
		return nil, err
	}
	if err := s.verifyStore.SaveTelegramLink(ctx, userID, s.hashToken(token), telegramLinkTTL); err != nil {
		return nil, err
	}

	return &domain.TelegramLink{
		URL:        fmt.Sprintf("https://t.me/%s?start=%s", s.telegramBot, token),
		TTLSeconds: int(telegramLinkTTL.Seconds()),
	}, nil
}

// ConfirmTelegramLink викликає notification після натискання Start.
// Чат ще не прив'язано: бот надсилає туди код, який власник акаунта має ввести на сайті.
func (s *AuthService) ConfirmTelegramLink(ctx context.Context, input domain.ConfirmTelegramInput) error {
	userID, err := s.verifyStore.ConsumeTelegramLink(ctx, s.hashToken(input.Token))
	if err != nil {
		return err
	}
	// Лише після збереження коду, інакше сайт на мить побачить, що прив'язки немає
	defer func() { _ = s.verifyStore.ReleaseTelegramLink(context.WithoutCancel(ctx), userID) }()

	linked, err := s.repo.IsTelegramLinkedToOther(ctx, input.ChatID, userID)
	if err != nil {
		return err
	}
	if linked {
		return domain.ErrTelegramAlreadyLinked
	}

	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}

	return s.startTwoFactorPending(ctx, user, domain.TwoFactorPending{
		Method:           domain.TwoFactorMethodTelegram,
		TelegramChatID:   input.ChatID,
		TelegramUsername: input.Username,
	})
}

func (s *AuthService) GetTelegramSetupStatus(ctx context.Context, userID uuid.UUID) (*domain.TelegramSetupStatus, error) {
	// Порядок важливий: запис про посилання зникає лише після появи коду
	waiting, err := s.verifyStore.HasTelegramLink(ctx, userID)
	if err != nil {
		return nil, err
	}
	if waiting {
		return &domain.TelegramSetupStatus{Status: domain.TelegramSetupWaitingStart}, nil
	}

	pending, err := s.verifyStore.GetTwoFactorPending(ctx, userID)
	if err != nil && !errors.Is(err, domain.ErrTwoFactorSetupNotPending) {
		return nil, err
	}
	if pending != nil && pending.Method == domain.TwoFactorMethodTelegram {
		return &domain.TelegramSetupStatus{Status: domain.TelegramSetupCodeSent}, nil
	}

	return &domain.TelegramSetupStatus{Status: domain.TelegramSetupNone}, nil
}

func (s *AuthService) VerifyTwoFactorSetup(ctx context.Context, userID uuid.UUID, code string) (*domain.TwoFactorConfig, error) {
	pending, err := s.verifyStore.GetTwoFactorPending(ctx, userID)
	if err != nil {
		return nil, err
	}

	if err := s.verifyStore.VerifyTwoFactorPendingCode(ctx, userID, code); err != nil {
		return nil, err
	}

	cfg := &domain.TwoFactorConfig{
		UserID:    userID,
		IsEnabled: true,
		Method:    pending.Method,
	}
	if pending.Method == domain.TwoFactorMethodTelegram {
		linkedAt := time.Now().UTC()
		cfg.TelegramChatID = &pending.TelegramChatID
		cfg.TelegramLinkedAt = &linkedAt
		if pending.TelegramUsername != "" {
			cfg.TelegramUsername = &pending.TelegramUsername
		}
	}

	if err := s.repo.UpsertTwoFactorConfig(ctx, cfg); err != nil {
		return nil, err
	}

	_ = s.verifyStore.ResetTwoFactorSetup(ctx, userID)
	_ = s.verifyStore.ReleaseTwoFactorSend(ctx, userID)

	slog.Debug("Two-factor authentication enabled", "userID", userID, "method", pending.Method)

	return cfg, nil
}

// initiateTwoFactorLogin створює сесію входу в Redis, надсилає код обраним каналом
// і повертає результат, що вимагає введення коду.
func (s *AuthService) initiateTwoFactorLogin(ctx context.Context, user *domain.User, cfg *domain.TwoFactorConfig) (*domain.LoginResult, error) {
	if err := s.acquireSend(ctx, user.ID); err != nil {
		return nil, err
	}

	sessionID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}

	return s.sendLoginCode(ctx, sessionID.String(), user, cfg)
}

// ResendTwoFactorCode надсилає новий код для вже розпочатого входу, попередній перестає діяти.
func (s *AuthService) ResendTwoFactorCode(ctx context.Context, sessionID string) (*domain.LoginResult, error) {
	userID, err := s.verifyStore.GetTwoFactorSessionUserID(ctx, sessionID)
	if err != nil {
		return nil, err
	}

	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	cfg, err := s.repo.GetTwoFactorConfig(ctx, userID)
	if err != nil && !errors.Is(err, domain.ErrTwoFactorConfigNotFound) {
		return nil, err
	}
	if cfg == nil || !cfg.IsEnabled {
		return nil, domain.ErrInvalidTwoFactorSession // 2FA вимкнули, треба увійти заново
	}

	if err := s.acquireSend(ctx, userID); err != nil {
		return nil, err
	}

	return s.sendLoginCode(ctx, sessionID, user, cfg)
}

func (s *AuthService) sendLoginCode(ctx context.Context, sessionID string, user *domain.User, cfg *domain.TwoFactorConfig) (*domain.LoginResult, error) {
	var chatID int64
	if cfg.TelegramChatID != nil {
		chatID = *cfg.TelegramChatID
	}

	code, err := generateNumericCode(6)
	if err != nil {
		return nil, err
	}

	if err := s.verifyStore.SetTwoFactorSession(ctx, sessionID, user.ID, twoFactorSessionTTL); err != nil {
		return nil, err
	}
	if err := s.verifyStore.SaveTwoFactorCode(ctx, sessionID, code, twoFactorSessionTTL); err != nil {
		return nil, err
	}

	if err := s.publishTwoFactorCode(ctx, user, cfg.Method, chatID, code, twoFactorSessionTTL); err != nil {
		return nil, err
	}

	return &domain.LoginResult{
		User:           user,
		RequiresTwoFA:  true,
		TwoFASessionID: sessionID,
		TTLSeconds:     int(twoFactorSessionTTL.Seconds()),
		TwoFAMethod:    cfg.Method,
		ResendAfter:    int(twoFactorSendCooldown.Seconds()),
	}, nil
}

// startTwoFactorPending надсилає код, яким користувач підтвердить увімкнення 2FA.
func (s *AuthService) startTwoFactorPending(ctx context.Context, user *domain.User, pending domain.TwoFactorPending) error {
	code, err := generateNumericCode(6)
	if err != nil {
		return err
	}

	if err := s.verifyStore.SaveTwoFactorPending(ctx, user.ID, pending, code, twoFactorPendingTTL); err != nil {
		return err
	}

	return s.publishTwoFactorCode(ctx, user, pending.Method, pending.TelegramChatID, code, twoFactorPendingTTL)
}

func (s *AuthService) acquireSend(ctx context.Context, userID uuid.UUID) error {
	allowed, err := s.verifyStore.AcquireTwoFactorSend(ctx, userID, twoFactorSendCooldown)
	if err != nil {
		return err
	}
	if !allowed {
		return domain.ErrRateLimitExceeded
	}
	return nil
}

// checkPassword: самої сесії недостатньо, щоб змінити налаштування 2FA.
func (s *AuthService) checkPassword(ctx context.Context, userID uuid.UUID, password string) (*domain.User, error) {
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return nil, domain.ErrWrongPassword
		}
		return nil, err
	}
	return user, nil
}

func generateNumericCode(length int) (string, error) {
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(length)), nil)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", length, n), nil
}

func (s *AuthService) publishTwoFactorCode(ctx context.Context, user *domain.User, method string, chatID int64, code string, ttl time.Duration) error {
	return s.producer.Publish(ctx, broker.ProduceOptions{
		Exchange:   "events_topic",
		RoutingKey: "auth.event.2fa",
	}, domain.TwoFactorCodeEvent{
		Channel:   method,
		Email:     user.Email,
		ChatID:    chatID,
		Username:  user.Username,
		Code:      code,
		TTL:       fmt.Sprintf("%d хвилин", int(ttl.Minutes())),
		ExpiresAt: time.Now().UTC().Add(ttl),
	})
}
