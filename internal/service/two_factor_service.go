package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"auth-service/internal/domain"
	"auth-service/pkg/broker"

	"github.com/google/uuid"
)

const (
	twoFactorSessionTTL = 5 * time.Minute  // час життя сесії перевірки коду при вході
	twoFactorPendingTTL = 10 * time.Minute // час життя підтвердження увімкнення Двофакторної аутентифікації
)

func (s *AuthService) VerifyTwoFactor(ctx context.Context, sessionID, code, userAgent, clientIP string) (*domain.User, *domain.TokenPair, error) {
	userID, err := s.verifyStore.GetTwoFactorSessionUserID(ctx, sessionID)
	if err != nil {
		return nil, nil, domain.ErrInvalidTwoFactorSession
	}

	if err := s.verifyStore.VerifyAndConsumeTwoFactorCode(ctx, sessionID, code); err != nil {
		if errors.Is(err, domain.ErrTooManyTwoFactorAttempts) {
			return nil, nil, domain.ErrTooManyTwoFactorAttempts
		}
		return nil, nil, domain.ErrInvalidTwoFactorCode
	}

	// Сесію більше не потрібна — видаляємо.
	_ = s.verifyStore.DeleteTwoFactorSession(ctx, sessionID)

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

func (s *AuthService) UpdateTwoFactorConfig(ctx context.Context, userID uuid.UUID, input domain.UpdateTwoFactorConfigInput) (*domain.TwoFactorConfig, error) {
	cfg := &domain.TwoFactorConfig{
		UserID:    userID,
		IsEnabled: input.IsEnabled,
		Method:    input.Method,
	}

	if input.IsEnabled {
		// Увімкнення вимагає підтвердження доступу до пошти кодом.
		user, err := s.repo.GetUserByID(ctx, userID)
		if err != nil {
			return nil, err
		}

		code, err := generateNumericCode(6)
		if err != nil {
			return nil, err
		}

		if err := s.verifyStore.SetTwoFactorPending(ctx, userID, twoFactorPendingTTL); err != nil {
			return nil, err
		}
		if err := s.verifyStore.SaveTwoFactorPendingCode(ctx, userID, code, twoFactorPendingTTL); err != nil {
			return nil, err
		}
		if err := s.verifyStore.SaveTwoFactorPendingMethod(ctx, userID, input.Method, twoFactorPendingTTL); err != nil {
			return nil, err
		}

		if err := s.publishTwoFactorCode(ctx, user.Email, user.Username, code, "10 хвилин"); err != nil {
			return nil, err
		}

		// Конфіг ще не увімкнено в БД — очікує підтвердження коду.
		return &domain.TwoFactorConfig{
			UserID:    userID,
			IsEnabled: false,
			Method:    input.Method,
		}, nil
	}

	// Вимкнення — оновлюємо одразу.
	if err := s.repo.UpsertTwoFactorConfig(ctx, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (s *AuthService) VerifyTwoFactorSetup(ctx context.Context, userID uuid.UUID, code string) (*domain.TwoFactorConfig, error) {
	_, pendingMethod, ok, err := s.verifyStore.GetTwoFactorPending(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, domain.ErrTwoFactorSetupNotPending
	}

	if err := s.verifyStore.VerifyTwoFactorPendingCode(ctx, userID, code); err != nil {
		return nil, err
	}

	cfg := &domain.TwoFactorConfig{
		UserID:    userID,
		IsEnabled: true,
		Method:    pendingMethod,
	}
	if err := s.repo.UpsertTwoFactorConfig(ctx, cfg); err != nil {
		return nil, err
	}

	_ = s.verifyStore.DeleteTwoFactorPending(ctx, userID)

	slog.Debug("Two-factor authentication enabled", "userID", userID, "method", pendingMethod)

	return cfg, nil
}

// initiateTwoFactorLogin генерує код, зберігає сесію в Redis, надсилає подію на пошту
// і повертає результат, що вимагає введення коду.
func (s *AuthService) initiateTwoFactorLogin(ctx context.Context, user *domain.User) (*domain.LoginResult, error) {
	sessionID, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	sid := sessionID.String()

	code, err := generateNumericCode(6)
	if err != nil {
		return nil, err
	}

	if err := s.verifyStore.SetTwoFactorSession(ctx, sid, user.ID, twoFactorSessionTTL); err != nil {
		return nil, err
	}
	if err := s.verifyStore.SaveTwoFactorCode(ctx, sid, code, twoFactorSessionTTL); err != nil {
		return nil, err
	}

	if err := s.publishTwoFactorCode(ctx, user.Email, user.Username, code, "5 хвилин"); err != nil {
		return nil, err
	}

	return &domain.LoginResult{
		User:           user,
		RequiresTwoFA:  true,
		TwoFASessionID: sid,
		TTLSeconds:     int(twoFactorSessionTTL.Seconds()),
	}, nil
}

func generateNumericCode(length int) (string, error) {
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(length)), nil)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", length, n), nil
}

func (s *AuthService) publishTwoFactorCode(ctx context.Context, email, username, code, ttl string) error {
	return s.producer.Publish(ctx, broker.ProduceOptions{
		Exchange:   "events_topic",
		RoutingKey: "auth.event.2fa",
	}, map[string]string{
		"email":    email,
		"username": username,
		"code":     code,
		"ttl":      ttl,
	})
}
