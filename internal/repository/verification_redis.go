package repository

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"auth-service/internal/domain"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	maxCodeAttempts = 5

	// реєстрація / відновлення паролю
	cooldownPrefix = "auth:reg:cooldown"
	codePrefix     = "auth:reg:code"
	attemptsPrefix = "auth:reg:attempts"
	tokenPrefix    = "auth:reg:token"

	// Двофакторна аутентифікація (код при вході) — зв'язано з sessionID
	twoFactorSessionPrefix = "auth:2fa:session"
	twoFactorCodePrefix    = "auth:2fa:code"

	// підтвердження увімкнення Двофакторної аутентифікації — зв'язано з userID
	twoFactorPendingPrefix = "auth:2fa:pending"
	twoFactorPendingCode   = "auth:2fa:pending:code"
	twoFactorPendingMethod = "auth:2fa:pending:method"
)

type VerificationStore struct {
	rdb *redis.Client
}

func NewVerificationStore(rdb *redis.Client) *VerificationStore {
	return &VerificationStore{rdb: rdb}
}

func (s *VerificationStore) SetCooldown(ctx context.Context, email string, ttl time.Duration) (bool, error) {
	key := fmt.Sprintf("%s:%s", cooldownPrefix, email)
	return s.rdb.SetNX(ctx, key, "1", ttl).Result()
}

func (s *VerificationStore) SaveCode(ctx context.Context, email, code string, ttl time.Duration) error {
	codeKey := fmt.Sprintf("%s:%s", codePrefix, email)
	attemptsKey := fmt.Sprintf("%s:%s", attemptsPrefix, email)

	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, codeKey, code, ttl)
	pipe.Set(ctx, attemptsKey, 0, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *VerificationStore) VerifyAndConsumeCode(ctx context.Context, email, code string) error {
	codeKey := fmt.Sprintf("%s:%s", codePrefix, email)
	attemptsKey := fmt.Sprintf("%s:%s", attemptsPrefix, email)

	storedCode, err := s.rdb.Get(ctx, codeKey).Result()
	if errors.Is(err, redis.Nil) {
		return domain.ErrInvalidCode
	}
	if err != nil {
		return err
	}

	attemptsStr, _ := s.rdb.Get(ctx, attemptsKey).Result()
	attempts, _ := strconv.Atoi(attemptsStr)
	if attempts >= maxCodeAttempts {
		s.rdb.Del(ctx, codeKey, attemptsKey)
		return domain.ErrTooManyAttempts
	}

	if storedCode != code {
		s.rdb.Incr(ctx, attemptsKey)
		return domain.ErrInvalidCode
	}

	s.rdb.Del(ctx, codeKey, attemptsKey)
	return nil
}

func (s *VerificationStore) SaveRegistrationToken(ctx context.Context, token, email string, ttl time.Duration) error {
	key := fmt.Sprintf("%s:%s", tokenPrefix, token)
	return s.rdb.Set(ctx, key, email, ttl).Err()
}

func (s *VerificationStore) ConsumeRegistrationToken(ctx context.Context, token string) (string, error) {
	key := fmt.Sprintf("%s:%s", tokenPrefix, token)
	// GETDEL атомарно получает значение и удаляет ключ (Redis 6.2+)
	email, err := s.rdb.GetDel(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", domain.ErrInvalidRegToken
	}
	if err != nil {
		return "", err
	}
	return email, nil
}

// --- Двофакторна аутентифікація (код при вході) ---

func (s *VerificationStore) SetTwoFactorSession(ctx context.Context, sessionID string, userID uuid.UUID, ttl time.Duration) error {
	key := fmt.Sprintf("%s:%s", twoFactorSessionPrefix, sessionID)
	return s.rdb.Set(ctx, key, userID.String(), ttl).Err()
}

func (s *VerificationStore) GetTwoFactorSessionUserID(ctx context.Context, sessionID string) (uuid.UUID, error) {
	key := fmt.Sprintf("%s:%s", twoFactorSessionPrefix, sessionID)

	idStr, err := s.rdb.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return uuid.Nil, domain.ErrInvalidTwoFactorSession
	}
	if err != nil {
		return uuid.Nil, err
	}

	return uuid.Parse(idStr)
}

func (s *VerificationStore) SaveTwoFactorCode(ctx context.Context, sessionID, code string, ttl time.Duration) error {
	codeKey := fmt.Sprintf("%s:%s", twoFactorCodePrefix, sessionID)
	attemptsKey := fmt.Sprintf("%s:attempts:%s", twoFactorCodePrefix, sessionID)

	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, codeKey, code, ttl)
	pipe.Set(ctx, attemptsKey, 0, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *VerificationStore) VerifyAndConsumeTwoFactorCode(ctx context.Context, sessionID, code string) error {
	codeKey := fmt.Sprintf("%s:%s", twoFactorCodePrefix, sessionID)
	attemptsKey := fmt.Sprintf("%s:attempts:%s", twoFactorCodePrefix, sessionID)

	storedCode, err := s.rdb.Get(ctx, codeKey).Result()
	if errors.Is(err, redis.Nil) {
		return domain.ErrInvalidTwoFactorCode
	}
	if err != nil {
		return err
	}

	attemptsStr, _ := s.rdb.Get(ctx, attemptsKey).Result()
	attempts, _ := strconv.Atoi(attemptsStr)
	if attempts >= maxCodeAttempts {
		s.rdb.Del(ctx, codeKey, attemptsKey)
		return domain.ErrTooManyTwoFactorAttempts
	}

	if storedCode != code {
		s.rdb.Incr(ctx, attemptsKey)
		return domain.ErrInvalidTwoFactorCode
	}

	s.rdb.Del(ctx, codeKey, attemptsKey)
	return nil
}

func (s *VerificationStore) DeleteTwoFactorSession(ctx context.Context, sessionID string) error {
	keys := []string{
		fmt.Sprintf("%s:%s", twoFactorSessionPrefix, sessionID),
		fmt.Sprintf("%s:%s", twoFactorCodePrefix, sessionID),
		fmt.Sprintf("%s:attempts:%s", twoFactorCodePrefix, sessionID),
	}
	s.rdb.Del(ctx, keys...)
	return nil
}

// --- Підтвердження увімкнення Двофакторної аутентифікації ---

func (s *VerificationStore) SetTwoFactorPending(ctx context.Context, userID uuid.UUID, ttl time.Duration) error {
	key := fmt.Sprintf("%s:%s", twoFactorPendingPrefix, userID.String())
	return s.rdb.Set(ctx, key, "1", ttl).Err()
}

func (s *VerificationStore) SaveTwoFactorPendingCode(ctx context.Context, userID uuid.UUID, code string, ttl time.Duration) error {
	key := fmt.Sprintf("%s:%s", twoFactorPendingCode, userID.String())
	attemptsKey := fmt.Sprintf("%s:attempts:%s", twoFactorPendingCode, userID.String())

	// Новий код — новий лічильник спроб
	pipe := s.rdb.Pipeline()
	pipe.Set(ctx, key, code, ttl)
	pipe.Set(ctx, attemptsKey, 0, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *VerificationStore) SaveTwoFactorPendingMethod(ctx context.Context, userID uuid.UUID, method string, ttl time.Duration) error {
	key := fmt.Sprintf("%s:%s", twoFactorPendingMethod, userID.String())
	return s.rdb.Set(ctx, key, method, ttl).Err()
}

func (s *VerificationStore) GetTwoFactorPending(ctx context.Context, userID uuid.UUID) (code, method string, ok bool, err error) {
	userIDStr := userID.String()
	flagKey := fmt.Sprintf("%s:%s", twoFactorPendingPrefix, userIDStr)
	codeKey := fmt.Sprintf("%s:%s", twoFactorPendingCode, userIDStr)
	methodKey := fmt.Sprintf("%s:%s", twoFactorPendingMethod, userIDStr)

	flag, err := s.rdb.Get(ctx, flagKey).Result()
	if errors.Is(err, redis.Nil) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if flag != "1" {
		return "", "", false, nil
	}

	code, err = s.rdb.Get(ctx, codeKey).Result()
	if errors.Is(err, redis.Nil) {
		// Код вже видалено після вичерпання спроб
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	method, err = s.rdb.Get(ctx, methodKey).Result()
	if err != nil {
		return "", "", false, err
	}

	return code, method, true, nil
}

func (s *VerificationStore) VerifyTwoFactorPendingCode(ctx context.Context, userID uuid.UUID, code string) error {
	key := fmt.Sprintf("%s:%s", twoFactorPendingCode, userID.String())
	attemptsKey := fmt.Sprintf("%s:attempts:%s", twoFactorPendingCode, userID.String())

	storedCode, err := s.rdb.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return domain.ErrInvalidTwoFactorCode
	}
	if err != nil {
		return err
	}

	attemptsStr, _ := s.rdb.Get(ctx, attemptsKey).Result()
	attempts, _ := strconv.Atoi(attemptsStr)
	if attempts >= maxCodeAttempts {
		s.rdb.Del(ctx, key, attemptsKey)
		return domain.ErrTooManyTwoFactorAttempts
	}

	if storedCode != code {
		_ = s.rdb.Incr(ctx, attemptsKey)
		return domain.ErrInvalidTwoFactorCode
	}

	s.rdb.Del(ctx, key, attemptsKey)
	return nil
}

func (s *VerificationStore) DeleteTwoFactorPending(ctx context.Context, userID uuid.UUID) error {
	userIDStr := userID.String()
	keys := []string{
		fmt.Sprintf("%s:%s", twoFactorPendingPrefix, userIDStr),
		fmt.Sprintf("%s:%s", twoFactorPendingCode, userIDStr),
		fmt.Sprintf("%s:%s", twoFactorPendingMethod, userIDStr),
	}
	s.rdb.Del(ctx, keys...)
	return nil
}
