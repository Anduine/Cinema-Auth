package repository

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"auth-service/internal/domain"

	"github.com/redis/go-redis/v9"
)

const (
	maxCodeAttempts = 5
	cooldownPrefix  = "auth:reg:cooldown"
	codePrefix      = "auth:reg:code"
	attemptsPrefix  = "auth:reg:attempts"
	tokenPrefix     = "auth:reg:token"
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
