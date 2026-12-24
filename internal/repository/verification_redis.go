package repository

import (
	"context"
	"encoding/json"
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

	// прив'язка Telegram: токен -> userID і userID -> чинний токен (зберігаються хеші)
	telegramLinkPrefix     = "auth:2fa:telegram:link"
	telegramLinkUserPrefix = "auth:2fa:telegram:user"

	// Обмеження на користувача: новий вхід не обнуляє лічильник невдалих кодів
	twoFactorCooldown   = "auth:2fa:cooldown"
	twoFactorUserFails  = "auth:2fa:fails"
	maxUserCodeFails    = 10
	userCodeFailsWindow = 15 * time.Minute

	// Відповіді consumeCodeScript; 1 — невірний код
	codeAccepted        = 0
	codeTooManyAttempts = 2
)

// Перевірка і лічильники мають бути однією атомарною операцією, інакше паралельні запити обходять ліміт.
// KEYS: код, спроби для цього коду, невдалі спроби користувача.
// ARGV: введений код, ліміт на код, ліміт на користувача, вікно ліміту користувача в секундах.
var consumeCodeScript = redis.NewScript(`
local stored = redis.call('GET', KEYS[1])
if not stored then
	return 1
end

if tonumber(redis.call('GET', KEYS[3]) or '0') >= tonumber(ARGV[3]) then
	return 2
end

if stored == ARGV[1] then
	redis.call('DEL', KEYS[1], KEYS[2], KEYS[3])
	return 0
end

if redis.call('INCR', KEYS[3]) == 1 then
	redis.call('EXPIRE', KEYS[3], ARGV[4])
end

if redis.call('INCR', KEYS[2]) >= tonumber(ARGV[2]) then
	redis.call('DEL', KEYS[1], KEYS[2])
	return 2
end

return 1
`)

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

func (s *VerificationStore) VerifyAndConsumeTwoFactorCode(ctx context.Context, sessionID string, userID uuid.UUID, code string) error {
	return s.consumeTwoFactorCode(ctx,
		fmt.Sprintf("%s:%s", twoFactorCodePrefix, sessionID),
		fmt.Sprintf("%s:attempts:%s", twoFactorCodePrefix, sessionID),
		userID, code,
	)
}

func (s *VerificationStore) consumeTwoFactorCode(ctx context.Context, codeKey, attemptsKey string, userID uuid.UUID, code string) error {
	userFailsKey := fmt.Sprintf("%s:%s", twoFactorUserFails, userID)

	result, err := consumeCodeScript.Run(ctx, s.rdb,
		[]string{codeKey, attemptsKey, userFailsKey},
		code, maxCodeAttempts, maxUserCodeFails, int(userCodeFailsWindow.Seconds()),
	).Int()
	if err != nil {
		return err
	}

	switch result {
	case codeAccepted:
		return nil
	case codeTooManyAttempts:
		return domain.ErrTooManyTwoFactorAttempts
	default:
		return domain.ErrInvalidTwoFactorCode
	}
}

func (s *VerificationStore) AcquireTwoFactorSend(ctx context.Context, userID uuid.UUID, cooldown time.Duration) (bool, error) {
	return s.rdb.SetNX(ctx, fmt.Sprintf("%s:%s", twoFactorCooldown, userID), "1", cooldown).Result()
}

func (s *VerificationStore) ReleaseTwoFactorSend(ctx context.Context, userID uuid.UUID) error {
	return s.rdb.Del(ctx, fmt.Sprintf("%s:%s", twoFactorCooldown, userID)).Err()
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

func (s *VerificationStore) SaveTwoFactorPending(ctx context.Context, userID uuid.UUID, pending domain.TwoFactorPending, code string, ttl time.Duration) error {
	value, err := json.Marshal(pending)
	if err != nil {
		return err
	}

	// Новий код — новий лічильник спроб
	pipe := s.rdb.TxPipeline()
	pipe.Set(ctx, fmt.Sprintf("%s:%s", twoFactorPendingPrefix, userID), value, ttl)
	pipe.Set(ctx, fmt.Sprintf("%s:%s", twoFactorPendingCode, userID), code, ttl)
	pipe.Set(ctx, fmt.Sprintf("%s:attempts:%s", twoFactorPendingCode, userID), 0, ttl)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *VerificationStore) GetTwoFactorPending(ctx context.Context, userID uuid.UUID) (*domain.TwoFactorPending, error) {
	// Код видаляється після вичерпання спроб — тоді підтверджувати вже нічого
	codeExists, err := s.rdb.Exists(ctx, fmt.Sprintf("%s:%s", twoFactorPendingCode, userID)).Result()
	if err != nil {
		return nil, err
	}
	if codeExists == 0 {
		return nil, domain.ErrTwoFactorSetupNotPending
	}

	value, err := s.rdb.Get(ctx, fmt.Sprintf("%s:%s", twoFactorPendingPrefix, userID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, domain.ErrTwoFactorSetupNotPending
	}
	if err != nil {
		return nil, err
	}

	pending := &domain.TwoFactorPending{}
	if err := json.Unmarshal(value, pending); err != nil {
		return nil, err
	}
	return pending, nil
}

func (s *VerificationStore) VerifyTwoFactorPendingCode(ctx context.Context, userID uuid.UUID, code string) error {
	return s.consumeTwoFactorCode(ctx,
		fmt.Sprintf("%s:%s", twoFactorPendingCode, userID),
		fmt.Sprintf("%s:attempts:%s", twoFactorPendingCode, userID),
		userID, code,
	)
}

// --- Прив'язка Telegram ---

func (s *VerificationStore) SaveTelegramLink(ctx context.Context, userID uuid.UUID, tokenHash string, ttl time.Duration) error {
	pipe := s.rdb.TxPipeline()
	pipe.Set(ctx, fmt.Sprintf("%s:%s", telegramLinkPrefix, tokenHash), userID.String(), ttl)
	pipe.Set(ctx, fmt.Sprintf("%s:%s", telegramLinkUserPrefix, userID), tokenHash, ttl)
	_, err := pipe.Exec(ctx)
	return err
}

// ConsumeTelegramLink приймає лише останнє видане користувачу посилання, і лише один раз.
func (s *VerificationStore) ConsumeTelegramLink(ctx context.Context, tokenHash string) (uuid.UUID, error) {
	idStr, err := s.rdb.GetDel(ctx, fmt.Sprintf("%s:%s", telegramLinkPrefix, tokenHash)).Result()
	if errors.Is(err, redis.Nil) {
		return uuid.Nil, domain.ErrInvalidTelegramLink
	}
	if err != nil {
		return uuid.Nil, err
	}

	currentHash, err := s.rdb.Get(ctx, fmt.Sprintf("%s:%s", telegramLinkUserPrefix, idStr)).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return uuid.Nil, err
	}
	if currentHash != tokenHash {
		return uuid.Nil, domain.ErrInvalidTelegramLink
	}

	return uuid.Parse(idStr)
}

func (s *VerificationStore) ReleaseTelegramLink(ctx context.Context, userID uuid.UUID) error {
	return s.rdb.Del(ctx, fmt.Sprintf("%s:%s", telegramLinkUserPrefix, userID)).Err()
}

func (s *VerificationStore) HasTelegramLink(ctx context.Context, userID uuid.UUID) (bool, error) {
	count, err := s.rdb.Exists(ctx, fmt.Sprintf("%s:%s", telegramLinkUserPrefix, userID)).Result()
	return count > 0, err
}

// ResetTwoFactorSetup: без запису користувача старе посилання ConsumeTelegramLink уже не прийме.
func (s *VerificationStore) ResetTwoFactorSetup(ctx context.Context, userID uuid.UUID) error {
	return s.rdb.Del(ctx,
		fmt.Sprintf("%s:%s", twoFactorPendingPrefix, userID),
		fmt.Sprintf("%s:%s", twoFactorPendingCode, userID),
		fmt.Sprintf("%s:attempts:%s", twoFactorPendingCode, userID),
		fmt.Sprintf("%s:%s", telegramLinkUserPrefix, userID),
	).Err()
}
