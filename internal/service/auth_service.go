package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"auth-service/internal/domain"
	"auth-service/pkg/broker"
	"auth-service/pkg/jwt"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type AuthService struct {
	repo              domain.IAuthRepository
	verifyStore       domain.VerificationStore
	interactionClient domain.InteractionClient
	producer          broker.Producer
	jwtManager        *jwt.Manager
}

func NewAuthService(
	repo domain.IAuthRepository,
	verifyStore domain.VerificationStore,
	interactionClient domain.InteractionClient,
	producer broker.Producer,
	jwtManager *jwt.Manager,
) *AuthService {
	return &AuthService{
		repo:              repo,
		verifyStore:       verifyStore,
		interactionClient: interactionClient,
		producer:          producer,
		jwtManager:        jwtManager,
	}
}

func (s *AuthService) SendCode(ctx context.Context, input domain.SendCodeInput) (int, error) {
	email := strings.ToLower(strings.TrimSpace(input.Email))
	const cooldownSeconds = 60

	exists, err := s.repo.ExistsByEmail(ctx, email)
	if err != nil {
		return 0, err
	}
	if exists {
		return 0, domain.ErrUserAlreadyExist
	}

	allowed, err := s.verifyStore.SetCooldown(ctx, email, cooldownSeconds*time.Second)
	if err != nil {
		return 0, err
	}
	if !allowed {
		return 0, domain.ErrRateLimitExceeded
	}

	code, err := generateNumericCode(6)
	if err != nil {
		return 0, err
	}

	if err := s.verifyStore.SaveCode(ctx, email, code, 10*time.Minute); err != nil {
		return 0, err
	}

	// Отправляем событие в очередь для notification-service
	err = s.producer.Publish(ctx, broker.ProduceOptions{
		Exchange:   "events_topic",
		RoutingKey: "auth.event.verify_email",
	}, map[string]string{
		"email": email,
		"code":  code,
		"ttl":   "10 хвилин",
	})
	if err != nil {
		return 0, fmt.Errorf("publish verification email event: %w", err)
	}

	return cooldownSeconds, nil
}

func (s *AuthService) VerifyCode(ctx context.Context, input domain.VerifyCodeInput) (string, error) {
	email := strings.ToLower(strings.TrimSpace(input.Email))

	if err := s.verifyStore.VerifyAndConsumeCode(ctx, email, input.Code); err != nil {
		return "", err
	}

	regToken := uuid.NewString()
	if err := s.verifyStore.SaveRegistrationToken(ctx, regToken, email, 15*time.Minute); err != nil {
		return "", err
	}

	return regToken, nil
}

func (s *AuthService) Register(ctx context.Context, input domain.RegisterInput, userAgent, clientIP string) (*domain.User, *domain.TokenPair, error) {
	verifiedEmail, err := s.verifyStore.ConsumeRegistrationToken(ctx, input.RegistrationToken)
	if err != nil {
		return nil, nil, err
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, nil, err
	}

	userID, err := uuid.NewV7()
	if err != nil {
		return nil, nil, err
	}

	user := &domain.User{
		ID:           userID,
		Username:     strings.TrimSpace(input.Username),
		Email:        verifiedEmail,
		PasswordHash: string(hashedPassword),
		Role:         domain.RoleUser,
	}

	if err := s.repo.CreateUser(ctx, user); err != nil {
		return nil, nil, err
	}

	err = s.interactionClient.CreateProfile(ctx, domain.CreateProfileRequest{
		UserID:    user.ID,
		Username:  user.Username,
		Email:     user.Email,
		FirstName: input.FirstName,
		LastName:  input.LastName,
	})
	if err != nil {
		if delErr := s.repo.DeleteUser(context.Background(), user.ID); delErr != nil {
			slog.Error("failed to rollback user after interaction failure", "userID", user.ID, "err", delErr)
		}
		return nil, nil, fmt.Errorf("create user profile in interaction service: %w", err)
	}

	pair, err := s.createSession(ctx, user, userAgent, clientIP)
	return user, pair, err
}

func (s *AuthService) Login(ctx context.Context, input domain.LoginInput, userAgent, clientIP string) (*domain.LoginResult, error) {
	user, err := s.repo.GetUserByEmail(ctx, input.Email)
	if err != nil {
		return nil, fmt.Errorf("неправильний email або пароль: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(input.Password)); err != nil {
		slog.Debug("Service.Login:", "user.PasswordHash", user.PasswordHash, "input.Password", input.Password)
		return nil, fmt.Errorf("неправильний email або пароль: %w", err)
	}

	cfg, err := s.repo.GetTwoFactorConfig(ctx, user.ID)
	if err != nil && !errors.Is(err, domain.ErrTwoFactorConfigNotFound) {
		return nil, err
	}

	// Двофакторна аутентифікація увімкнута — надсилаємо код на пошту і не видаємо токени ще.
	if cfg != nil && cfg.IsEnabled {
		return s.initiateTwoFactorLogin(ctx, user)
	}

	pair, err := s.createSession(ctx, user, userAgent, clientIP)
	if err != nil {
		return nil, err
	}

	return &domain.LoginResult{
		User:          user,
		Tokens:        pair,
		RequiresTwoFA: false,
	}, nil
}

func (s *AuthService) Logout(ctx context.Context, refreshToken string) error {
	hash := s.hashToken(refreshToken)
	session, err := s.repo.GetSessionByTokenHash(ctx, hash)
	if err != nil {
		return nil
	}
	return s.repo.DeleteSession(ctx, session.ID)
}

func (s *AuthService) ChangePassword(ctx context.Context, userID uuid.UUID, input *domain.ChangePasswordInput) error {
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(input.CurrentPassword)); err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return domain.ErrWrongPassword
		}
		return err
	}

	if input.CurrentPassword == input.NewPassword {
		return domain.ErrSamePassword
	}

	hashPassword, err := bcrypt.GenerateFromPassword([]byte(input.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	return s.repo.ChangePassword(ctx, userID, string(hashPassword))
}

func (s *AuthService) RefreshTokens(ctx context.Context, refreshToken string, userAgent, clientIP string) (*domain.TokenPair, error) {
	hash := s.hashToken(refreshToken)

	session, err := s.repo.GetSessionByTokenHash(ctx, hash)
	if err != nil {
		return nil, fmt.Errorf("недійсний refresh токен: %v", err)
	}

	if session.ExpiresAt.Before(time.Now()) {
		_ = s.repo.DeleteSession(ctx, session.ID)
		return nil, fmt.Errorf("термін дії refresh токена вичерпано: %v", err)
	}

	user, err := s.repo.GetUserByID(ctx, session.UserID)
	if err != nil {
		return nil, fmt.Errorf("користувача не знайдено: %v", err)
	}

	_ = s.repo.DeleteSession(ctx, session.ID)

	return s.createSession(ctx, user, userAgent, clientIP)
}

func (s *AuthService) GetProfile(ctx context.Context, userID uuid.UUID) (*domain.User, error) {
	return s.repo.GetUserByID(ctx, userID)
}

func (s *AuthService) RevokeOtherSessions(ctx context.Context, userID, currentSessionID uuid.UUID) error {
	err := s.repo.DeleteAllExceptSessions(ctx, userID, currentSessionID)
	if err != nil {
		return err
	}

	return nil
}

func (s *AuthService) createSession(ctx context.Context, user *domain.User, userAgent, clientIP string) (*domain.TokenPair, error) {
	sessionID, _ := uuid.NewV7()

	rawRefreshToken, _ := uuid.NewV7()

	session := &domain.Session{
		ID:        sessionID,
		UserID:    user.ID,
		TokenHash: s.hashToken(rawRefreshToken.String()),
		UserAgent: userAgent,
		ClientIP:  clientIP,
		ExpiresAt: time.Now().Add(30 * 24 * time.Hour),
	}

	if err := s.repo.CreateSession(ctx, session); err != nil {
		return nil, err
	}

	accessToken, err := s.jwtManager.Generate(user.ID.String(), user.Role, sessionID.String())
	if err != nil {
		return nil, err
	}

	return &domain.TokenPair{
		AccessToken:  accessToken,
		RefreshToken: rawRefreshToken.String(),
	}, nil
}

func (s *AuthService) hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
