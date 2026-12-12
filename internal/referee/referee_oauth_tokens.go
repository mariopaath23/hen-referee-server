package referee

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const refereeOAuthTokensKey = "sa:referee:oauth:tokens"

var ErrRefereeOAuthTokenNotFound = errors.New("referee OAuth token not found")

type RefereeOAuthTokens struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	OsuUserID    int64     `json:"user_id"`
}

type RefereeOAuthTokenStore struct {
	redis  chatOAuthRedis
	crypto *ChatOAuthAppStore
}

func NewRefereeOAuthTokenStore(
	redis chatOAuthRedis,
	encryptionKey string,
) (*RefereeOAuthTokenStore, error) {
	crypto, err := NewChatOAuthAppStore(redis, encryptionKey)
	if err != nil {
		return nil, err
	}

	return &RefereeOAuthTokenStore{
		redis:  redis,
		crypto: crypto,
	}, nil
}

func (s *RefereeOAuthTokenStore) Save(
	ctx context.Context,
	userID int64,
	tokens RefereeOAuthTokens,
) error {
	if userID <= 0 ||
		tokens.AccessToken == "" ||
		tokens.RefreshToken == "" ||
		tokens.ExpiresAt.IsZero() ||
		tokens.OsuUserID != userID {
		return errors.New("invalid referee OAuth tokens")
	}

	plaintext, err := json.Marshal(tokens)
	if err != nil {
		return fmt.Errorf("encode referee OAuth tokens: %w", err)
	}

	encrypted, err := s.crypto.encrypt(plaintext)
	if err != nil {
		return fmt.Errorf("encrypt referee OAuth tokens: %w", err)
	}

	if err := s.redis.HSet(
		ctx,
		refereeOAuthTokensKey,
		strconv.FormatInt(userID, 10),
		encrypted,
	); err != nil {
		return fmt.Errorf("save referee OAuth tokens: %w", err)
	}

	return nil
}

func (s *RefereeOAuthTokenStore) Get(
	ctx context.Context,
	userID int64,
) (RefereeOAuthTokens, error) {
	if userID <= 0 {
		return RefereeOAuthTokens{}, errors.New("invalid user ID")
	}

	var encrypted string

	found, err := s.redis.HGet(
		ctx,
		refereeOAuthTokensKey,
		strconv.FormatInt(userID, 10),
		&encrypted,
	)
	if err != nil {
		return RefereeOAuthTokens{}, fmt.Errorf("retrieve referee OAuth tokens: %w", err)
	}
	if !found {
		return RefereeOAuthTokens{}, ErrRefereeOAuthTokenNotFound
	}

	plaintext, err := s.crypto.decrypt(encrypted)
	if err != nil {
		return RefereeOAuthTokens{}, errors.New("could not decrypt referee OAuth tokens")
	}

	var tokens RefereeOAuthTokens
	if err := json.Unmarshal(plaintext, &tokens); err != nil {
		return RefereeOAuthTokens{}, errors.New("stored referee OAuth tokens are corrupted")
	}

	if tokens.OsuUserID != userID ||
		tokens.AccessToken == "" ||
		tokens.RefreshToken == "" ||
		tokens.ExpiresAt.IsZero() {
		return RefereeOAuthTokens{}, errors.New("stored referee OAuth tokens are invalid")
	}

	return tokens, nil
}

func (s *RefereeOAuthTokenStore) Delete(
	ctx context.Context,
	userID int64,
) error {
	if userID <= 0 {
		return errors.New("invalid user ID")
	}

	if err := s.redis.HDel(
		ctx,
		refereeOAuthTokensKey,
		strconv.FormatInt(userID, 10),
	); err != nil {
		return fmt.Errorf("delete referee OAuth tokens: %w", err)
	}

	return nil
}
