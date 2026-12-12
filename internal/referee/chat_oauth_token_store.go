package referee

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
)

const chatOAuthTokensKey = "sa:chat:oauth:tokens"

var ErrChatOAuthTokenNotFound = errors.New("chat OAuth token not found")

type ChatOAuthTokens struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	OsuUserID    int64     `json:"user_id"`
	Username     string    `json:"username"`
}

type ChatOAuthTokenStore struct {
	redis  chatOAuthRedis
	crypto *ChatOAuthAppStore
}

func NewChatOAuthTokenStore(
	redis chatOAuthRedis,
	encryptionKey string,
) (*ChatOAuthTokenStore, error) {
	crypto, err := NewChatOAuthAppStore(redis, encryptionKey)
	if err != nil {
		return nil, err
	}

	return &ChatOAuthTokenStore{
		redis:  redis,
		crypto: crypto,
	}, nil
}

func (s *ChatOAuthTokenStore) Save(
	ctx context.Context,
	userID int64,
	tokens ChatOAuthTokens,
) error {
	if userID <= 0 ||
		tokens.AccessToken == "" ||
		tokens.RefreshToken == "" ||
		tokens.ExpiresAt.IsZero() ||
		tokens.OsuUserID <= 0 ||
		tokens.Username == "" {
		return errors.New("invalid chat OAuth tokens")
	}

	plaintext, err := json.Marshal(tokens)
	if err != nil {
		return fmt.Errorf("encode chat OAuth tokens: %w", err)
	}

	encrypted, err := s.crypto.encrypt(plaintext)
	if err != nil {
		return fmt.Errorf("encrypt chat OAuth tokens: %w", err)
	}

	if err := s.redis.HSet(
		ctx,
		chatOAuthTokensKey,
		strconv.FormatInt(userID, 10),
		encrypted,
	); err != nil {
		return fmt.Errorf("save chat OAuth tokens: %w", err)
	}

	return nil
}

func (s *ChatOAuthTokenStore) Get(
	ctx context.Context,
	userID int64,
) (ChatOAuthTokens, error) {
	if userID <= 0 {
		return ChatOAuthTokens{}, errors.New("invalid user ID")
	}

	var encrypted string

	found, err := s.redis.HGet(
		ctx,
		chatOAuthTokensKey,
		strconv.FormatInt(userID, 10),
		&encrypted,
	)
	if err != nil {
		return ChatOAuthTokens{}, fmt.Errorf("retrieve chat OAuth tokens: %w", err)
	}
	if !found {
		return ChatOAuthTokens{}, ErrChatOAuthTokenNotFound
	}

	plaintext, err := s.crypto.decrypt(encrypted)
	if err != nil {
		return ChatOAuthTokens{}, fmt.Errorf("decrypt chat OAuth tokens: %w", err)
	}

	var tokens ChatOAuthTokens
	if err := json.Unmarshal(plaintext, &tokens); err != nil {
		return ChatOAuthTokens{}, errors.New("stored chat OAuth tokens are corrupted")
	}

	return tokens, nil
}

func (s *ChatOAuthTokenStore) Delete(
	ctx context.Context,
	userID int64,
) error {
	if userID <= 0 {
		return errors.New("invalid user ID")
	}

	if err := s.redis.HDel(
		ctx,
		chatOAuthTokensKey,
		strconv.FormatInt(userID, 10),
	); err != nil {
		return fmt.Errorf("delete chat OAuth tokens: %w", err)
	}

	return nil
}

func (s *ChatOAuthAppStore) encrypt(plaintext []byte) (string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := s.aead.Seal(nil, nonce, plaintext, nil)

	stored := append(nonce, ciphertext...)
	return hex.EncodeToString(stored), nil
}

func (s *ChatOAuthAppStore) decrypt(encoded string) ([]byte, error) {
	data, err := hex.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("invalid encrypted data")
	}

	nonceSize := s.aead.NonceSize()
	if len(data) < nonceSize {
		return nil, errors.New("invalid encrypted data")
	}

	return s.aead.Open(nil, data[:nonceSize], data[nonceSize:], nil)
}
