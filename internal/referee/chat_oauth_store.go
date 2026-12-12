package referee

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const chatOAuthAppsKey = "sa:chat:oauth:apps"

var (
	ErrInvalidChatOAuthCredentials  = errors.New("invalid chat OAuth credentials")
	ErrChatOAuthCredentialsNotFound = errors.New("chat OAuth credentials not found")
)

type ChatOAuthCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type chatOAuthRedis interface {
	HSet(ctx context.Context, key, field string, value any) error
	HGet(ctx context.Context, key, field string, dst any) (bool, error)
	HDel(ctx context.Context, key, field string) error
}

type ChatOAuthAppStore struct {
	redis chatOAuthRedis
	aead  cipher.AEAD
}

func NewChatOAuthAppStore(
	redis chatOAuthRedis,
	encryptionKey string,
) (*ChatOAuthAppStore, error) {
	if redis == nil {
		return nil, errors.New("Redis client is required")
	}

	key, err := hex.DecodeString(strings.TrimSpace(encryptionKey))
	if err != nil || len(key) != 32 {
		return nil, errors.New("CHAT_OAUTH_ENCRYPTION_KEY must be 64 hexadecimal characters")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create encryption cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create encryption AEAD: %w", err)
	}

	return &ChatOAuthAppStore{
		redis: redis,
		aead:  aead,
	}, nil
}

func (s *ChatOAuthAppStore) Save(
	ctx context.Context,
	userID int64,
	credentials ChatOAuthCredentials,
) error {
	if userID <= 0 ||
		strings.TrimSpace(credentials.ClientID) == "" ||
		strings.TrimSpace(credentials.ClientSecret) == "" ||
		len(credentials.ClientID) > 32 ||
		len(credentials.ClientSecret) > 256 {
		return ErrInvalidChatOAuthCredentials
	}

	plaintext, err := json.Marshal(credentials)
	if err != nil {
		return fmt.Errorf("encode chat OAuth credentials: %w", err)
	}

	encoded, err := s.encrypt(plaintext)
	if err != nil {
		return fmt.Errorf("encrypt chat OAuth credentials: %w", err)
	}

	if err := s.redis.HSet(
		ctx,
		chatOAuthAppsKey,
		strconv.FormatInt(userID, 10),
		encoded,
	); err != nil {
		return fmt.Errorf("save chat OAuth credentials: %w", err)
	}

	return nil
}

func (s *ChatOAuthAppStore) Get(
	ctx context.Context,
	userID int64,
) (ChatOAuthCredentials, error) {
	if userID <= 0 {
		return ChatOAuthCredentials{}, ErrInvalidChatOAuthCredentials
	}

	var encoded string

	found, err := s.redis.HGet(
		ctx,
		chatOAuthAppsKey,
		strconv.FormatInt(userID, 10),
		&encoded,
	)
	if err != nil {
		return ChatOAuthCredentials{}, fmt.Errorf("retrieve chat OAuth credentials: %w", err)
	}
	if !found {
		return ChatOAuthCredentials{}, ErrChatOAuthCredentialsNotFound
	}

	plaintext, err := s.decrypt(encoded)
	if err != nil {
		return ChatOAuthCredentials{}, errors.New("could not decrypt chat OAuth credentials")
	}

	var credentials ChatOAuthCredentials
	if err := json.Unmarshal(plaintext, &credentials); err != nil {
		return ChatOAuthCredentials{}, errors.New("stored chat OAuth credentials are corrupted")
	}

	return credentials, nil
}

func (s *ChatOAuthAppStore) Delete(
	ctx context.Context,
	userID int64,
) error {
	if userID <= 0 {
		return ErrInvalidChatOAuthCredentials
	}

	if err := s.redis.HDel(
		ctx,
		chatOAuthAppsKey,
		strconv.FormatInt(userID, 10),
	); err != nil {
		return fmt.Errorf("delete chat OAuth credentials: %w", err)
	}

	return nil
}
