package referee

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const refereeOAuthAppsKey = "sa:referee:oauth:apps"

var (
	ErrInvalidRefereeOAuthCredentials  = errors.New("invalid referee OAuth credentials")
	ErrRefereeOAuthCredentialsNotFound = errors.New("referee OAuth credentials not found")
)

type RefereeOAuthCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type RefereeOAuthAppStore struct {
	redis  chatOAuthRedis
	crypto *ChatOAuthAppStore
}

func NewRefereeOAuthAppStore(
	redis chatOAuthRedis,
	encryptionKey string,
) (*RefereeOAuthAppStore, error) {
	crypto, err := NewChatOAuthAppStore(redis, encryptionKey)
	if err != nil {
		return nil, err
	}

	return &RefereeOAuthAppStore{
		redis:  redis,
		crypto: crypto,
	}, nil
}

func (s *RefereeOAuthAppStore) Save(
	ctx context.Context,
	userID int64,
	credentials RefereeOAuthCredentials,
) error {
	credentials.ClientID = strings.TrimSpace(credentials.ClientID)

	if userID <= 0 ||
		credentials.ClientID == "" ||
		strings.TrimSpace(credentials.ClientSecret) == "" ||
		len(credentials.ClientID) > 32 ||
		len(credentials.ClientSecret) > 256 {
		return ErrInvalidRefereeOAuthCredentials
	}

	plaintext, err := json.Marshal(credentials)
	if err != nil {
		return fmt.Errorf("encode referee OAuth credentials: %w", err)
	}

	encrypted, err := s.crypto.encrypt(plaintext)
	if err != nil {
		return fmt.Errorf("encrypt referee OAuth credentials: %w", err)
	}

	if err := s.redis.HSet(
		ctx,
		refereeOAuthAppsKey,
		strconv.FormatInt(userID, 10),
		encrypted,
	); err != nil {
		return fmt.Errorf("save referee OAuth credentials: %w", err)
	}

	return nil
}

func (s *RefereeOAuthAppStore) Get(
	ctx context.Context,
	userID int64,
) (RefereeOAuthCredentials, error) {
	if userID <= 0 {
		return RefereeOAuthCredentials{}, ErrInvalidRefereeOAuthCredentials
	}

	var encrypted string

	found, err := s.redis.HGet(
		ctx,
		refereeOAuthAppsKey,
		strconv.FormatInt(userID, 10),
		&encrypted,
	)
	if err != nil {
		return RefereeOAuthCredentials{}, fmt.Errorf("retrieve referee OAuth credentials: %w", err)
	}
	if !found {
		return RefereeOAuthCredentials{}, ErrRefereeOAuthCredentialsNotFound
	}

	plaintext, err := s.crypto.decrypt(encrypted)
	if err != nil {
		return RefereeOAuthCredentials{}, errors.New("could not decrypt referee OAuth credentials")
	}

	var credentials RefereeOAuthCredentials
	if err := json.Unmarshal(plaintext, &credentials); err != nil {
		return RefereeOAuthCredentials{}, errors.New("stored referee OAuth credentials are corrupted")
	}

	if credentials.ClientID == "" || credentials.ClientSecret == "" {
		return RefereeOAuthCredentials{}, ErrInvalidRefereeOAuthCredentials
	}

	return credentials, nil
}

func (s *RefereeOAuthAppStore) Delete(
	ctx context.Context,
	userID int64,
) error {
	if userID <= 0 {
		return ErrInvalidRefereeOAuthCredentials
	}

	if err := s.redis.HDel(
		ctx,
		refereeOAuthAppsKey,
		strconv.FormatInt(userID, 10),
	); err != nil {
		return fmt.Errorf("delete referee OAuth credentials: %w", err)
	}

	return nil
}
