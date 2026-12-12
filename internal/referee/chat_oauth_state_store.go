package referee

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"
)

const (
	chatOAuthStatePrefix = "sa:chat:oauth:state:"
	chatOAuthStateTTL    = 10 * time.Minute
)

var ErrInvalidChatOAuthState = errors.New("invalid or expired chat OAuth state")

type ChatOAuthState struct {
	UserID    int64     `json:"user_id"`
	CreatedAt time.Time `json:"created_at"`
}

type chatOAuthStateRedis interface {
	SetNX(ctx context.Context, key string, value any, ttl time.Duration) (bool, error)
	GetDel(ctx context.Context, key string, dst any) (bool, error)
}

type ChatOAuthStateStore struct {
	redis chatOAuthStateRedis
}

func NewChatOAuthStateStore(redis chatOAuthStateRedis) (*ChatOAuthStateStore, error) {
	if redis == nil {
		return nil, errors.New("Redis client is required")
	}

	return &ChatOAuthStateStore{redis: redis}, nil
}

func (s *ChatOAuthStateStore) Create(
	ctx context.Context,
	userID int64,
) (string, error) {
	if userID <= 0 {
		return "", errors.New("invalid user ID")
	}

	for range 3 {
		randomBytes := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, randomBytes); err != nil {
			return "", fmt.Errorf("generate OAuth state: %w", err)
		}

		state := hex.EncodeToString(randomBytes)

		value := ChatOAuthState{
			UserID:    userID,
			CreatedAt: time.Now().UTC(),
		}

		created, err := s.redis.SetNX(
			ctx,
			chatOAuthStatePrefix+state,
			value,
			chatOAuthStateTTL,
		)
		if err != nil {
			return "", fmt.Errorf("store OAuth state: %w", err)
		}

		if created {
			return state, nil
		}
	}

	return "", errors.New("could not generate unique OAuth state")
}

func (s *ChatOAuthStateStore) Consume(
	ctx context.Context,
	state string,
) (int64, error) {
	if len(state) != 64 {
		return 0, ErrInvalidChatOAuthState
	}

	if _, err := hex.DecodeString(state); err != nil {
		return 0, ErrInvalidChatOAuthState
	}

	var value ChatOAuthState

	found, err := s.redis.GetDel(
		ctx,
		chatOAuthStatePrefix+state,
		&value,
	)
	if err != nil {
		return 0, fmt.Errorf("consume OAuth state: %w", err)
	}

	if !found || value.UserID <= 0 || value.CreatedAt.IsZero() {
		return 0, ErrInvalidChatOAuthState
	}

	if time.Since(value.CreatedAt) > chatOAuthStateTTL {
		return 0, ErrInvalidChatOAuthState
	}

	return value.UserID, nil
}

func (s *ChatOAuthStateStore) DeleteUserStates(
	ctx context.Context,
	userID int64,
) error {
	if userID <= 0 {
		return errors.New("invalid user ID")
	}

	// Redis state keys expire automatically.
	// No key scan is needed when disconnecting an account.
	_ = strconv.FormatInt(userID, 10)

	return nil
}
