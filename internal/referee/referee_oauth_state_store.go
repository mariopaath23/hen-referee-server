package referee

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	refereeOAuthStatePrefix = "sa:referee:oauth:state:"
	refereeOAuthStateTTL    = 10 * time.Minute
)

var ErrInvalidRefereeOAuthState = errors.New("invalid or expired referee OAuth state")

type RefereeOAuthState struct {
	UserID    int64     `json:"user_id"`
	ClientID  string    `json:"client_id"`
	CreatedAt time.Time `json:"created_at"`
}

type RefereeOAuthStateStore struct {
	redis chatOAuthStateRedis
}

func NewRefereeOAuthStateStore(redis chatOAuthStateRedis) (*RefereeOAuthStateStore, error) {
	if redis == nil {
		return nil, errors.New("Redis client is required")
	}

	return &RefereeOAuthStateStore{redis: redis}, nil
}

func (s *RefereeOAuthStateStore) Create(
	ctx context.Context,
	userID int64,
	clientID string,
) (string, error) {
	if userID <= 0 || clientID == "" {
		return "", errors.New("invalid referee OAuth state parameters")
	}

	for range 3 {
		randomBytes := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, randomBytes); err != nil {
			return "", fmt.Errorf("generate referee OAuth state: %w", err)
		}

		state := hex.EncodeToString(randomBytes)

		value := RefereeOAuthState{
			UserID:    userID,
			ClientID:  clientID,
			CreatedAt: time.Now().UTC(),
		}

		created, err := s.redis.SetNX(
			ctx,
			refereeOAuthStatePrefix+state,
			value,
			refereeOAuthStateTTL,
		)
		if err != nil {
			return "", fmt.Errorf("store referee OAuth state: %w", err)
		}

		if created {
			return state, nil
		}
	}

	return "", errors.New("could not generate unique referee OAuth state")
}

func (s *RefereeOAuthStateStore) Consume(
	ctx context.Context,
	state string,
) (RefereeOAuthState, error) {
	if len(state) != 64 {
		return RefereeOAuthState{}, ErrInvalidRefereeOAuthState
	}

	if _, err := hex.DecodeString(state); err != nil {
		return RefereeOAuthState{}, ErrInvalidRefereeOAuthState
	}

	var value RefereeOAuthState

	found, err := s.redis.GetDel(
		ctx,
		refereeOAuthStatePrefix+state,
		&value,
	)
	if err != nil {
		return RefereeOAuthState{}, fmt.Errorf("consume referee OAuth state: %w", err)
	}

	if !found ||
		value.UserID <= 0 ||
		value.ClientID == "" ||
		value.CreatedAt.IsZero() {
		return RefereeOAuthState{}, ErrInvalidRefereeOAuthState
	}

	if time.Since(value.CreatedAt) > refereeOAuthStateTTL {
		return RefereeOAuthState{}, ErrInvalidRefereeOAuthState
	}

	return value, nil
}
