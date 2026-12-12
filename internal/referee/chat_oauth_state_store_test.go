package referee

import (
	"context"
	"errors"
	"testing"
	"time"
)

func newTestChatOAuthStateStore(
	t *testing.T,
) (*ChatOAuthStateStore, *fakeChatOAuthRedis) {
	t.Helper()

	redis := newFakeChatOAuthRedis()

	store, err := NewChatOAuthStateStore(redis)
	if err != nil {
		t.Fatal(err)
	}

	return store, redis
}

func TestChatOAuthStateStoreCreateAndConsume(t *testing.T) {
	ctx := context.Background()
	store, _ := newTestChatOAuthStateStore(t)

	state, err := store.Create(ctx, 123)
	if err != nil {
		t.Fatal(err)
	}

	if len(state) != 64 {
		t.Fatalf("state length = %d, want 64", len(state))
	}

	userID, err := store.Consume(ctx, state)
	if err != nil {
		t.Fatal(err)
	}

	if userID != 123 {
		t.Fatalf("user ID = %d, want 123", userID)
	}
}

func TestChatOAuthStateStoreStateIsSingleUse(t *testing.T) {
	ctx := context.Background()
	store, _ := newTestChatOAuthStateStore(t)

	state, err := store.Create(ctx, 123)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := store.Consume(ctx, state); err != nil {
		t.Fatal(err)
	}

	_, err = store.Consume(ctx, state)
	if !errors.Is(err, ErrInvalidChatOAuthState) {
		t.Fatalf("got error %v, want invalid state", err)
	}
}

func TestChatOAuthStateStoreRejectsInvalidState(t *testing.T) {
	store, _ := newTestChatOAuthStateStore(t)

	tests := []struct {
		name  string
		state string
	}{
		{"empty", ""},
		{"too short", "abcd"},
		{"too long", string(make([]byte, 65))},
		{"invalid hex", "zz" + string(make([]byte, 62))},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := store.Consume(context.Background(), tt.state)
			if !errors.Is(err, ErrInvalidChatOAuthState) {
				t.Fatalf("got error %v, want invalid state", err)
			}
		})
	}
}

func TestChatOAuthStateStoreRejectsExpiredState(t *testing.T) {
	ctx := context.Background()
	store, redis := newTestChatOAuthStateStore(t)

	state, err := store.Create(ctx, 123)
	if err != nil {
		t.Fatal(err)
	}

	key := chatOAuthStatePrefix + state
	entry := redis.states[key]
	entry.expiresAt = time.Now().Add(-time.Second)
	redis.states[key] = entry

	_, err = store.Consume(ctx, state)
	if !errors.Is(err, ErrInvalidChatOAuthState) {
		t.Fatalf("got error %v, want invalid state", err)
	}
}

func TestChatOAuthStateStoreRejectsInvalidUserID(t *testing.T) {
	store, _ := newTestChatOAuthStateStore(t)

	for _, userID := range []int64{0, -1} {
		if _, err := store.Create(context.Background(), userID); err == nil {
			t.Fatalf("expected user ID %d to be rejected", userID)
		}
	}
}
