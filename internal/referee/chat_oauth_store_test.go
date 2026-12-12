package referee

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

type fakeOAuthState struct {
	value     string
	expiresAt time.Time
}

type fakeChatOAuthRedis struct {
	data   map[string]map[string]string
	states map[string]fakeOAuthState
}

func newFakeChatOAuthRedis() *fakeChatOAuthRedis {
	return &fakeChatOAuthRedis{
		data:   make(map[string]map[string]string),
		states: make(map[string]fakeOAuthState),
	}
}

func (r *fakeChatOAuthRedis) SetNX(
	_ context.Context,
	key string,
	value any,
	ttl time.Duration,
) (bool, error) {
	if existing, ok := r.states[key]; ok && time.Now().Before(existing.expiresAt) {
		return false, nil
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return false, err
	}

	r.states[key] = fakeOAuthState{
		value:     string(encoded),
		expiresAt: time.Now().Add(ttl),
	}

	return true, nil
}

func (r *fakeChatOAuthRedis) GetDel(
	_ context.Context,
	key string,
	dst any,
) (bool, error) {
	state, ok := r.states[key]
	if !ok || !time.Now().Before(state.expiresAt) {
		delete(r.states, key)
		return false, nil
	}

	delete(r.states, key)

	return true, json.Unmarshal([]byte(state.value), dst)
}

func (r *fakeChatOAuthRedis) HSet(_ context.Context, key, field string, value any) error {
	if r.data[key] == nil {
		r.data[key] = make(map[string]string)
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}

	r.data[key][field] = string(encoded)
	return nil
}

func (r *fakeChatOAuthRedis) HGet(_ context.Context, key, field string, dst any) (bool, error) {
	value, ok := r.data[key][field]
	if !ok {
		return false, nil
	}

	return true, json.Unmarshal([]byte(value), dst)
}

func (r *fakeChatOAuthRedis) HDel(
	_ context.Context,
	key, field string,
) error {
	delete(r.data[key], field)
	return nil
}

func newTestChatOAuthStore(t *testing.T) (*ChatOAuthAppStore, *fakeChatOAuthRedis) {
	t.Helper()

	redis := newFakeChatOAuthRedis()

	store, err := NewChatOAuthAppStore(
		redis,
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	)
	if err != nil {
		t.Fatal(err)
	}

	return store, redis
}

func TestChatOAuthAppStoreSaveAndGet(t *testing.T) {
	ctx := context.Background()
	store, redis := newTestChatOAuthStore(t)

	want := ChatOAuthCredentials{
		ClientID:     "12345",
		ClientSecret: "test-secret",
	}

	if err := store.Save(ctx, 123, want); err != nil {
		t.Fatal(err)
	}

	var stored string
	if err := json.Unmarshal(
		mustMarshal(t, redis.data[chatOAuthAppsKey]["123"]),
		&stored,
	); err != nil {
		t.Fatal(err)
	}

	if stored == "" || stored == want.ClientSecret {
		t.Fatal("credentials were not encrypted")
	}

	got, err := store.Get(ctx, 123)
	if err != nil {
		t.Fatal(err)
	}

	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestChatOAuthAppStoreUserIsolation(t *testing.T) {
	ctx := context.Background()
	store, _ := newTestChatOAuthStore(t)

	first := ChatOAuthCredentials{"111", "first-secret"}
	second := ChatOAuthCredentials{"222", "second-secret"}

	if err := store.Save(ctx, 100, first); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, 200, second); err != nil {
		t.Fatal(err)
	}

	gotFirst, err := store.Get(ctx, 100)
	if err != nil || gotFirst != first {
		t.Fatalf("first user: got %+v, err %v", gotFirst, err)
	}

	gotSecond, err := store.Get(ctx, 200)
	if err != nil || gotSecond != second {
		t.Fatalf("second user: got %+v, err %v", gotSecond, err)
	}
}

func TestChatOAuthAppStoreDelete(t *testing.T) {
	ctx := context.Background()
	store, _ := newTestChatOAuthStore(t)

	if err := store.Save(ctx, 123, ChatOAuthCredentials{
		ClientID: "12345", ClientSecret: "secret",
	}); err != nil {
		t.Fatal(err)
	}

	if err := store.Delete(ctx, 123); err != nil {
		t.Fatal(err)
	}

	_, err := store.Get(ctx, 123)
	if !errors.Is(err, ErrChatOAuthCredentialsNotFound) {
		t.Fatalf("got error %v, want credentials not found", err)
	}
}

func TestChatOAuthAppStoreRejectsInvalidCredentials(t *testing.T) {
	store, _ := newTestChatOAuthStore(t)

	tests := []struct {
		name        string
		userID      int64
		credentials ChatOAuthCredentials
	}{
		{"zero user", 0, ChatOAuthCredentials{"123", "secret"}},
		{"negative user", -1, ChatOAuthCredentials{"123", "secret"}},
		{"empty client ID", 123, ChatOAuthCredentials{"", "secret"}},
		{"empty secret", 123, ChatOAuthCredentials{"123", ""}},
		{"long client ID", 123, ChatOAuthCredentials{string(make([]byte, 33)), "secret"}},
		{"long secret", 123, ChatOAuthCredentials{"123", string(make([]byte, 257))}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := store.Save(context.Background(), tt.userID, tt.credentials)
			if !errors.Is(err, ErrInvalidChatOAuthCredentials) {
				t.Fatalf("got error %v, want invalid credentials", err)
			}
		})
	}
}

func TestChatOAuthAppStoreRejectsTamperedData(t *testing.T) {
	ctx := context.Background()
	store, redis := newTestChatOAuthStore(t)

	if err := store.Save(ctx, 123, ChatOAuthCredentials{
		ClientID: "12345", ClientSecret: "secret",
	}); err != nil {
		t.Fatal(err)
	}

	redis.data[chatOAuthAppsKey]["123"] = "00" + redis.data[chatOAuthAppsKey]["123"][2:]

	_, err := store.Get(ctx, 123)
	if err == nil {
		t.Fatal("expected tampered ciphertext to be rejected")
	}
}

func TestChatOAuthAppStoreRejectsWrongEncryptionKey(t *testing.T) {
	redis := newFakeChatOAuthRedis()

	first, err := NewChatOAuthAppStore(
		redis,
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := first.Save(context.Background(), 123, ChatOAuthCredentials{
		ClientID: "12345", ClientSecret: "secret",
	}); err != nil {
		t.Fatal(err)
	}

	second, err := NewChatOAuthAppStore(
		redis,
		"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
	)
	if err != nil {
		t.Fatal(err)
	}

	_, err = second.Get(context.Background(), 123)
	if err == nil {
		t.Fatal("expected decryption with wrong key to fail")
	}
}

func TestChatOAuthAppStoreRejectsInvalidEncryptionKey(t *testing.T) {
	redis := newFakeChatOAuthRedis()

	_, err := NewChatOAuthAppStore(redis, "invalid")
	if err == nil {
		t.Fatal("expected invalid encryption key to fail")
	}
}

func mustMarshal(t *testing.T, value any) []byte {
	t.Helper()

	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}

	return encoded
}
