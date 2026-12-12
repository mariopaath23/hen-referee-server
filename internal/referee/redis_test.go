package referee

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestRedisIntegration(t *testing.T) {
	client, err := NewRedisClientFromEnv()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Test connectivity.
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("Redis PING failed: %v", err)
	}

	t.Log("Redis connection successful")

	// Use unique keys to avoid interfering with other tests.
	prefix := fmt.Sprintf("sa:test:referee:%d", time.Now().UnixNano())
	hashKey := prefix + ":hash"
	stateKey := prefix + ":state"

	defer func() {
		_ = client.HDel(context.Background(), hashKey, "test-user")
		var ignored any
		_, _ = client.GetDel(context.Background(), stateKey, &ignored)
	}()

	// 2. Test HSET.
	expected := map[string]string{
		"username": "test-referee",
		"scope":    "chat.write",
	}

	if err := client.HSet(ctx, hashKey, "test-user", expected); err != nil {
		t.Fatalf("Redis HSET failed: %v", err)
	}

	// 3. Test HGET.
	var actual map[string]string
	found, err := client.HGet(ctx, hashKey, "test-user", &actual)
	if err != nil {
		t.Fatalf("Redis HGET failed: %v", err)
	}
	if !found {
		t.Fatal("Redis HGET did not find the stored value")
	}
	if actual["username"] != expected["username"] ||
		actual["scope"] != expected["scope"] {
		t.Fatalf("unexpected HGET result: got %v, want %v", actual, expected)
	}

	t.Log("Redis HSET and HGET successful")

	// 4. Test HDEL.
	if err := client.HDel(ctx, hashKey, "test-user"); err != nil {
		t.Fatalf("Redis HDEL failed: %v", err)
	}

	found, err = client.HGet(ctx, hashKey, "test-user", &actual)
	if err != nil {
		t.Fatalf("Redis HGET after HDEL failed: %v", err)
	}
	if found {
		t.Fatal("Redis HDEL did not remove the field")
	}

	t.Log("Redis HDEL successful")

	// 5. Test SET NX EX.
	state := map[string]string{
		"state": "test-oauth-state",
	}

	created, err := client.SetNX(ctx, stateKey, state, 60*time.Second)
	if err != nil {
		t.Fatalf("Redis SET NX EX failed: %v", err)
	}
	if !created {
		t.Fatal("Redis SET NX EX did not create the key")
	}

	// Attempt to create the same key again.
	created, err = client.SetNX(ctx, stateKey, state, 60*time.Second)
	if err != nil {
		t.Fatalf("Redis second SET NX EX failed: %v", err)
	}
	if created {
		t.Fatal("Redis SET NX EX overwrote an existing key")
	}

	t.Log("Redis SET NX EX successful")

	// 6. Test GETDEL.
	var retrieved map[string]string
	found, err = client.GetDel(ctx, stateKey, &retrieved)
	if err != nil {
		t.Fatalf("Redis GETDEL failed: %v", err)
	}
	if !found {
		t.Fatal("Redis GETDEL did not find the stored key")
	}
	if retrieved["state"] != state["state"] {
		t.Fatalf("unexpected GETDEL result: got %v, want %v", retrieved, state)
	}

	// Verify the key was consumed.
	found, err = client.GetDel(ctx, stateKey, &retrieved)
	if err != nil {
		t.Fatalf("Redis second GETDEL failed: %v", err)
	}
	if found {
		t.Fatal("Redis GETDEL did not consume the key")
	}

	t.Log("Redis GETDEL successful")
}
