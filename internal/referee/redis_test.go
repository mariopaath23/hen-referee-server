package referee

import (
	"context"
	"testing"
	"time"
)

func TestRedisConnection(t *testing.T) {
	client, err := NewRedisClientFromEnv()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	if err := client.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	t.Log("Redis connection successful")
}
