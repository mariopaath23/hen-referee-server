package referee

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type RedisClient struct {
	url        string
	token      string
	httpClient *http.Client
}

func NewRedisClient(redisURL, token string) (*RedisClient, error) {
	redisURL = strings.TrimRight(strings.TrimSpace(redisURL), "/")
	token = strings.TrimSpace(token)

	if redisURL == "" || token == "" {
		return nil, errors.New("Redis URL and token are required")
	}

	parsedURL, err := url.Parse(redisURL)
	if err != nil {
		return nil, fmt.Errorf("invalid Redis URL: %w", err)
	}

	if parsedURL.Scheme != "https" || parsedURL.Host == "" {
		return nil, errors.New("Redis URL must be a valid HTTPS URL")
	}

	return &RedisClient{
		url:   redisURL,
		token: token,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}, nil
}

func NewRedisClientFromEnv() (*RedisClient, error) {
	redisURL := os.Getenv("REDIS_GATEWAY_URL")
	token := os.Getenv("REDIS_GATEWAY_TOKEN")

	return NewRedisClient(redisURL, token)
}

type redisResponse struct {
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

func (r *RedisClient) command(
	ctx context.Context,
	args ...any,
) (json.RawMessage, error) {
	body, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("encode Redis command: %w", err)
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		r.url,
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, fmt.Errorf("create Redis request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute Redis command: %w", err)
	}
	defer resp.Body.Close()

	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("read Redis response: %w", err)
	}

	if len(responseBody) > 1<<20 {
		return nil, errors.New("Redis response exceeds 1 MB limit")
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf(
			"Redis HTTP error: status=%d body=%s",
			resp.StatusCode,
			string(responseBody),
		)
	}

	var result redisResponse
	if err := json.Unmarshal(responseBody, &result); err != nil {
		return nil, fmt.Errorf("decode Redis response: %w", err)
	}

	if result.Error != "" {
		return nil, fmt.Errorf("Redis command error: %s", result.Error)
	}

	if result.Result == nil {
		return json.RawMessage("null"), nil
	}

	return result.Result, nil
}

func decodeStringResult(raw json.RawMessage) (string, bool, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", false, nil
	}

	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", false, fmt.Errorf("decode Redis string: %w", err)
	}

	return value, true, nil
}

func (r *RedisClient) Ping(ctx context.Context) error {
	result, err := r.command(ctx, "PING")
	if err != nil {
		return err
	}

	value, found, err := decodeStringResult(result)
	if err != nil {
		return err
	}

	if !found || value != "PONG" {
		return fmt.Errorf("unexpected Redis PING response: %s", result)
	}

	return nil
}

func (r *RedisClient) HGet(
	ctx context.Context,
	key string,
	field string,
	dst any,
) (bool, error) {
	result, err := r.command(ctx, "HGET", key, field)
	if err != nil {
		return false, err
	}

	value, found, err := decodeStringResult(result)
	if err != nil || !found {
		return found, err
	}

	if err := json.Unmarshal([]byte(value), dst); err != nil {
		return false, fmt.Errorf("decode Redis hash value: %w", err)
	}

	return true, nil
}

func (r *RedisClient) HSet(
	ctx context.Context,
	key string,
	field string,
	value any,
) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode Redis hash value: %w", err)
	}

	_, err = r.command(ctx, "HSET", key, field, string(encoded))
	return err
}

func (r *RedisClient) HDel(
	ctx context.Context,
	key string,
	field string,
) error {
	_, err := r.command(ctx, "HDEL", key, field)
	return err
}

func (r *RedisClient) SetNX(
	ctx context.Context,
	key string,
	value any,
	ttl time.Duration,
) (bool, error) {
	if ttl <= 0 {
		return false, errors.New("Redis TTL must be positive")
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return false, fmt.Errorf("encode Redis value: %w", err)
	}

	seconds := int64(ttl / time.Second)
	if ttl%time.Second != 0 {
		seconds++
	}
	if seconds < 1 {
		seconds = 1
	}

	result, err := r.command(
		ctx,
		"SET",
		key,
		string(encoded),
		"NX",
		"EX",
		seconds,
	)
	if err != nil {
		return false, err
	}

	valueResult, found, err := decodeStringResult(result)
	if err != nil {
		return false, err
	}

	return found && valueResult == "OK", nil
}

func (r *RedisClient) GetDel(
	ctx context.Context,
	key string,
	dst any,
) (bool, error) {
	result, err := r.command(ctx, "GETDEL", key)
	if err != nil {
		return false, err
	}

	value, found, err := decodeStringResult(result)
	if err != nil || !found {
		return found, err
	}

	if err := json.Unmarshal([]byte(value), dst); err != nil {
		return false, fmt.Errorf("decode Redis value: %w", err)
	}

	return true, nil
}
