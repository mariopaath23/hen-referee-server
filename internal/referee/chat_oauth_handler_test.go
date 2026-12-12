package referee

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	testWebsiteUserID int64 = 123
	testChatUserID    int64 = 456
	testEncryptionKey       = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testRedirectURI         = "https://referee.example.com/chat/oauth/callback"
	testFrontendURL         = "https://sba-osu.web.id"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newTestChatOAuthHandler(t *testing.T) (*ChatOAuthHandler, *fakeChatOAuthRedis) {
	t.Helper()

	redis := newFakeChatOAuthRedis()

	apps, err := NewChatOAuthAppStore(redis, testEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}

	tokens, err := NewChatOAuthTokenStore(redis, testEncryptionKey)
	if err != nil {
		t.Fatal(err)
	}

	states, err := NewChatOAuthStateStore(redis)
	if err != nil {
		t.Fatal(err)
	}

	handler, err := NewChatOAuthHandler(apps, tokens, states, testRedirectURI, testFrontendURL)
	if err != nil {
		t.Fatal(err)
	}

	return handler, redis
}

func requestWithIdentity(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)

	ctx := context.WithValue(
		req.Context(),
		identityContextKey{},
		testWebsiteUserID,
	)

	return req.WithContext(ctx)
}

func jsonResponse(status int, value any) *http.Response {
	body, _ := json.Marshal(value)

	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(string(body))),
	}
}

func TestChatOAuthHandlerAuthorize(t *testing.T) {
	handler, redis := newTestChatOAuthHandler(t)

	err := handler.apps.Save(context.Background(), testWebsiteUserID, ChatOAuthCredentials{
		ClientID:     "12345",
		ClientSecret: "test-secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	req := requestWithIdentity(http.MethodGet, "/chat/oauth/authorize", nil)
	rec := httptest.NewRecorder()

	handler.Authorize(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, rec.Code, rec.Body.String())
	}

	var response struct {
		URL string `json:"url"`
	}

	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}

	authorizeURL, err := url.Parse(response.URL)
	if err != nil {
		t.Fatal(err)
	}

	if authorizeURL.Host != "osu.ppy.sh" {
		t.Fatalf("unexpected authorization host: %s", authorizeURL.Host)
	}

	query := authorizeURL.Query()

	if query.Get("client_id") != "12345" {
		t.Fatalf("unexpected client_id: %s", query.Get("client_id"))
	}

	if query.Get("redirect_uri") != testRedirectURI {
		t.Fatalf("unexpected redirect_uri: %s", query.Get("redirect_uri"))
	}

	if query.Get("response_type") != "code" {
		t.Fatalf("unexpected response_type: %s", query.Get("response_type"))
	}

	if query.Get("scope") != "chat.write" {
		t.Fatalf("unexpected scope: %s", query.Get("scope"))
	}

	state := query.Get("state")
	if len(state) != 64 {
		t.Fatalf("expected 64-character state, got %d characters", len(state))
	}

	states, err := NewChatOAuthStateStore(redis)
	if err != nil {
		t.Fatal(err)
	}

	userID, err := states.Consume(context.Background(), state)
	if err != nil {
		t.Fatal(err)
	}

	if userID != testWebsiteUserID {
		t.Fatalf("expected website user ID %d, got %d", testWebsiteUserID, userID)
	}
}

func TestChatOAuthHandlerAuthorizeWithoutApp(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	req := requestWithIdentity(http.MethodGet, "/chat/oauth/authorize", nil)
	rec := httptest.NewRecorder()

	handler.Authorize(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("expected status %d, got %d", http.StatusConflict, rec.Code)
	}
}

func TestChatOAuthHandlerCallbackSuccess(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	err := handler.apps.Save(context.Background(), testWebsiteUserID, ChatOAuthCredentials{
		ClientID:     "12345",
		ClientSecret: "test-secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	state, err := handler.states.Create(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	handler.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch {
			case req.URL.String() == "https://osu.ppy.sh/oauth/token":
				if req.Method != http.MethodPost {
					t.Errorf("expected POST token request, got %s", req.Method)
				}

				if err := req.ParseForm(); err != nil {
					t.Errorf("failed to parse token request form: %v", err)
				}

				if req.Form.Get("client_id") != "12345" {
					t.Errorf("unexpected client_id: %s", req.Form.Get("client_id"))
				}

				if req.Form.Get("client_secret") != "test-secret" {
					t.Errorf("unexpected client_secret: %s", req.Form.Get("client_secret"))
				}

				if req.Form.Get("code") != "test-code" {
					t.Errorf("unexpected authorization code: %s", req.Form.Get("code"))
				}

				if req.Form.Get("grant_type") != "authorization_code" {
					t.Errorf("unexpected grant_type: %s", req.Form.Get("grant_type"))
				}

				if req.Form.Get("redirect_uri") != testRedirectURI {
					t.Errorf("unexpected redirect_uri: %s", req.Form.Get("redirect_uri"))
				}

				return jsonResponse(http.StatusOK, map[string]any{
					"token_type":    "Bearer",
					"expires_in":    3600,
					"access_token":  "test-access-token",
					"refresh_token": "test-refresh-token",
				}), nil

			case req.URL.String() == "https://osu.ppy.sh/api/v2/me":
				if req.Method != http.MethodGet {
					t.Errorf("expected GET profile request, got %s", req.Method)
				}

				if req.Header.Get("Authorization") != "Bearer test-access-token" {
					t.Errorf("unexpected Authorization header: %s", req.Header.Get("Authorization"))
				}

				return jsonResponse(http.StatusOK, map[string]any{
					"id":       testChatUserID,
					"username": "dedicated-chat-account",
				}), nil

			default:
				return nil, errors.New("unexpected request: " + req.URL.String())
			}
		}),
	}

	req := httptest.NewRequest(
		http.MethodGet,
		"/chat/oauth/callback?code=test-code&state="+url.QueryEscape(state),
		nil,
	)
	rec := httptest.NewRecorder()

	handler.Callback(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected status %d, got %d: %s",
			http.StatusSeeOther, rec.Code, rec.Body.String())
	}

	if got := rec.Header().Get("Location"); got != testFrontendURL+"?chat_oauth=success" {
		t.Fatalf("unexpected redirect location: %s", got)
	}

	tokens, err := handler.tokens.Get(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	if tokens.OsuUserID != testChatUserID {
		t.Fatalf("expected chat osu! ID %d, got %d", testChatUserID, tokens.OsuUserID)
	}

	if tokens.OsuUserID == testWebsiteUserID {
		t.Fatal("chat account ID must be independent from website user ID")
	}

	if tokens.Username != "dedicated-chat-account" {
		t.Fatalf("unexpected username: %s", tokens.Username)
	}

	if tokens.AccessToken != "test-access-token" {
		t.Fatal("access token was not stored correctly")
	}

	if tokens.RefreshToken != "test-refresh-token" {
		t.Fatal("refresh token was not stored correctly")
	}

	if time.Until(tokens.ExpiresAt) <= 0 {
		t.Fatal("stored token is already expired")
	}
}

func TestChatOAuthHandlerCallbackRejectsInvalidState(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	req := httptest.NewRequest(
		http.MethodGet,
		"/chat/oauth/callback?code=test-code&state=invalid",
		nil,
	)
	rec := httptest.NewRecorder()

	handler.Callback(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected status %d, got %d: %s",
			http.StatusSeeOther, rec.Code, rec.Body.String())
	}

	if got := rec.Header().Get("Location"); got != testFrontendURL+"?chat_oauth=error" {
		t.Fatalf("unexpected redirect location: %s", got)
	}
}

func TestChatOAuthHandlerCallbackStateIsSingleUse(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	state, err := handler.states.Create(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	first, err := handler.states.Consume(context.Background(), state)
	if err != nil {
		t.Fatal(err)
	}

	if first != testWebsiteUserID {
		t.Fatalf("unexpected user ID: %d", first)
	}

	_, err = handler.states.Consume(context.Background(), state)
	if !errors.Is(err, ErrInvalidChatOAuthState) {
		t.Fatalf("expected ErrInvalidChatOAuthState, got %v", err)
	}
}

func TestChatOAuthHandlerCallbackOAuthDenied(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	state, err := handler.states.Create(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(
		http.MethodGet,
		"/chat/oauth/callback?error=access_denied&state="+url.QueryEscape(state),
		nil,
	)
	rec := httptest.NewRecorder()

	handler.Callback(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected status %d, got %d: %s",
			http.StatusSeeOther, rec.Code, rec.Body.String())
	}

	if got := rec.Header().Get("Location"); got != testFrontendURL+"?chat_oauth=denied" {
		t.Fatalf("unexpected redirect location: %s", got)
	}

	_, err = handler.states.Consume(context.Background(), state)
	if !errors.Is(err, ErrInvalidChatOAuthState) {
		t.Fatalf("expected state to be consumed, got %v", err)
	}
}

func TestChatOAuthHandlerStatusDisconnected(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	req := requestWithIdentity(http.MethodGet, "/chat/oauth/status", nil)
	rec := httptest.NewRecorder()

	handler.Status(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, rec.Code)
	}

	var response struct {
		Connected bool `json:"connected"`
	}

	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}

	if response.Connected {
		t.Fatal("expected disconnected status")
	}
}

func TestChatOAuthHandlerStatusConnected(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	err := handler.tokens.Save(context.Background(), testWebsiteUserID, ChatOAuthTokens{
		AccessToken:  "access",
		RefreshToken: "refresh",
		ExpiresAt:    time.Now().Add(time.Hour),
		OsuUserID:    testChatUserID,
		Username:     "dedicated-chat-account",
	})
	if err != nil {
		t.Fatal(err)
	}

	req := requestWithIdentity(http.MethodGet, "/chat/oauth/status", nil)
	rec := httptest.NewRecorder()

	handler.Status(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, rec.Code)
	}

	var response struct {
		Connected bool `json:"connected"`
		User      struct {
			ID       int64  `json:"id"`
			Username string `json:"username"`
		} `json:"user"`
	}

	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}

	if !response.Connected {
		t.Fatal("expected connected status")
	}

	if response.User.ID != testChatUserID {
		t.Fatalf("expected chat user ID %d, got %d", testChatUserID, response.User.ID)
	}

	if response.User.Username != "dedicated-chat-account" {
		t.Fatalf("unexpected username: %s", response.User.Username)
	}
}

func TestChatOAuthHandlerSaveApp(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	body := strings.NewReader(`{
		"client_id": "12345",
		"client_secret": "test-secret"
	}`)

	req := requestWithIdentity(http.MethodPut, "/chat/oauth/app", body)
	req.Header.Set("Content-Type", "application/json")

	rec := httptest.NewRecorder()
	handler.SaveApp(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected status %d, got %d: %s", http.StatusNoContent, rec.Code, rec.Body.String())
	}

	credentials, err := handler.apps.Get(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	if credentials.ClientID != "12345" {
		t.Fatalf("unexpected client ID: %s", credentials.ClientID)
	}

	if credentials.ClientSecret != "test-secret" {
		t.Fatal("client secret was not saved correctly")
	}
}

func TestChatOAuthHandlerDelete(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	if err := handler.apps.Save(context.Background(), testWebsiteUserID, ChatOAuthCredentials{
		ClientID:     "12345",
		ClientSecret: "test-secret",
	}); err != nil {
		t.Fatal(err)
	}

	if err := handler.tokens.Save(context.Background(), testWebsiteUserID, ChatOAuthTokens{
		AccessToken:  "access",
		RefreshToken: "refresh",
		ExpiresAt:    time.Now().Add(time.Hour),
		OsuUserID:    testChatUserID,
		Username:     "dedicated-chat-account",
	}); err != nil {
		t.Fatal(err)
	}

	req := requestWithIdentity(http.MethodDelete, "/chat/oauth", nil)
	rec := httptest.NewRecorder()

	handler.Delete(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected status %d, got %d: %s", http.StatusNoContent, rec.Code, rec.Body.String())
	}

	_, err := handler.apps.Get(context.Background(), testWebsiteUserID)
	if !errors.Is(err, ErrChatOAuthCredentialsNotFound) {
		t.Fatalf("expected app credentials to be deleted, got %v", err)
	}

	_, err = handler.tokens.Get(context.Background(), testWebsiteUserID)
	if !errors.Is(err, ErrChatOAuthTokenNotFound) {
		t.Fatalf("expected tokens to be deleted, got %v", err)
	}
}

func TestChatOAuthHandlerRequiresIdentity(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	tests := []struct {
		name    string
		method  string
		target  string
		handler http.HandlerFunc
	}{
		{"save app", http.MethodPut, "/chat/oauth/app", handler.SaveApp},
		{"authorize", http.MethodGet, "/chat/oauth/authorize", handler.Authorize},
		{"status", http.MethodGet, "/chat/oauth/status", handler.Status},
		{"delete", http.MethodDelete, "/chat/oauth", handler.Delete},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(test.method, test.target, strings.NewReader(`{}`))
			rec := httptest.NewRecorder()

			test.handler(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, rec.Code)
			}
		})
	}
}

func TestChatOAuthHandlerGetValidAccessToken(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	err := handler.tokens.Save(context.Background(), testWebsiteUserID, ChatOAuthTokens{
		AccessToken:  "existing-access",
		RefreshToken: "existing-refresh",
		ExpiresAt:    time.Now().Add(time.Hour),
		OsuUserID:    testChatUserID,
		Username:     "dedicated-chat-account",
	})
	if err != nil {
		t.Fatal(err)
	}

	handler.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			t.Fatal("unexpected refresh request for a valid token")
			return nil, nil
		}),
	}

	token, err := handler.getValidAccessToken(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	if token != "existing-access" {
		t.Fatalf("unexpected access token: %s", token)
	}
}

func TestChatOAuthHandlerRefreshAccessToken(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	err := handler.apps.Save(context.Background(), testWebsiteUserID, ChatOAuthCredentials{
		ClientID:     "12345",
		ClientSecret: "test-secret",
	})
	if err != nil {
		t.Fatal(err)
	}

	err = handler.tokens.Save(context.Background(), testWebsiteUserID, ChatOAuthTokens{
		AccessToken:  "old-access",
		RefreshToken: "old-refresh",
		ExpiresAt:    time.Now().Add(-time.Minute),
		OsuUserID:    testChatUserID,
		Username:     "dedicated-chat-account",
	})
	if err != nil {
		t.Fatal(err)
	}

	handler.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "https://osu.ppy.sh/oauth/token" {
				t.Fatalf("unexpected URL: %s", req.URL)
			}

			if req.Method != http.MethodPost {
				t.Fatalf("expected POST, got %s", req.Method)
			}

			if err := req.ParseForm(); err != nil {
				t.Fatal(err)
			}

			if req.Form.Get("grant_type") != "refresh_token" {
				t.Errorf("unexpected grant_type: %s", req.Form.Get("grant_type"))
			}

			if req.Form.Get("refresh_token") != "old-refresh" {
				t.Errorf("unexpected refresh token: %s", req.Form.Get("refresh_token"))
			}

			if req.Form.Get("client_id") != "12345" {
				t.Errorf("unexpected client ID: %s", req.Form.Get("client_id"))
			}

			if req.Form.Get("client_secret") != "test-secret" {
				t.Errorf("unexpected client secret: %s", req.Form.Get("client_secret"))
			}

			if req.Form.Get("scope") != "chat.write" {
				t.Errorf("unexpected scope: %s", req.Form.Get("scope"))
			}

			return jsonResponse(http.StatusOK, map[string]any{
				"token_type":    "Bearer",
				"expires_in":    86400,
				"access_token":  "new-access",
				"refresh_token": "new-refresh",
			}), nil
		}),
	}

	token, err := handler.getValidAccessToken(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	if token != "new-access" {
		t.Fatalf("expected new access token, got %s", token)
	}

	saved, err := handler.tokens.Get(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	if saved.AccessToken != "new-access" {
		t.Fatalf("access token was not updated: %s", saved.AccessToken)
	}

	if saved.RefreshToken != "new-refresh" {
		t.Fatalf("refresh token was not rotated: %s", saved.RefreshToken)
	}

	if saved.OsuUserID != testChatUserID {
		t.Fatalf("chat account ID changed: %d", saved.OsuUserID)
	}

	if saved.Username != "dedicated-chat-account" {
		t.Fatalf("chat username changed: %s", saved.Username)
	}

	if time.Until(saved.ExpiresAt) < 23*time.Hour {
		t.Fatal("refreshed token expiry was not updated")
	}
}

func TestChatOAuthHandlerRefreshAccessTokenFailure(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	if err := handler.apps.Save(context.Background(), testWebsiteUserID, ChatOAuthCredentials{
		ClientID:     "12345",
		ClientSecret: "test-secret",
	}); err != nil {
		t.Fatal(err)
	}

	if err := handler.tokens.Save(context.Background(), testWebsiteUserID, ChatOAuthTokens{
		AccessToken:  "old-access",
		RefreshToken: "old-refresh",
		ExpiresAt:    time.Now().Add(-time.Minute),
		OsuUserID:    testChatUserID,
		Username:     "dedicated-chat-account",
	}); err != nil {
		t.Fatal(err)
	}

	handler.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusUnauthorized, map[string]string{
				"error": "invalid_grant",
			}), nil
		}),
	}

	_, err := handler.getValidAccessToken(context.Background(), testWebsiteUserID)
	if err == nil {
		t.Fatal("expected refresh failure")
	}

	saved, err := handler.tokens.Get(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	if saved.AccessToken != "old-access" {
		t.Fatal("access token changed after failed refresh")
	}

	if saved.RefreshToken != "old-refresh" {
		t.Fatal("refresh token changed after failed refresh")
	}
}

func TestChatOAuthHandlerSendMessage(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	if err := handler.tokens.Save(context.Background(), testWebsiteUserID, ChatOAuthTokens{
		AccessToken:  "valid-access",
		RefreshToken: "valid-refresh",
		ExpiresAt:    time.Now().Add(time.Hour),
		OsuUserID:    testChatUserID,
		Username:     "dedicated-chat-account",
	}); err != nil {
		t.Fatal(err)
	}

	handler.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != "https://osu.ppy.sh/api/v2/chat/channels/987654/messages" {
				t.Fatalf("unexpected URL: %s", req.URL)
			}

			if req.Method != http.MethodPost {
				t.Fatalf("expected POST, got %s", req.Method)
			}

			if req.Header.Get("Authorization") != "Bearer valid-access" {
				t.Errorf("unexpected Authorization header: %s", req.Header.Get("Authorization"))
			}

			var payload struct {
				Message  string `json:"message"`
				IsAction bool   `json:"is_action"`
			}

			if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
				t.Fatal(err)
			}

			if payload.Message != "Hello from Sabung Ayam!" {
				t.Errorf("unexpected message: %s", payload.Message)
			}

			if !payload.IsAction {
				t.Error("expected is_action to be true")
			}

			return jsonResponse(http.StatusOK, map[string]any{
				"message": "sent",
			}), nil
		}),
	}

	body := strings.NewReader(`{
		"channel_id": 987654,
		"message": "Hello from Sabung Ayam!",
		"is_action": true
	}`)

	req := requestWithIdentity(http.MethodPost, "/chat/send", body)
	rec := httptest.NewRecorder()

	handler.SendMessage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s", http.StatusOK, rec.Code, rec.Body.String())
	}

	var response map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}

	if response["message"] != "sent" {
		t.Fatalf("unexpected response: %v", response)
	}
}

func TestChatOAuthHandlerSendMessageRejectsInvalidInput(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	tests := []struct {
		name string
		body string
	}{
		{
			name: "invalid JSON",
			body: `{invalid}`,
		},
		{
			name: "missing channel ID",
			body: `{"message":"hello"}`,
		},
		{
			name: "negative channel ID",
			body: `{"channel_id":-1,"message":"hello"}`,
		},
		{
			name: "empty message",
			body: `{"channel_id":123,"message":"   "}`,
		},
		{
			name: "message too long",
			body: `{"channel_id":123,"message":"` + strings.Repeat("a", 451) + `"}`,
		},
		{
			name: "unknown field",
			body: `{"channel_id":123,"message":"hello","extra":true}`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := requestWithIdentity(
				http.MethodPost,
				"/chat/send",
				strings.NewReader(test.body),
			)
			rec := httptest.NewRecorder()

			handler.SendMessage(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected status %d, got %d: %s",
					http.StatusBadRequest, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestChatOAuthHandlerSendMessageRejectsMissingIdentity(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	req := httptest.NewRequest(
		http.MethodPost,
		"/chat/send",
		strings.NewReader(`{"channel_id":123,"message":"hello"}`),
	)
	rec := httptest.NewRecorder()

	handler.SendMessage(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, rec.Code)
	}
}

func TestChatOAuthHandlerSendMessageWithoutConnectedAccount(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	req := requestWithIdentity(
		http.MethodPost,
		"/chat/send",
		strings.NewReader(`{"channel_id":123,"message":"hello"}`),
	)
	rec := httptest.NewRecorder()

	handler.SendMessage(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected status %d, got %d", http.StatusBadRequest, rec.Code)
	}
}

func TestChatOAuthHandlerSendMessageRejectedByOsu(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	if err := handler.tokens.Save(context.Background(), testWebsiteUserID, ChatOAuthTokens{
		AccessToken:  "valid-access",
		RefreshToken: "valid-refresh",
		ExpiresAt:    time.Now().Add(time.Hour),
		OsuUserID:    testChatUserID,
		Username:     "dedicated-chat-account",
	}); err != nil {
		t.Fatal(err)
	}

	handler.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return jsonResponse(http.StatusForbidden, map[string]string{
				"error": "forbidden",
			}), nil
		}),
	}

	req := requestWithIdentity(
		http.MethodPost,
		"/chat/send",
		strings.NewReader(`{"channel_id":123,"message":"hello"}`),
	)
	rec := httptest.NewRecorder()

	handler.SendMessage(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected status %d, got %d", http.StatusBadGateway, rec.Code)
	}
}

func TestChatOAuthHandlerSendMessageRefreshesToken(t *testing.T) {
	handler, _ := newTestChatOAuthHandler(t)

	if err := handler.apps.Save(context.Background(), testWebsiteUserID, ChatOAuthCredentials{
		ClientID:     "12345",
		ClientSecret: "test-secret",
	}); err != nil {
		t.Fatal(err)
	}

	if err := handler.tokens.Save(context.Background(), testWebsiteUserID, ChatOAuthTokens{
		AccessToken:  "old-access",
		RefreshToken: "old-refresh",
		ExpiresAt:    time.Now().Add(-time.Minute),
		OsuUserID:    testChatUserID,
		Username:     "dedicated-chat-account",
	}); err != nil {
		t.Fatal(err)
	}

	requestCount := 0

	handler.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			requestCount++

			switch requestCount {
			case 1:
				if req.URL.String() != "https://osu.ppy.sh/oauth/token" {
					t.Fatalf("expected token endpoint, got %s", req.URL)
				}

				if err := req.ParseForm(); err != nil {
					t.Fatal(err)
				}

				if req.Form.Get("refresh_token") != "old-refresh" {
					t.Errorf("unexpected refresh token: %s", req.Form.Get("refresh_token"))
				}

				return jsonResponse(http.StatusOK, map[string]any{
					"token_type":    "Bearer",
					"expires_in":    86400,
					"access_token":  "new-access",
					"refresh_token": "new-refresh",
				}), nil

			case 2:
				if req.URL.String() != "https://osu.ppy.sh/api/v2/chat/channels/123/messages" {
					t.Fatalf("unexpected message URL: %s", req.URL)
				}

				if req.Header.Get("Authorization") != "Bearer new-access" {
					t.Errorf("expected refreshed access token, got %s",
						req.Header.Get("Authorization"))
				}

				return jsonResponse(http.StatusOK, map[string]string{
					"message": "sent",
				}), nil

			default:
				t.Fatalf("unexpected HTTP request number %d", requestCount)
				return nil, nil
			}
		}),
	}

	req := requestWithIdentity(
		http.MethodPost,
		"/chat/send",
		strings.NewReader(`{"channel_id":123,"message":"hello"}`),
	)
	rec := httptest.NewRecorder()

	handler.SendMessage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d: %s",
			http.StatusOK, rec.Code, rec.Body.String())
	}

	if requestCount != 2 {
		t.Fatalf("expected 2 HTTP requests, got %d", requestCount)
	}

	saved, err := handler.tokens.Get(context.Background(), testWebsiteUserID)
	if err != nil {
		t.Fatal(err)
	}

	if saved.RefreshToken != "new-refresh" {
		t.Fatalf("expected rotated refresh token, got %s", saved.RefreshToken)
	}
}
