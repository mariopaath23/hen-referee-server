package referee

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	AuthorizeURL = "https://osu.ppy.sh/oauth/authorize"
	TokenURL     = "https://osu.ppy.sh/oauth/token"
	MeURL        = "https://osu.ppy.sh/api/v2/me"
)

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	TokenType    string `json:"token_type"`
}

type osuProfile struct {
	ID int64 `json:"id"`
}

type TokenManager struct {
	clientID     string
	clientSecret string
	ownerID      int64
	redirectURI  string
	httpClient   *http.Client

	store        *RefereeOAuthTokenStore
	mu           sync.RWMutex
	accessToken  string
	refreshToken string
	expiresAt    time.Time

	ready     chan struct{}
	readyOnce sync.Once
}

func NewTokenManager(
	clientID string,
	clientSecret string,
	ownerID int64,
	redirectURI string,
) *TokenManager {
	return &TokenManager{
		clientID:     clientID,
		clientSecret: clientSecret,
		ownerID:      ownerID,
		redirectURI:  redirectURI,
		httpClient:   &http.Client{Timeout: 15 * time.Second},
		ready:        make(chan struct{}),
	}
}

func (m *TokenManager) WaitForToken(ctx context.Context) error {
	select {
	case <-m.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *TokenManager) AccessToken() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.accessToken
}

func (m *TokenManager) SetOAuthCredentials(clientID, clientSecret string) error {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" {
		return fmt.Errorf("referee OAuth credentials are incomplete")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.clientID = clientID
	m.clientSecret = clientSecret

	return nil
}

func (m *TokenManager) saveTokens(tokens oauthTokenResponse) error {
	if tokens.AccessToken == "" || tokens.RefreshToken == "" {
		return fmt.Errorf("osu! returned an incomplete token response")
	}

	expiresAt := time.Now().Add(
		time.Duration(tokens.ExpiresIn) * time.Second,
	)

	if m.store != nil {
		err := m.store.Save(
			context.Background(),
			m.ownerID,
			RefereeOAuthTokens{
				AccessToken:  tokens.AccessToken,
				RefreshToken: tokens.RefreshToken,
				ExpiresAt:    expiresAt,
				OsuUserID:    m.ownerID,
			},
		)
		if err != nil {
			return fmt.Errorf("persist referee OAuth tokens: %w", err)
		}
	}

	m.mu.Lock()
	m.accessToken = tokens.AccessToken
	m.refreshToken = tokens.RefreshToken
	m.expiresAt = expiresAt
	m.mu.Unlock()

	m.readyOnce.Do(func() {
		close(m.ready)
	})

	return nil
}

func (m *TokenManager) exchangeCode(ctx context.Context, code string) (oauthTokenResponse, error) {
	m.mu.RLock()
	clientID := m.clientID
	clientSecret := m.clientSecret
	m.mu.RUnlock()

	values := url.Values{}
	values.Set("client_id", clientID)
	values.Set("client_secret", clientSecret)
	values.Set("code", code)
	values.Set("grant_type", "authorization_code")
	values.Set("redirect_uri", m.redirectURI)

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		TokenURL,
		strings.NewReader(values.Encode()),
	)
	if err != nil {
		return oauthTokenResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	return m.requestToken(req)
}

func (m *TokenManager) requestToken(req *http.Request) (oauthTokenResponse, error) {
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return oauthTokenResponse{}, fmt.Errorf("osu! token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return oauthTokenResponse{}, err
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return oauthTokenResponse{}, fmt.Errorf(
			"osu! token endpoint returned HTTP %d: %s",
			resp.StatusCode,
			string(body),
		)
	}

	var tokens oauthTokenResponse
	if err := json.Unmarshal(body, &tokens); err != nil {
		return oauthTokenResponse{}, fmt.Errorf("decode osu! token response: %w", err)
	}

	return tokens, nil
}

func (m *TokenManager) verifyOwner(ctx context.Context, accessToken string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, MeURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("verify osu! account: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("osu! profile endpoint returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	var profile osuProfile
	if err := json.NewDecoder(resp.Body).Decode(&profile); err != nil {
		return fmt.Errorf("decode osu! profile: %w", err)
	}

	if profile.ID != m.ownerID {
		return fmt.Errorf(
			"authorized osu! account ID %d does not match configured owner ID %d",
			profile.ID,
			m.ownerID,
		)
	}

	return nil
}

// RefreshIfNeeded refreshes the token when it is within two minutes of expiry.
func (m *TokenManager) RefreshIfNeeded(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.accessToken == "" {
		return fmt.Errorf("osu! account has not been authorized yet")
	}

	if time.Until(m.expiresAt) > 2*time.Minute {
		return nil
	}

	values := url.Values{}
	values.Set("client_id", m.clientID)
	values.Set("client_secret", m.clientSecret)
	values.Set("grant_type", "refresh_token")
	values.Set("refresh_token", m.refreshToken)

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		TokenURL,
		strings.NewReader(values.Encode()),
	)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	tokens, err := m.requestToken(req)
	if err != nil {
		return fmt.Errorf("refresh osu! token: %w", err)
	}

	if tokens.AccessToken == "" || tokens.RefreshToken == "" {
		return fmt.Errorf("osu! returned an incomplete refreshed token response")
	}

	expiresAt := time.Now().Add(
		time.Duration(tokens.ExpiresIn) * time.Second,
	)

	if m.store != nil {
		err := m.store.Save(
			ctx,
			m.ownerID,
			RefereeOAuthTokens{
				AccessToken:  tokens.AccessToken,
				RefreshToken: tokens.RefreshToken,
				ExpiresAt:    expiresAt,
				OsuUserID:    m.ownerID,
			},
		)
		if err != nil {
			return fmt.Errorf("persist refreshed referee OAuth tokens: %w", err)
		}
	}

	m.accessToken = tokens.AccessToken
	m.refreshToken = tokens.RefreshToken
	m.expiresAt = expiresAt

	return nil
}

func (m *TokenManager) RunRefreshLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if m.AccessToken() == "" {
				continue
			}

			refreshCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			err := m.RefreshIfNeeded(refreshCtx)
			cancel()

			if err != nil {
				// Keep retrying. The service will report connection readiness
				// separately, and the next tick will try again.
				fmt.Printf("osu! token refresh warning: %v\n", err)
			}
		}
	}
}

type OAuthHandler struct {
	tokens      *TokenManager
	clientID    string
	redirectURI string

	mu     sync.Mutex
	states map[string]time.Time
}

func NewOAuthHandler(tokens *TokenManager, clientID, redirectURI string) *OAuthHandler {
	return &OAuthHandler{
		tokens:      tokens,
		clientID:    clientID,
		redirectURI: redirectURI,
		states:      make(map[string]time.Time),
	}
}

func randomState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (h *OAuthHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	state, err := randomState()
	if err != nil {
		http.Error(w, "Could not create OAuth state", http.StatusInternalServerError)
		return
	}

	h.mu.Lock()
	now := time.Now()
	for existing, expiry := range h.states {
		if now.After(expiry) {
			delete(h.states, existing)
		}
	}
	h.states[state] = now.Add(10 * time.Minute)
	h.mu.Unlock()

	values := url.Values{}
	values.Set("client_id", h.clientID)
	values.Set("redirect_uri", h.redirectURI)
	values.Set("response_type", "code")
	values.Set("scope", "identify public multiplayer.write_manage")
	values.Set("state", state)

	http.Redirect(
		w,
		r,
		AuthorizeURL+"?"+values.Encode(),
		http.StatusFound,
	)
}

func (h *OAuthHandler) Callback(w http.ResponseWriter, r *http.Request) {
	if oauthError := r.URL.Query().Get("error"); oauthError != "" {
		http.Error(w, "osu! authorization failed: "+oauthError, http.StatusBadRequest)
		return
	}

	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	if state == "" || code == "" {
		http.Error(w, "Missing OAuth state or authorization code", http.StatusBadRequest)
		return
	}

	h.mu.Lock()
	expiry, exists := h.states[state]
	delete(h.states, state)
	h.mu.Unlock()

	if !exists || time.Now().After(expiry) {
		http.Error(w, "Invalid or expired OAuth state", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	tokens, err := h.tokens.exchangeCode(ctx, code)
	if err != nil {
		http.Error(w, "Could not exchange authorization code: "+err.Error(), http.StatusBadGateway)
		return
	}

	if err := h.tokens.verifyOwner(ctx, tokens.AccessToken); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	if err := h.tokens.saveTokens(tokens); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("osu! account authorized successfully. You can return to the terminal."))
}

// ParseOwnerID parses the configured osu! account ID.
func ParseOwnerID(value string) (int64, error) {
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("OSU_REFEREE_OWNER_ID must be a valid positive osu! user ID")
	}
	return id, nil
}

func NewPersistentTokenManager(
	ctx context.Context,
	clientID string,
	clientSecret string,
	userID int64,
	redirectURI string,
	store *RefereeOAuthTokenStore,
) (*TokenManager, error) {
	if userID <= 0 {
		return nil, fmt.Errorf("invalid referee user ID")
	}
	if store == nil {
		return nil, fmt.Errorf("referee OAuth token store is required")
	}

	manager := NewTokenManager(
		clientID,
		clientSecret,
		userID,
		redirectURI,
	)
	manager.store = store

	stored, err := store.Get(ctx, userID)
	if err != nil {
		if err == ErrRefereeOAuthTokenNotFound {
			return manager, nil
		}
		return nil, fmt.Errorf("restore referee OAuth tokens: %w", err)
	}

	manager.mu.Lock()
	manager.accessToken = stored.AccessToken
	manager.refreshToken = stored.RefreshToken
	manager.expiresAt = stored.ExpiresAt
	manager.mu.Unlock()

	manager.readyOnce.Do(func() {
		close(manager.ready)
	})

	return manager, nil
}
