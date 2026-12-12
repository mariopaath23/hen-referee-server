package referee

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ChatOAuthHandler struct {
	apps        *ChatOAuthAppStore
	tokens      *ChatOAuthTokenStore
	states      *ChatOAuthStateStore
	redirectURI string
	frontendURL string
	httpClient  *http.Client
	refreshMu   sync.Mutex
}

type osuOAuthTokenResponse struct {
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type osuChatAccount struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

type chatSendMessageRequest struct {
	ChannelID int64  `json:"channel_id"`
	Message   string `json:"message"`
	IsAction  bool   `json:"is_action"`
}

func NewChatOAuthHandler(
	apps *ChatOAuthAppStore,
	tokens *ChatOAuthTokenStore,
	states *ChatOAuthStateStore,
	redirectURI string,
	frontendURL string,
) (*ChatOAuthHandler, error) {
	if apps == nil || tokens == nil || states == nil {
		return nil, errors.New("chat OAuth stores are required")
	}

	redirectURI = strings.TrimSpace(redirectURI)
	if redirectURI == "" {
		return nil, errors.New("chat OAuth redirect URI is required")
	}

	frontendURL = strings.TrimRight(strings.TrimSpace(frontendURL), "/")
	parsedFrontendURL, err := url.Parse(frontendURL)
	if err != nil ||
		parsedFrontendURL.Scheme != "https" ||
		parsedFrontendURL.Host == "" ||
		parsedFrontendURL.User != nil ||
		parsedFrontendURL.RawQuery != "" ||
		parsedFrontendURL.Fragment != "" {
		return nil, errors.New("a valid HTTPS chat OAuth frontend URL is required")
	}

	return &ChatOAuthHandler{
		apps:        apps,
		tokens:      tokens,
		states:      states,
		redirectURI: redirectURI,
		frontendURL: frontendURL,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}, nil
}

func chatOAuthUserID(r *http.Request) (int64, bool) {
	return IdentityFromContext(r.Context())
}

func chatOAuthJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// PUT /chat/oauth/app
func (h *ChatOAuthHandler) SaveApp(w http.ResponseWriter, r *http.Request) {
	userID, ok := chatOAuthUserID(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var credentials ChatOAuthCredentials

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&credentials); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if err := h.apps.Save(r.Context(), userID, credentials); err != nil {
		if errors.Is(err, ErrInvalidChatOAuthCredentials) {
			http.Error(w, "invalid OAuth credentials", http.StatusBadRequest)
			return
		}

		http.Error(w, "could not save OAuth credentials", http.StatusInternalServerError)
		return
	}

	// Existing tokens belong to the previous app configuration.
	if err := h.tokens.Delete(r.Context(), userID); err != nil {
		http.Error(w, "credentials saved but could not clear old tokens", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// GET /chat/oauth/authorize
func (h *ChatOAuthHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	userID, ok := chatOAuthUserID(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	credentials, err := h.apps.Get(r.Context(), userID)
	if err != nil {
		if errors.Is(err, ErrChatOAuthCredentialsNotFound) {
			http.Error(w, "OAuth application is not configured", http.StatusConflict)
			return
		}

		http.Error(w, "could not load OAuth application", http.StatusInternalServerError)
		return
	}

	clientID, err := strconv.ParseInt(credentials.ClientID, 10, 64)
	if err != nil || clientID <= 0 {
		http.Error(w, "invalid OAuth client ID", http.StatusInternalServerError)
		return
	}

	state, err := h.states.Create(r.Context(), userID)
	if err != nil {
		http.Error(w, "could not create OAuth state", http.StatusInternalServerError)
		return
	}

	authorizeURL, err := url.Parse("https://osu.ppy.sh/oauth/authorize")
	if err != nil {
		http.Error(w, "could not construct authorization URL", http.StatusInternalServerError)
		return
	}

	query := authorizeURL.Query()
	query.Set("client_id", strconv.FormatInt(clientID, 10))
	query.Set("redirect_uri", h.redirectURI)
	query.Set("response_type", "code")
	query.Set("scope", "chat.write")
	query.Set("state", state)
	authorizeURL.RawQuery = query.Encode()

	chatOAuthJSON(w, http.StatusOK, map[string]string{
		"url": authorizeURL.String(),
	})
}

// GET /chat/oauth/status
func (h *ChatOAuthHandler) Status(w http.ResponseWriter, r *http.Request) {
	userID, ok := chatOAuthUserID(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	tokens, err := h.tokens.Get(r.Context(), userID)
	if err != nil {
		if errors.Is(err, ErrChatOAuthTokenNotFound) {
			chatOAuthJSON(w, http.StatusOK, map[string]any{
				"connected": false,
			})
			return
		}

		http.Error(w, "could not load chat OAuth status", http.StatusInternalServerError)
		return
	}

	chatOAuthJSON(w, http.StatusOK, map[string]any{
		"connected": true,
		"user": map[string]any{
			"id":       tokens.OsuUserID,
			"username": tokens.Username,
		},
	})
}

// DELETE /chat/oauth
func (h *ChatOAuthHandler) Delete(w http.ResponseWriter, r *http.Request) {
	userID, ok := chatOAuthUserID(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if err := h.tokens.Delete(r.Context(), userID); err != nil {
		http.Error(w, "could not delete chat OAuth tokens", http.StatusInternalServerError)
		return
	}

	if err := h.apps.Delete(r.Context(), userID); err != nil {
		http.Error(w, "could not delete chat OAuth application", http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (h *ChatOAuthHandler) exchangeCode(
	r *http.Request,
	credentials ChatOAuthCredentials,
	code string,
) (osuOAuthTokenResponse, error) {
	form := url.Values{}
	form.Set("client_id", credentials.ClientID)
	form.Set("client_secret", credentials.ClientSecret)
	form.Set("code", code)
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", h.redirectURI)

	req, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		"https://osu.ppy.sh/oauth/token",
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		return osuOAuthTokenResponse{}, err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return osuOAuthTokenResponse{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return osuOAuthTokenResponse{}, errors.New("osu! token exchange failed")
	}

	var result osuOAuthTokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return osuOAuthTokenResponse{}, err
	}

	if result.AccessToken == "" ||
		result.RefreshToken == "" ||
		result.ExpiresIn <= 0 ||
		!strings.EqualFold(result.TokenType, "Bearer") {
		return osuOAuthTokenResponse{}, errors.New("invalid osu! token response")
	}

	return result, nil
}

func (h *ChatOAuthHandler) getChatAccount(
	r *http.Request,
	accessToken string,
) (osuChatAccount, error) {
	req, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodGet,
		"https://osu.ppy.sh/api/v2/me",
		nil,
	)
	if err != nil {
		return osuChatAccount{}, err
	}

	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return osuChatAccount{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return osuChatAccount{}, errors.New("could not identify osu! account")
	}

	var account osuChatAccount
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&account); err != nil {
		return osuChatAccount{}, err
	}

	if account.ID <= 0 || account.Username == "" {
		return osuChatAccount{}, errors.New("invalid osu! account response")
	}

	return account, nil
}

func (h *ChatOAuthHandler) redirectFrontend(
	w http.ResponseWriter,
	r *http.Request,
	status string,
) {
	destination, err := url.Parse(h.frontendURL)
	if err != nil {
		http.Error(w, "invalid frontend redirect URL", http.StatusInternalServerError)
		return
	}

	query := destination.Query()
	query.Set("chat_oauth", status)
	destination.RawQuery = query.Encode()

	http.Redirect(w, r, destination.String(), http.StatusSeeOther)
}

// GET /chat/oauth/callback
func (h *ChatOAuthHandler) Callback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		h.redirectFrontend(w, r, "error")
		return
	}

	// Consume state before processing anything else.
	// This makes the callback single-use.
	userID, err := h.states.Consume(r.Context(), state)
	if err != nil {
		h.redirectFrontend(w, r, "error")
		return
	}

	if oauthError := r.URL.Query().Get("error"); oauthError != "" {
		h.redirectFrontend(w, r, "denied")
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		h.redirectFrontend(w, r, "error")
		return
	}

	credentials, err := h.apps.Get(r.Context(), userID)
	if err != nil {
		h.redirectFrontend(w, r, "error")
		return
	}

	tokenResponse, err := h.exchangeCode(r, credentials, code)
	if err != nil {
		h.redirectFrontend(w, r, "error")
		return
	}

	account, err := h.getChatAccount(r, tokenResponse.AccessToken)
	if err != nil {
		h.redirectFrontend(w, r, "error")
		return
	}

	tokens := ChatOAuthTokens{
		AccessToken:  tokenResponse.AccessToken,
		RefreshToken: tokenResponse.RefreshToken,
		ExpiresAt:    time.Now().UTC().Add(time.Duration(tokenResponse.ExpiresIn) * time.Second),
		OsuUserID:    account.ID,
		Username:     account.Username,
	}

	if err := h.tokens.Save(r.Context(), userID, tokens); err != nil {
		h.redirectFrontend(w, r, "error")
		return
	}

	h.redirectFrontend(w, r, "success")
}

func (h *ChatOAuthHandler) SendMessage(w http.ResponseWriter, r *http.Request) {
	userID, ok := chatOAuthUserID(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var input chatSendMessageRequest

	r.Body = http.MaxBytesReader(w, r.Body, 8192)

	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if input.ChannelID <= 0 {
		http.Error(w, "invalid channel ID", http.StatusBadRequest)
		return
	}

	input.Message = strings.TrimSpace(input.Message)

	if input.Message == "" || len(input.Message) > 450 {
		http.Error(w, "message must contain 1-450 bytes", http.StatusBadRequest)
		return
	}

	token, err := h.getValidAccessToken(r.Context(), userID)
	if err != nil {
		http.Error(w, "chat account is not connected or token refresh failed", http.StatusBadRequest)
		return
	}

	payload, err := json.Marshal(map[string]any{
		"message":   input.Message,
		"is_action": input.IsAction,
	})
	if err != nil {
		http.Error(w, "failed to encode message", http.StatusInternalServerError)
		return
	}

	endpoint := "https://osu.ppy.sh/api/v2/chat/channels/" +
		strconv.FormatInt(input.ChannelID, 10) + "/messages"

	req, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		endpoint,
		strings.NewReader(string(payload)),
	)
	if err != nil {
		http.Error(w, "failed to create osu! request", http.StatusInternalServerError)
		return
	}

	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		http.Error(w, "osu! API request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		http.Error(w, "osu! rejected the chat message", http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)

	if _, err := io.Copy(w, io.LimitReader(resp.Body, 1<<20)); err != nil {
		return
	}
}

func (h *ChatOAuthHandler) getValidAccessToken(ctx context.Context, userID int64) (string, error) {
	h.refreshMu.Lock()
	defer h.refreshMu.Unlock()

	tokens, err := h.tokens.Get(ctx, userID)
	if err != nil {
		return "", err
	}

	if time.Until(tokens.ExpiresAt) > 2*time.Minute {
		return tokens.AccessToken, nil
	}

	credentials, err := h.apps.Get(ctx, userID)
	if err != nil {
		return "", err
	}

	form := url.Values{
		"client_id":     {credentials.ClientID},
		"client_secret": {credentials.ClientSecret},
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens.RefreshToken},
		"scope":         {"chat.write"},
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"https://osu.ppy.sh/oauth/token",
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		return "", err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", errors.New("osu! token refresh request failed")
	}

	var refreshed osuOAuthTokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&refreshed); err != nil {
		return "", err
	}

	if !strings.EqualFold(refreshed.TokenType, "Bearer") ||
		refreshed.AccessToken == "" ||
		refreshed.RefreshToken == "" ||
		refreshed.ExpiresIn <= 0 {
		return "", errors.New("osu! returned an invalid refreshed token")
	}

	tokens.AccessToken = refreshed.AccessToken
	tokens.RefreshToken = refreshed.RefreshToken
	tokens.ExpiresAt = time.Now().Add(time.Duration(refreshed.ExpiresIn) * time.Second)

	if err := h.tokens.Save(ctx, userID, tokens); err != nil {
		return "", err
	}

	return tokens.AccessToken, nil
}
