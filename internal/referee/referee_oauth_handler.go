package referee

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type RefereeOAuthHandler struct {
	sessions    *SessionManager
	states      *RefereeOAuthStateStore
	clientID    string
	redirectURI string
}

func NewRefereeOAuthHandler(
	sessions *SessionManager,
	states *RefereeOAuthStateStore,
	clientID string,
	redirectURI string,
) (*RefereeOAuthHandler, error) {
	if sessions == nil || states == nil {
		return nil, errors.New("referee OAuth dependencies are required")
	}
	if clientID == "" || redirectURI == "" {
		return nil, errors.New("referee OAuth configuration is incomplete")
	}

	return &RefereeOAuthHandler{
		sessions:    sessions,
		states:      states,
		clientID:    clientID,
		redirectURI: redirectURI,
	}, nil
}

// Authorize starts OAuth for the authenticated website user.
// This endpoint must be protected by IdentityMiddleware.
func (h *RefereeOAuthHandler) Authorize(w http.ResponseWriter, r *http.Request) {
	userID, ok := IdentityFromContext(r.Context())
	if !ok || userID <= 0 {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}

	state, err := h.states.Create(r.Context(), userID)
	if err != nil {
		http.Error(w, "Could not create OAuth state", http.StatusInternalServerError)
		return
	}

	values := url.Values{}
	values.Set("client_id", h.clientID)
	values.Set("redirect_uri", h.redirectURI)
	values.Set("response_type", "code")
	values.Set("scope", "identify public multiplayer.write_manage")
	values.Set("state", state)

	authorizationURL := AuthorizeURL + "?" + values.Encode()

	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"url": authorizationURL,
		})
		return
	}

	http.Redirect(w, r, authorizationURL, http.StatusFound)
}

// Callback resolves the website user from the one-time OAuth state.
// It must NOT require IdentityMiddleware because osu! redirects here.
func (h *RefereeOAuthHandler) Callback(w http.ResponseWriter, r *http.Request) {
	if oauthError := r.URL.Query().Get("error"); oauthError != "" {
		http.Error(
			w,
			"osu! authorization failed: "+oauthError,
			http.StatusBadRequest,
		)
		return
	}

	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	if state == "" || code == "" {
		http.Error(w, "Missing OAuth state or authorization code", http.StatusBadRequest)
		return
	}

	userID, err := h.states.Consume(r.Context(), state)
	if err != nil {
		http.Error(w, "Invalid or expired OAuth state", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	session, err := h.sessions.Get(userID)
	if session == nil {
		http.Error(w, "Could not initialize referee session", http.StatusInternalServerError)
		return
	}

	tokens, err := session.Tokens.exchangeCode(ctx, code)
	if err != nil {
		http.Error(w, "Could not exchange authorization code", http.StatusBadGateway)
		return
	}

	if err := session.Tokens.verifyOwner(ctx, tokens.AccessToken); err != nil {
		http.Error(w, "Authorized osu! account does not match the website account", http.StatusForbidden)
		return
	}

	if err := session.Tokens.saveTokens(tokens); err != nil {
		http.Error(w, "Could not persist referee OAuth tokens", http.StatusBadGateway)
		return
	}

	if err := session.Reconnect(); err != nil {
		http.Error(w, "OAuth succeeded, but referee connection could not start", http.StatusBadGateway)
		return
	}

	h.redirectResult(w, "success")
}

// Keep this helper available for validating callback configuration.
func validateRefereeRedirectURI(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil &&
		(parsed.Scheme == "https" || parsed.Scheme == "http") &&
		parsed.Host != "" &&
		strings.TrimSpace(value) == value
}

func (h *RefereeOAuthHandler) redirectResult(w http.ResponseWriter, status string) {
	frontendURL := strings.TrimRight(os.Getenv("FRONTEND_URL"), "/")
	if frontendURL == "" {
		http.Error(w, "Frontend URL is not configured", http.StatusInternalServerError)
		return
	}

	target, err := url.Parse(frontendURL)
	if err != nil || target.Host == "" ||
		(target.Scheme != "https" && target.Scheme != "http") {
		http.Error(w, "Invalid frontend URL configuration", http.StatusInternalServerError)
		return
	}

	target.Path = "/admin/referee"
	query := target.Query()
	query.Set("referee_oauth", status)
	target.RawQuery = query.Encode()

	http.Redirect(w, nil, target.String(), http.StatusSeeOther)
}
