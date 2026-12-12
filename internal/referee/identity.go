package referee

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const identityAudience = "hen-referee"
const maxIdentityTokenLifetime = 2 * time.Minute

var errInvalidIdentityAssertion = errors.New("invalid identity assertion")

type IdentityClaims struct {
	Subject   string `json:"sub"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
	Audience  string `json:"aud"`
}

type identityContextKey struct{}

func VerifyIdentityAssertion(token, secret string) (int64, error) {
	if len(secret) < 32 {
		return 0, errInvalidIdentityAssertion
	}

	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return 0, errInvalidIdentityAssertion
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, errInvalidIdentityAssertion
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0]))

	if !hmac.Equal(signature, mac.Sum(nil)) {
		return 0, errInvalidIdentityAssertion
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return 0, errInvalidIdentityAssertion
	}

	var claims IdentityClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return 0, errInvalidIdentityAssertion
	}

	now := time.Now().Unix()

	if claims.Audience != identityAudience ||
		claims.Subject == "" ||
		claims.IssuedAt <= 0 ||
		claims.ExpiresAt <= claims.IssuedAt ||
		claims.ExpiresAt <= now ||
		claims.IssuedAt > now+30 ||
		time.Duration(claims.ExpiresAt-claims.IssuedAt)*time.Second > maxIdentityTokenLifetime {
		return 0, errInvalidIdentityAssertion
	}

	userID, err := strconv.ParseInt(claims.Subject, 10, 64)
	if err != nil || userID <= 0 {
		return 0, errInvalidIdentityAssertion
	}

	return userID, nil
}

func IdentityFromContext(ctx context.Context) (int64, bool) {
	userID, ok := ctx.Value(identityContextKey{}).(int64)
	return userID, ok
}

func IdentityMiddleware(secret string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assertion := r.Header.Get("X-User-Assertion")
		if assertion == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		userID, err := VerifyIdentityAssertion(assertion, secret)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), identityContextKey{}, userID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
