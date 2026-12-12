package referee

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const testIdentitySecret = "test-identity-signing-secret-32-bytes-minimum"

type testIdentityClaims struct {
	Subject  string `json:"sub"`
	IssuedAt int64  `json:"iat"`
	ExpiresAt int64 `json:"exp"`
	Audience string `json:"aud"`
}

func makeTestIdentityAssertion(t *testing.T, claims testIdentityClaims) string {
	t.Helper()

	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}

	encoded := base64.RawURLEncoding.EncodeToString(payload)

	mac := hmac.New(sha256.New, []byte(testIdentitySecret))
	mac.Write([]byte(encoded))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return encoded + "." + signature
}

func TestVerifyIdentityAssertion(t *testing.T) {
	now := time.Now().Unix()

	validClaims := testIdentityClaims{
		Subject:   "12345678",
		IssuedAt:  now,
		ExpiresAt: now + 90,
		Audience:  "hen-referee",
	}

	tests := []struct {
		name    string
		claims  testIdentityClaims
		wantID  int64
		wantErr bool
	}{
		{
			name:   "valid assertion",
			claims: validClaims,
			wantID: 12345678,
		},
		{
			name: "expired assertion",
			claims: testIdentityClaims{
				Subject:   "12345678",
				IssuedAt:  now - 120,
				ExpiresAt: now - 1,
				Audience:  "hen-referee",
			},
			wantErr: true,
		},
		{
			name: "wrong audience",
			claims: testIdentityClaims{
				Subject:   "12345678",
				IssuedAt:  now,
				ExpiresAt: now + 90,
				Audience:  "another-service",
			},
			wantErr: true,
		},
		{
			name: "future issued-at",
			claims: testIdentityClaims{
				Subject:   "12345678",
				IssuedAt:  now + 60,
				ExpiresAt: now + 90,
				Audience:  "hen-referee",
			},
			wantErr: true,
		},
		{
			name: "lifetime exceeds limit",
			claims: testIdentityClaims{
				Subject:   "12345678",
				IssuedAt:  now,
				ExpiresAt: now + 180,
				Audience:  "hen-referee",
			},
			wantErr: true,
		},
		{
			name: "invalid subject",
			claims: testIdentityClaims{
				Subject:   "not-a-user-id",
				IssuedAt:  now,
				ExpiresAt: now + 90,
				Audience:  "hen-referee",
			},
			wantErr: true,
		},
		{
			name: "zero subject",
			claims: testIdentityClaims{
				Subject:   "0",
				IssuedAt:  now,
				ExpiresAt: now + 90,
				Audience:  "hen-referee",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := makeTestIdentityAssertion(t, tt.claims)

			gotID, err := VerifyIdentityAssertion(token, testIdentitySecret)

			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if gotID != tt.wantID {
				t.Fatalf("expected user ID %d, got %d", tt.wantID, gotID)
			}
		})
	}
}

func TestVerifyIdentityAssertionRejectsTamperedSignature(t *testing.T) {
	now := time.Now().Unix()

	token := makeTestIdentityAssertion(t, testIdentityClaims{
		Subject:   "12345678",
		IssuedAt:  now,
		ExpiresAt: now + 90,
		Audience:  "hen-referee",
	})

	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatal("test token has unexpected format")
	}

	tampered := fmt.Sprintf("%sX.%s", parts[0], parts[1])

	if _, err := VerifyIdentityAssertion(tampered, testIdentitySecret); err == nil {
		t.Fatal("expected tampered assertion to be rejected")
	}
}

func TestVerifyIdentityAssertionRejectsWrongSecret(t *testing.T) {
	now := time.Now().Unix()

	token := makeTestIdentityAssertion(t, testIdentityClaims{
		Subject:   "12345678",
		IssuedAt:  now,
		ExpiresAt: now + 90,
		Audience:  "hen-referee",
	})

	if _, err := VerifyIdentityAssertion(token, "a-different-signing-secret-that-is-long-enough"); err == nil {
		t.Fatal("expected assertion signed with another secret to be rejected")
	}
}

func TestVerifyIdentityAssertionRejectsMalformedToken(t *testing.T) {
	tests := []string{
		"",
		"invalid",
		"one.two.three",
		"not-base64.alsonotbase64",
	}

	for _, token := range tests {
		t.Run(fmt.Sprintf("token_%q", token), func(t *testing.T) {
			if _, err := VerifyIdentityAssertion(token, testIdentitySecret); err == nil {
				t.Fatal("expected malformed assertion to be rejected")
			}
		})
	}
}
