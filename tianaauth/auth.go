// Package tianaauth authenticates requests arriving from Cloudflare-hosted
// Tiana Web applications using platform-signed Ed25519 session tokens.
package tianaauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	// DefaultKeysFile is the platform-owned read-only mount inside Function sandboxes.
	DefaultKeysFile = "/etc/tiana/cf-web-auth-keys.json"
	// KeysFileEnv overrides DefaultKeysFile during local development or tests.
	KeysFileEnv = "TIANA_CF_WEB_AUTH_KEYS_FILE"

	CookieName   = "__Host-app_session"
	HeaderName   = "X-App-Session"
	Issuer       = "tiana-cf-web-auth"
	TokenVersion = 1
)

var (
	ErrInvalidConfig  = errors.New("tianaauth: invalid authenticator config")
	ErrMissingSession = errors.New("tianaauth: missing application session")
	ErrInvalidSession = errors.New("tianaauth: invalid application session")
	ErrExpiredSession = errors.New("tianaauth: application session expired")
	ErrWrongWebID     = errors.New("tianaauth: token web_id mismatch")
	ErrUnknownKey     = errors.New("tianaauth: unknown signing key")
)

type PublicKey struct {
	KID       string `json:"kid"`
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
}

type KeySet struct {
	Keys []PublicKey `json:"keys"`
}

type Identity struct {
	PrincipalID string    `json:"principal_id"`
	WebID       string    `json:"web_id"`
	IssuedAt    time.Time `json:"issued_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	KeyID       string    `json:"kid"`
}

type Config struct {
	WebID      string
	KeysFile   string
	PublicKeys map[string]ed25519.PublicKey
	Now        func() time.Time
}

type Authenticator struct {
	webID string
	keys  map[string]ed25519.PublicKey
	now   func() time.Time
}

type tokenHeader struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
}

type tokenClaims struct {
	Ver   int    `json:"ver"`
	Iss   string `json:"iss"`
	WebID string `json:"web_id"`
	Sub   string `json:"sub"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

// LoadKeySet decodes a JWKS-style JSON document containing Ed25519 public keys.
func LoadKeySet(data []byte) (map[string]ed25519.PublicKey, error) {
	var ks KeySet
	if err := json.Unmarshal(data, &ks); err != nil {
		return nil, fmt.Errorf("%w: decode key set: %v", ErrInvalidConfig, err)
	}
	if len(ks.Keys) == 0 {
		return nil, fmt.Errorf("%w: empty key set", ErrInvalidConfig)
	}
	out := make(map[string]ed25519.PublicKey, len(ks.Keys))
	for _, entry := range ks.Keys {
		if entry.KID == "" || entry.Alg != "EdDSA" {
			return nil, fmt.Errorf("%w: unsupported key entry %q", ErrInvalidConfig, entry.KID)
		}
		raw, err := base64.RawURLEncoding.DecodeString(entry.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid Ed25519 public key %q", ErrInvalidConfig, entry.KID)
		}
		out[entry.KID] = ed25519.PublicKey(raw)
	}
	return out, nil
}

// LoadKeySetFile reads and decodes an Ed25519 public key set JSON file.
func LoadKeySetFile(path string) (map[string]ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: read key file %q: %v", ErrInvalidConfig, path, err)
	}
	return LoadKeySet(data)
}

// New constructs an offline Ed25519 session verifier bound to cfg.WebID.
func New(cfg Config) (*Authenticator, error) {
	if strings.TrimSpace(cfg.WebID) == "" {
		return nil, fmt.Errorf("%w: WebID is required", ErrInvalidConfig)
	}
	keys := cfg.PublicKeys
	if len(keys) == 0 {
		path := cfg.KeysFile
		if path == "" {
			path = os.Getenv(KeysFileEnv)
		}
		if path == "" {
			path = DefaultKeysFile
		}
		var err error
		keys, err = LoadKeySetFile(path)
		if err != nil {
			return nil, err
		}
	}
	copied := make(map[string]ed25519.PublicKey, len(keys))
	for kid, pub := range keys {
		if kid == "" || len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: invalid public key %q", ErrInvalidConfig, kid)
		}
		copied[kid] = append(ed25519.PublicKey(nil), pub...)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Authenticator{
		webID: cfg.WebID,
		keys:  copied,
		now:   nowFn,
	}, nil
}

// Verify checks the compact EdDSA token offline without making network calls.
func (a *Authenticator) Verify(token string) (Identity, error) {
	if token == "" {
		return Identity{}, ErrMissingSession
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, ErrInvalidSession
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Identity{}, ErrInvalidSession
	}
	var hdr tokenHeader
	if json.Unmarshal(headerRaw, &hdr) != nil || hdr.Alg != "EdDSA" || hdr.KID == "" {
		return Identity{}, ErrInvalidSession
	}
	pub, ok := a.keys[hdr.KID]
	if !ok {
		return Identity{}, ErrUnknownKey
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Identity{}, ErrInvalidSession
	}
	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(pub, []byte(signingInput), sig) {
		return Identity{}, ErrInvalidSession
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, ErrInvalidSession
	}
	var claims tokenClaims
	if json.Unmarshal(payloadRaw, &claims) != nil ||
		claims.Ver != TokenVersion ||
		claims.Iss != Issuer ||
		claims.Sub == "" {
		return Identity{}, ErrInvalidSession
	}
	if claims.WebID != a.webID {
		return Identity{}, ErrWrongWebID
	}
	if a.now().Unix() >= claims.Exp {
		return Identity{}, ErrExpiredSession
	}
	return Identity{
		PrincipalID: claims.Sub,
		WebID:       claims.WebID,
		IssuedAt:    time.Unix(claims.Iat, 0).UTC(),
		ExpiresAt:   time.Unix(claims.Exp, 0).UTC(),
		KeyID:       hdr.KID,
	}, nil
}

type identityKey struct{}

// FromContext returns the verified Identity attached by Middleware.
func FromContext(ctx context.Context) (Identity, bool) {
	identity, ok := ctx.Value(identityKey{}).(Identity)
	return identity, ok
}

// PrincipalID returns the authenticated Tiana principal_id, or "" if unauthenticated.
func PrincipalID(ctx context.Context) string {
	identity, ok := FromContext(ctx)
	if !ok {
		return ""
	}
	return identity.PrincipalID
}

// Middleware verifies __Host-app_session Cookie (falling back to strict single
// X-App-Session header) offline and attaches Identity to the request context.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := extractToken(r)
		if err != nil {
			writeUnauthorized(w)
			return
		}
		identity, err := a.Verify(token)
		if err != nil {
			writeUnauthorized(w)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, identity)))
	})
}

// RequireUser constructs an Authenticator for webID using the sandbox platform
// keys file (or KeysFileEnv override) and wraps next with Middleware.
func RequireUser(webID string, next http.Handler) (http.Handler, error) {
	auth, err := New(Config{WebID: webID})
	if err != nil {
		return nil, err
	}
	return auth.Middleware(next), nil
}

func extractToken(r *http.Request) (string, error) {
	if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
		return c.Value, nil
	}
	values := r.Header.Values(HeaderName)
	if len(values) != 1 || values[0] == "" {
		return "", ErrMissingSession
	}
	return values[0], nil
}

func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, `{"error":"APP_SESSION_REQUIRED"}`)
}
