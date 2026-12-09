package tianaauth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func signTestToken(t *testing.T, priv ed25519.PrivateKey, hdr any, payload any) string {
	t.Helper()
	hb, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	pb, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	hEnc := base64.RawURLEncoding.EncodeToString(hb)
	pEnc := base64.RawURLEncoding.EncodeToString(pb)
	sig := ed25519.Sign(priv, []byte(hEnc+"."+pEnc))
	return hEnc + "." + pEnc + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func mustKeyPair(t *testing.T, seed byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	priv := ed25519.NewKeyFromSeed(raw)
	return priv.Public().(ed25519.PublicKey), priv
}

func TestVerifyAndMiddleware(t *testing.T) {
	pub1, priv1 := mustKeyPair(t, 1)
	pub2, priv2 := mustKeyPair(t, 40)
	now := time.Unix(1765184400, 0).UTC()

	keyFile := filepath.Join(t.TempDir(), "cf-web-auth-keys.json")
	ksBytes, err := json.Marshal(KeySet{
		Keys: []PublicKey{
			{KID: "k1", Alg: "EdDSA", PublicKey: base64.RawURLEncoding.EncodeToString(pub1)},
			{KID: "k2", Alg: "EdDSA", PublicKey: base64.RawURLEncoding.EncodeToString(pub2)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, ksBytes, 0o444); err != nil {
		t.Fatal(err)
	}

	auth, err := New(Config{
		WebID:    "w_app_1",
		KeysFile: keyFile,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	tok1 := signTestToken(t, priv1,
		map[string]any{"alg": "EdDSA", "kid": "k1"},
		map[string]any{"ver": 1, "iss": Issuer, "web_id": "w_app_1", "sub": "u_alice", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()},
	)
	tok2 := signTestToken(t, priv2,
		map[string]any{"alg": "EdDSA", "kid": "k2"},
		map[string]any{"ver": 1, "iss": Issuer, "web_id": "w_app_1", "sub": "u_bob", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()},
	)

	var seenPrincipal string
	handler := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPrincipal = PrincipalID(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	t.Run("valid cookie", func(t *testing.T) {
		seenPrincipal = ""
		req := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: tok1})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || seenPrincipal != "u_alice" {
			t.Fatalf("got status=%d principal=%q", rec.Code, seenPrincipal)
		}
	})

	t.Run("valid X-App-Session header and rotation k2", func(t *testing.T) {
		seenPrincipal = ""
		req := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
		req.Header.Set(HeaderName, tok2)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || seenPrincipal != "u_bob" {
			t.Fatalf("got status=%d principal=%q", rec.Code, seenPrincipal)
		}
	})

	t.Run("cookie precedes header", func(t *testing.T) {
		seenPrincipal = ""
		req := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: tok1})
		req.Header.Set(HeaderName, tok2)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || seenPrincipal != "u_alice" {
			t.Fatalf("got status=%d principal=%q", rec.Code, seenPrincipal)
		}
	})

	t.Run("duplicate header rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/notes", nil)
		req.Header.Add(HeaderName, tok1)
		req.Header.Add(HeaderName, tok2)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401, got %d", rec.Code)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected no-store cache header")
		}
	})

	t.Run("wrong web_id", func(t *testing.T) {
		other := signTestToken(t, priv1,
			map[string]any{"alg": "EdDSA", "kid": "k1"},
			map[string]any{"ver": 1, "iss": Issuer, "web_id": "w_other", "sub": "u_alice", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()},
		)
		if _, err := auth.Verify(other); !errors.Is(err, ErrWrongWebID) {
			t.Fatalf("expected ErrWrongWebID, got %v", err)
		}
	})

	t.Run("expired token", func(t *testing.T) {
		expired := signTestToken(t, priv1,
			map[string]any{"alg": "EdDSA", "kid": "k1"},
			map[string]any{"ver": 1, "iss": Issuer, "web_id": "w_app_1", "sub": "u_alice", "iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Unix()},
		)
		if _, err := auth.Verify(expired); !errors.Is(err, ErrExpiredSession) {
			t.Fatalf("expected ErrExpiredSession, got %v", err)
		}
	})

	t.Run("unknown kid", func(t *testing.T) {
		unknown := signTestToken(t, priv1,
			map[string]any{"alg": "EdDSA", "kid": "k999"},
			map[string]any{"ver": 1, "iss": Issuer, "web_id": "w_app_1", "sub": "u_alice", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()},
		)
		if _, err := auth.Verify(unknown); !errors.Is(err, ErrUnknownKey) {
			t.Fatalf("expected ErrUnknownKey, got %v", err)
		}
	})

	t.Run("tampered payload", func(t *testing.T) {
		forgedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"ver":1,"iss":"tiana-cf-web-auth","web_id":"w_app_1","sub":"u_admin","iat":1765184400,"exp":1999999999}`))
		h, _, _ := splitThree(tok1)
		_, _, s := splitThree(tok1)
		if _, err := auth.Verify(h + "." + forgedPayload + "." + s); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("expected ErrInvalidSession, got %v", err)
		}
	})

	t.Run("env override and RequireUser", func(t *testing.T) {
		t.Setenv(KeysFileEnv, keyFile)
		liveNow := time.Now().UTC()
		liveTok := signTestToken(t, priv1,
			map[string]any{"alg": "EdDSA", "kid": "k1"},
			map[string]any{"ver": 1, "iss": Issuer, "web_id": "w_app_1", "sub": "u_alice", "iat": liveNow.Unix(), "exp": liveNow.Add(time.Hour).Unix()},
		)
		mw, err := RequireUser("w_app_1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		if err != nil {
			t.Fatalf("RequireUser: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
		req.AddCookie(&http.Cookie{Name: CookieName, Value: liveTok})
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected 204, got %d", rec.Code)
		}
	})
}

func splitThree(tok string) (string, string, string) {
	var out [3]string
	start, idx := 0, 0
	for i := 0; i < len(tok) && idx < 2; i++ {
		if tok[i] == '.' {
			out[idx] = tok[start:i]
			start = i + 1
			idx++
		}
	}
	out[2] = tok[start:]
	return out[0], out[1], out[2]
}
