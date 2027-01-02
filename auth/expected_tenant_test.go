package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestExpectedTenantPreventsCrossSpaceRefreshAndRetry(t *testing.T) {
	for _, scenario := range []string{"already-switched", "expired", "switch-on-401", "different-refresh-tenant", "same-space"} {
		t.Run(scenario, func(t *testing.T) {
			var calls atomic.Int32
			var store *FileStore
			original := Credential{AccessToken: "initial", RefreshToken: "refresh", ExpiresAt: time.Now().Add(time.Hour), User: User{ID: "user", TenantID: "bound"}}
			switched := original
			switched.User.TenantID = "other"
			switched.AccessToken = "other"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/api/v1/auth/refresh" && scenario == "different-refresh-tenant" {
					w.Write([]byte(`{"access_token":"wrong-space","refresh_token":"new","expires_in":3600,"user":{"user_id":"user","tenant_id":"other"}}`))
					return
				}
				if r.Header.Get("Authorization") != "Bearer initial" {
					t.Error("request used a foreign space")
				}
				if scenario == "switch-on-401" {
					if err := store.Save(switched); err != nil {
						t.Error(err)
					}
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Write([]byte("{}"))
			}))
			defer server.Close()
			store = NewFileStore(filepath.Join(t.TempDir(), "credentials.json"), server.URL)
			if scenario == "expired" || scenario == "already-switched" {
				original = switched
			}
			if scenario == "expired" || scenario == "different-refresh-tenant" {
				original.ExpiresAt = time.Now().Add(-time.Hour)
			}
			if err := store.Save(original); err != nil {
				t.Fatal(err)
			}
			client, err := NewWithConfig(Config{Origin: server.URL, Store: store, ExpectedTenantID: "bound"})
			if err != nil {
				t.Fatal(err)
			}
			_, err = client.DoJSON(t.Context(), http.MethodGet, "/api/v1/resource", nil, nil, nil)
			if scenario == "same-space" {
				if err != nil || calls.Load() != 1 {
					t.Fatalf("matching request: %v, calls=%d", err, calls.Load())
				}
				return
			}
			wantCalls := int32(0)
			if scenario == "switch-on-401" || scenario == "different-refresh-tenant" {
				wantCalls = 1
			}
			if !errors.Is(err, ErrTenantMismatch) || calls.Load() != wantCalls {
				t.Fatalf("mismatch: %v, calls=%d", err, calls.Load())
			}
			got, err := store.Load()
			if err != nil || got.AccessToken == "wrong-space" {
				t.Fatalf("invalid refresh saved: %v", err)
			}
		})
	}
}
