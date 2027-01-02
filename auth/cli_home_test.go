package auth

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Fixtures that select XDG or HOME must never overwrite the developer's profile.
func TestMain(m *testing.M) {
	if err := os.Unsetenv("TIANA_CLI_HOME"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func TestCLIHomeIsolatesDefaultStores(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	origin := "https://mgr.example.test"
	legacy := NewFileStore(filepath.Join(base, "tiana", "credentials.json"), origin)
	if err := legacy.Save(Credential{AccessToken: "shared", RefreshToken: "shared"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first profile", "second"} {
		dir := filepath.Join(base, name)
		t.Setenv("TIANA_CLI_HOME", dir)
		path, err := DefaultInstanceTokenPath()
		if err != nil || path != filepath.Join(dir, "instance-tokens.json") {
			t.Fatalf("token path = %q, %v", path, err)
		}
		store, err := NewCredentialStore(origin)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Load(); !errors.Is(err, ErrCredentialNotFound) {
			t.Fatalf("read a different profile: %v", err)
		}
		if err := store.Save(Credential{AccessToken: name, RefreshToken: name}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, "credentials.json")); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TIANA_CLI_HOME", filepath.Join(base, "first profile"))
	first, err := NewCredentialStore(origin)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := first.Load(); err != nil || got.AccessToken != "first profile" {
		t.Fatalf("first profile lost: %v", err)
	}
	if got, err := legacy.Load(); err != nil || got.AccessToken != "shared" {
		t.Fatalf("shared profile changed: %v", err)
	}
}

func TestCLIHomeRejectsEmptyOrRelativePath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for _, value := range []string{"", "relative", "~/profile"} {
		t.Setenv("TIANA_CLI_HOME", value)
		if _, err := DefaultCredentialPath(); err == nil {
			t.Errorf("accepted %q for accounts", value)
		}
		if _, err := DefaultInstanceTokenPath(); err == nil {
			t.Errorf("accepted %q for tokens", value)
		}
	}
}
