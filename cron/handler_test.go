package cron

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tianacloud/sdk-go/tianaauth"
)

const vectorBody = `{"name":"例","trigger_at":1800000000,"task_id":"cron-1","schedule":"* * * * *","timezone":"UTC","scheduled_at":1800000000,"run_id":"req-1","manual":false}`
const vectorSignature = "8GzdEWN4WYGc4RWQRpQfxdkXEQzDF386yupoZ3OWHlYvF36kD_vux5ubB9Ike5dbq3SqvnOF-cJOqKkAZBt2DQ"
const vectorPublic = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik"

func TestSignedFunctionRequest(t *testing.T) {
	const path = "/run/%E4%BE%8B"
	file := filepath.Join(t.TempDir(), "keys.json")
	t.Setenv(tianaauth.KeysFileEnv, file)
	for _, tc := range []struct {
		name, method, target, kid, signature, body, instance string
		skew                                                 int64
		allowed                                              bool
	}{
		{"valid", "POST", path, "k1", vectorSignature, vectorBody, "fn-1", 0, true},
		{"late boundary", "POST", path, "k1", vectorSignature, vectorBody, "fn-1", 180, true},
		{"early boundary", "POST", path, "k1", vectorSignature, vectorBody, "fn-1", -180, true},
		{"expired", "POST", path, "k1", vectorSignature, vectorBody, "fn-1", 181, false},
		{"future", "POST", path, "k1", vectorSignature, vectorBody, "fn-1", -181, false},
		{"other function", "POST", path, "k1", vectorSignature, vectorBody, "fn-2", 0, false},
		{"no instance", "POST", path, "k1", vectorSignature, vectorBody, "", 0, false},
		{"ordinary", "POST", path, "", "", vectorBody, "fn-1", 0, false},
		{"unknown key", "POST", path, "k2", vectorSignature, vectorBody, "fn-1", 0, false},
		{"bad signature", "POST", path, "k1", strings.Repeat("A", 86), vectorBody, "fn-1", 0, false},
		{"post bytes", "POST", path, "k1", vectorSignature, vectorBody + " ", "fn-1", 0, false},
		{"method", "PUT", path, "k1", vectorSignature, vectorBody, "fn-1", 0, false},
		{"path", "POST", "/else", "k1", vectorSignature, vectorBody, "fn-1", 0, false},
		{"query", "POST", path + "?x", "k1", vectorSignature, vectorBody, "fn-1", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := `{"instance_id":"` + tc.instance + `","keys":[{"kid":"k1","alg":"EdDSA","public_key":"` + vectorPublic + `"}]}`
			if err := os.WriteFile(file, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			calls := 0
			h := handler(func(w http.ResponseWriter, r *http.Request) {
				calls++
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != vectorBody {
					t.Fatal("body changed")
				}
				w.WriteHeader(204)
			}, func() time.Time { return time.Unix(1800000000+tc.skew, 0) })
			for i := 1; i <= 2; i++ {
				r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
				r.Header.Set("X-Tiana-Cron-Key-Id", tc.kid)
				r.Header.Set("X-Tiana-Cron-Signature", tc.signature)
				w := httptest.NewRecorder()
				h(w, r)
				if tc.allowed && (w.Code != 204 || calls != i) || !tc.allowed && (w.Code != 403 || calls != 0) {
					t.Fatalf("status %d calls %d", w.Code, calls)
				}
				if i == 1 {
					if err := os.Remove(file); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestSharedKeyDoesNotSharePurpose(t *testing.T) {
	encode := base64.RawURLEncoding.EncodeToString
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	keys := map[string]ed25519.PublicKey{"k1": key.Public().(ed25519.PublicKey)}
	auth, err := tianaauth.New(tianaauth.Config{WebID: "web-1", PublicKeys: keys, Now: func() time.Time { return time.Unix(1800000000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	header := encode([]byte(`{"alg":"EdDSA","kid":"k1"}`))
	claims := encode([]byte(`{"iss":"tiana-cf-web-auth","ver":1,"web_id":"web-1","sub":"p1","iat":1800000000,"exp":1800000300}`))
	message := header + "." + claims
	sig := encode(ed25519.Sign(key, []byte(message)))
	if _, err = auth.Verify(message + "." + sig); err != nil {
		t.Fatal(err)
	}
	if _, err = auth.Verify(message + "." + vectorSignature); err == nil {
		t.Fatal("accepted a Cron signature for a Web session")
	}
	r := httptest.NewRequest("POST", "/run/%E4%BE%8B", strings.NewReader(vectorBody))
	r.Header.Set("X-Tiana-Cron-Key-Id", "k1")
	r.Header.Set("X-Tiana-Cron-Signature", sig)
	if (verifier{"fn-1", keys}).verify(r, 1800000000) {
		t.Fatal("accepted a Web signature for a Cron invocation")
	}
}

func TestSharedKeyRotation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "keys.json")
	t.Setenv(tianaauth.KeysFileEnv, file)
	now := func() time.Time { return time.Unix(1800000000, 0) }
	encode := base64.RawURLEncoding.EncodeToString
	keys := map[string]ed25519.PrivateKey{"old": ed25519.NewKeyFromSeed(make([]byte, 32)), "new": ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))}
	// A planned handoff can deliver a slot older than the verification window.
	body := strings.Replace(vectorBody, `"scheduled_at":1800000000`, `"scheduled_at":1799999400`, 1)
	for _, phase := range []string{"old", "old,new", "new"} {
		var entries []string
		for _, id := range strings.Split(phase, ",") {
			entries = append(entries, fmt.Sprintf("{\"kid\":%q,\"alg\":\"EdDSA\",\"public_key\":%q}", id, encode(keys[id].Public().(ed25519.PublicKey))))
		}
		data := []byte("{\"instance_id\":\"fn-1\",\"keys\":[" + strings.Join(entries, ",") + "]}")
		if err := os.WriteFile(file, data, 0600); err != nil {
			t.Fatal(err)
		}
		pub, err := tianaauth.LoadKeySet(data)
		if err != nil {
			t.Fatal(err)
		}
		auth, err := tianaauth.New(tianaauth.Config{WebID: "web-1", PublicKeys: pub, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		callback := handler(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }, now)
		for id, key := range keys {
			want := strings.Contains(phase, id)
			header := encode([]byte(fmt.Sprintf("{\"alg\":\"EdDSA\",\"kid\":%q}", id)))
			token := header + "." + encode([]byte(`{"iss":"tiana-cf-web-auth","ver":1,"web_id":"web-1","sub":"p1","iat":1800000000,"exp":1800000300}`))
			_, err := auth.Verify(token + "." + encode(ed25519.Sign(key, []byte(token))))
			if (err == nil) != want {
				t.Fatalf("%s Web %s: %v", phase, id, err)
			}
			r := httptest.NewRequest("POST", "/scheduled", strings.NewReader(body))
			r.Header.Set("X-Tiana-Cron-Key-Id", id)
			msg := fmt.Sprintf("tiana-cron-v1\n%s\nfn-1\nPOST\n/scheduled\n1800000000\n%x", id, sha256.Sum256([]byte(body)))
			r.Header.Set("X-Tiana-Cron-Signature", encode(ed25519.Sign(key, []byte(msg))))
			w := httptest.NewRecorder()
			callback(w, r)
			if (w.Code == 204) != want {
				t.Fatalf("%s cron %s: %d", phase, id, w.Code)
			}
		}
	}
}

func TestMissingKeyFile(t *testing.T) {
	t.Setenv(tianaauth.KeysFileEnv, filepath.Join(t.TempDir(), "absent"))
	r := httptest.NewRequest("POST", "/run/%E4%BE%8B", strings.NewReader(vectorBody))
	r.Header.Set("X-Tiana-Cron-Key-Id", "k1")
	r.Header.Set("X-Tiana-Cron-Signature", vectorSignature)
	w := httptest.NewRecorder()
	handler(func(http.ResponseWriter, *http.Request) { t.Fatal("entered business handler") }, func() time.Time { return time.Unix(1800000000, 0) })(w, r)
	if w.Code != 403 {
		t.Fatalf("status %d", w.Code)
	}
}
