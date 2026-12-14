// Package cron protects HTTP handlers called by Tiana scheduled tasks.
package cron

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/tianacloud/sdk-go/tianaauth"
)

type verifier struct {
	instanceID string
	keys       map[string]ed25519.PublicKey
}

func load() verifier {
	path := os.Getenv(tianaauth.KeysFileEnv)
	if path == "" {
		path = tianaauth.DefaultKeysFile
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return verifier{}
	}
	var local struct {
		InstanceID string `json:"instance_id"`
	}
	if json.Unmarshal(data, &local) != nil || local.InstanceID == "" {
		return verifier{}
	}
	keys, err := tianaauth.LoadKeySet(data)
	if err != nil {
		return verifier{}
	}
	return verifier{local.InstanceID, keys}
}

// HandlerFunc verifies the target, request bytes and trigger time before
// calling next. Use run_id in the authenticated body to deduplicate work.
func HandlerFunc(next http.HandlerFunc) http.HandlerFunc {
	return handler(next, time.Now)
}

func handler(next http.HandlerFunc, now func() time.Time) http.HandlerFunc {
	local := sync.OnceValue(load)
	return func(w http.ResponseWriter, r *http.Request) {
		if !local().verify(r, now().Unix()) {
			http.Error(w, "CRON_SIGNATURE_INVALID", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (v verifier) verify(r *http.Request, now int64) bool {
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}
	kid := r.Header.Get("X-Tiana-Cron-Key-Id")
	key, ok := v.keys[kid]
	if !ok {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(r.Header.Get("X-Tiana-Cron-Signature"))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return false
	}
	var event struct {
		TriggerAt int64 `json:"trigger_at"`
	}
	if json.Unmarshal(body, &event) != nil || event.TriggerAt < now-180 || event.TriggerAt > now+180 {
		return false
	}
	input := fmt.Appendf(nil, "tiana-cron-v1\n%s\n%s\n%s\n%s\n%d\n%x", kid, v.instanceID, r.Method, r.URL.EscapedPath(), event.TriggerAt, sha256.Sum256(body))
	if !ed25519.Verify(key, input, sig) {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}
