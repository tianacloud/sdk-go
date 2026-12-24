package tiana

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/net/http2"
)

func TestNativeHTTPContract(t *testing.T) {
	b, err := os.ReadFile("testdata/native-tunnel.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if json.Unmarshal(b, &v) != nil || v["path"] != nativePath || v["subprotocol"] != nativeProtocol || v["max_message_bytes"] != float64(nativeChunk) || v["message_type"] != "binary" || v["inner_alpn"] != "h2" {
		t.Fatal("native contract mismatch")
	}
}

func TestTransportAllowlist(t *testing.T) {
	for _, mode := range []string{"no-alpn", "no-overlap", "manual", "405", "501", "envoy-404", "dated-404", "plain-404", "business-404", "body-404", "marked-404", "other-404", "403", "407", "503", "marker-405", "typed-405", "wrong-protocol", "bad-inner", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			var direct, outer, inner atomic.Int32
			entered := make(chan struct{}, 1)
			innerTLS := testTLS(t, "endpoint")
			if mode == "bad-inner" {
				innerTLS = testTLS(t, "wrong")
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "CONNECT" {
					direct.Add(1)
					switch mode {
					case "envoy-404", "dated-404", "plain-404", "business-404", "body-404", "marked-404", "other-404":
						if mode != "dated-404" {
							w.Header()["Date"] = nil
						}
						w.Header()["Content-Length"] = nil
						if mode != "plain-404" {
							w.Header().Set("Server", "envoy")
						}
						switch mode {
						case "business-404":
							w.Header().Set("Tiana-Error-Code", "NOT_FOUND")
						case "marked-404":
							w.Header().Set("Tiana-Request-Id", "")
						case "other-404":
							w.Header().Set("Server", "other")
						}
						w.WriteHeader(404)
						if mode == "body-404" {
							w.(http.Flusher).Flush()
							_, _ = w.Write([]byte("missing"))
						}
					case "marker-405":
						w.Header().Set("Tiana-Request-Id", "")
						w.WriteHeader(405)
					case "typed-405":
						w.Header().Set("Tiana-Error-Code", "ACCESS_DENIED")
						w.WriteHeader(405)
					case "405":
						w.WriteHeader(405)
					case "501":
						w.WriteHeader(501)
					case "403":
						w.WriteHeader(403)
					case "407":
						w.WriteHeader(407)
					case "503":
						w.WriteHeader(503)
					default:
						t.Error("unexpected CONNECT")
						w.WriteHeader(500)
					}
					return
				}
				outer.Add(1)
				if r.URL.Path != nativePath || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Authorization") != "" || r.TLS.ServerName != testEndpoint+testEndpointSuffix || r.ProtoMajor != 1 {
					t.Error("outer envelope")
				}
				if mode == "cancel" {
					entered <- struct{}{}
					<-r.Context().Done()
					return
				}
				opts := &websocket.AcceptOptions{Subprotocols: []string{nativeProtocol}}
				if mode == "wrong-protocol" {
					opts.Subprotocols = nil
				}
				ws, err := websocket.Accept(w, r, opts)
				if err != nil {
					return
				}
				defer ws.CloseNow()
				raw := websocket.NetConn(r.Context(), ws, websocket.MessageBinary)
				ws.SetReadLimit(nativeChunk)
				c := tls.Server(raw, innerTLS)
				if c.Handshake() != nil {
					return
				}
				(&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					inner.Add(1)
					if r.Header.Get("Proxy-Authorization") != "Bearer synthetic" {
						t.Error("missing inner auth")
					}
					echoHandler(w, r)
				})})
			}))
			srv.EnableHTTP2 = true
			srv.TLS = testTLS(t, "endpoint")
			srv.TLS.NextProtos = []string{"h2", "http/1.1"}
			if mode == "no-alpn" || mode == "bad-inner" || mode == "wrong-protocol" || mode == "cancel" {
				srv.TLS.NextProtos = []string{}
			}
			if mode == "no-overlap" {
				srv.TLS.NextProtos = []string{"http/1.1"}
			}
			srv.StartTLS()
			defer srv.Close()
			token, _ := NewToken("synthetic")
			route := ""
			client, err := NewClient(Config{Endpoint: testEndpoint + testEndpointSuffix, DialAddress: srv.Listener.Addr().String(), RootCAs: testRoots(t, "endpoint"), Token: token, ForceWSS: mode == "manual", OnTransport: func(v, _ string) { route = v }})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if mode == "cancel" {
				go func() {
					select {
					case <-entered:
						cancel()
					case <-ctx.Done():
					}
				}()
			}
			stream, err := client.Connect(ctx, Git)
			switch mode {
			case "403", "407", "503", "marker-405", "typed-405", "plain-404", "business-404", "body-404", "marked-404", "other-404":
				if err == nil || outer.Load() != 0 || direct.Load() != 1 {
					t.Fatalf("unexpected fallback %v %d", err, outer.Load())
				}
				return
			case "cancel", "bad-inner", "wrong-protocol":
				if route != "wss" {
					t.Fatalf("missing failed WSS route: %q", route)
				}
				if err == nil || inner.Load() != 0 || outer.Load() != 1 || mode == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected handshake %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			readExact(t, stream, "HELLO")
			payload := bytes.Repeat([]byte("native"), 128<<10)
			done := make(chan error, 1)
			go func() {
				_, e := stream.Write(payload)
				if e == nil {
					e = stream.CloseWrite()
				}
				done <- e
			}()
			if _, err := io.CopyN(io.Discard, stream, int64(len(payload))); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			sibling, err := client.Connect(ctx, MySQL)
			if err != nil {
				t.Fatal(err)
			}
			defer sibling.Close()
			if route != "wss" || outer.Load() != 1 || inner.Load() != 2 {
				t.Fatal("WSS session not reused")
			}
		})
	}
}

func TestH2ProtocolRefusalBeforeAcceptanceOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		want int32
	}{
		{"rst", 1}, {"goaway", 1}, {"processed", 0}, {"accepted", 0}, {"generic", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var upgrades atomic.Int32
			config := testTLS(t, "endpoint")
			config.NextProtos = []string{"h2", "http/1.1"}
			s := listenTest(t, config, func(conn *tls.Conn) {
				if conn.ConnectionState().NegotiatedProtocol == "http/1.1" {
					upgrades.Add(1)
					return
				}
				p := newPeer(t, conn, 65535)
				if p == nil {
					return
				}
				for {
					f, err := p.fr.ReadFrame()
					if err != nil {
						return
					}
					if h, ok := f.(*http2.MetaHeadersFrame); ok {
						switch tc.name {
						case "goaway":
							p.fr.WriteGoAway(0, http2.ErrCodeHTTP11Required, nil)
						case "processed":
							p.fr.WriteGoAway(h.StreamID, http2.ErrCodeHTTP11Required, nil)
						case "generic":
							p.fr.WriteRSTStream(h.StreamID, http2.ErrCodeProtocol)
						default:
							if tc.name == "accepted" {
								p.success(h.StreamID, values(h)["tiana-request-id"], false)
							}
							p.fr.WriteRSTStream(h.StreamID, http2.ErrCodeHTTP11Required)
						}
						return
					}
				}
			})
			client := clientFor(t, s, nil)
			stream, err := client.Connect(context.Background(), Git)
			if err == nil {
				defer stream.Close()
				if tc.name != "accepted" {
					t.Fatal("unexpected successful CONNECT")
				}
				_, err = stream.Read(make([]byte, 1))
			}
			if err == nil || upgrades.Load() != tc.want {
				t.Fatalf("upgrades=%d err=%v", upgrades.Load(), err)
			}
		})
	}
}
