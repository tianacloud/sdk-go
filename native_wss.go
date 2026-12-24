package tiana

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"

	"github.com/coder/websocket"
	"github.com/tianacloud/sdk-go/outbound"
)

const (
	nativePath     = "/v1/tunnel"
	nativeProtocol = "tiana-tunnel-v1"
	nativeChunk    = 32 << 10
)

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	if c.cfg.Network == nil {
		return (&net.Dialer{}).DialContext(ctx, "tcp", c.cfg.DialAddress)
	}
	return c.cfg.Network.DialTunnel(ctx, outbound.Target{URL: &url.URL{Scheme: "https", Host: net.JoinHostPort(c.cfg.Endpoint, c.cfg.Port)}, DialAddress: c.cfg.DialAddress})
}

// Use the same dial policy, SNI and roots on both routes. The upgrade never
// carries a Gateway token and cannot redirect the socket to another origin.
func (c *Client) dialWSS(ctx context.Context) (net.Conn, error) {
	outer := c.tls.Clone()
	outer.NextProtos = []string{"http/1.1"}
	tr := &http.Transport{
		DialTLSContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			raw, err := c.dial(dialCtx)
			if err != nil {
				return nil, err
			}
			conn := tls.Client(raw, outer)
			if err := conn.HandshakeContext(dialCtx); err != nil {
				raw.Close()
				return nil, err
			}
			return conn, nil
		}, DisableCompression: true, MaxResponseHeaderBytes: 16384,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ws, resp, err := websocket.Dial(ctx, "wss://"+c.cfg.Endpoint+nativePath, &websocket.DialOptions{
		HTTPClient: client, Subprotocols: []string{nativeProtocol},
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, contextFailure(ctx.Err(), false)
		}
		var proxyError *outbound.Error
		if errors.As(err, &proxyError) {
			return nil, proxyError
		}

		return nil, failure(TLS, "WSS handshake failed", false)
	}
	if ws.Subprotocol() != nativeProtocol || len(resp.Header.Values("Sec-WebSocket-Protocol")) != 1 {
		_ = ws.CloseNow()
		return nil, failure(Response, "WSS subprotocol mismatch", false)
	}
	// The dial context ends after setup. The session owns the resulting stream.
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	ws.SetReadLimit(nativeChunk)
	return &wsStream{nc, ws}, nil
}

type wsStream struct {
	net.Conn
	ws *websocket.Conn
}

func (s *wsStream) Close() error {
	// Abort the physical socket first so Close cannot wait on a dead peer.
	_ = s.ws.CloseNow()
	return s.Conn.Close()
}
func (s *wsStream) Write(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		count, err := s.Conn.Write(p[n:min(n+nativeChunk, len(p))])
		n += count
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func alpnAlert(err error) bool {
	// crypto/tls exposes a remote TLS alert through net.OpError with an
	// unexported alert type. Match only no_application_protocol (120).
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "remote error" && op.Err.Error() == "tls: no application protocol"
}

func (c *Client) openTLS(ctx context.Context, wss bool) (*tls.Conn, error) {
	var raw net.Conn
	var err error
	if wss {
		raw, err = c.dialWSS(ctx)
	} else {
		raw, err = c.dial(ctx)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, contextFailure(ctx.Err(), false)
		}
		var typed *Error
		if errors.As(err, &typed) {
			return nil, typed
		}
		if errors.Is(err, context.Canceled) {
			return nil, contextFailure(context.Canceled, false)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, contextFailure(context.DeadlineExceeded, false)
		}
		var pe *outbound.Error
		if errors.As(err, &pe) {
			e := failure(Proxy, "proxy establishment failed", false)
			e.ProxyStatus = pe.ProxyStatus
			e.cause = pe
			return nil, e
		}
		var dns *net.DNSError
		e := failure(TCP, "connection failed", false)
		if errors.As(err, &dns) {
			e.cause = &net.DNSError{Err: "resolution failed"}
		} else if errors.Is(err, connectionRefused) {
			e.cause = connectionRefused
		}
		return nil, e
	}
	conn := tls.Client(raw, c.tls)
	err = conn.HandshakeContext(ctx)
	if err == nil && conn.ConnectionState().NegotiatedProtocol == "h2" {
		return conn, nil
	}
	_ = raw.Close()
	if ctx.Err() != nil {
		return nil, contextFailure(ctx.Err(), false)
	}
	if err == nil || alpnAlert(err) {
		return nil, blocked(TLS, "ALPN h2 required", "alpn_h2")
	}
	return nil, failure(TLS, "certificate verification or handshake failed", false)
}

func blocked(kind ErrorKind, message, reason string) *Error {
	e := failure(kind, message, false)
	e.fallback = reason
	return e
}
func fallbackReason(err error) string {
	var e *Error
	if errors.As(err, &e) && !e.Committed {
		return e.fallback
	}
	return ""
}
