// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package http_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwedgwood/revln"
	revhttp "github.com/cwedgwood/revln/http"
)

// These tests are black-box (package http_test): they exercise only the exported
// surface, exactly as an integrator would.

// boxServer starts an httptest server mounting the revln upgrade handler at
// revhttp.DefaultPath, optionally behind middleware.
func boxServer(t *testing.T, srv *revln.Server, opts revhttp.HandlerOptions, middleware func(http.Handler) http.Handler) (endpoint string, mux *http.ServeMux) {
	t.Helper()
	h, err := revhttp.NewHandler(srv, opts)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	var mounted http.Handler = h
	if middleware != nil {
		mounted = middleware(h)
	}
	mux = http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, mounted)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts.URL + revhttp.DefaultPath, mux
}

func defaultBoxServer() *revln.Server {
	return &revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute}
}

// TestUpgradeSuccess: the happy path end to end — a 101 upgrade, then a working remote
// listener that a plain TCP client on the box can reach.
func TestUpgradeSuccess(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)

	ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	if ln.Addr().Network() != "tcp" {
		t.Fatalf("Addr().Network() = %q, want tcp", ln.Addr().Network())
	}
	if _, port, _ := net.SplitHostPort(ln.Addr().String()); port == "0" || port == "" {
		t.Fatalf("Addr() = %q — the actual bound port was not returned", ln.Addr())
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()

	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial the bound address: %v", err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "round-trip"); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len("round-trip"))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "round-trip" {
		t.Fatalf("echo = %q", got)
	}
}

// TestHTTPOverUpgradedListener: an ordinary net/http server over the listener the HTTP
// carrier produced. Two HTTP layers, neither aware of the other.
func TestHTTPOverUpgradedListener(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)
	ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	app := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "app-ok") }),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go app.Serve(ln)
	t.Cleanup(func() { app.Close() })

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatalf("app request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "app-ok" {
		t.Fatalf("body = %q", body)
	}
}

// TestWrongEndpointRejected: a path that is not the handler must not upgrade.
func TestWrongEndpointRejected(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)
	wrong := strings.TrimSuffix(endpoint, revhttp.DefaultPath) + "/not-here"

	_, err := revhttp.Listen(t.Context(), wrong, "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	ue, ok := errors.AsType[*revhttp.UpgradeError](err)
	if !ok {
		t.Fatalf("Listen at a wrong path = %v, want *UpgradeError", err)
	}
	if ue.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d, want 404", ue.StatusCode)
	}
}

// TestNonUpgradeRequestRejected: the handler must refuse anything that is not a proper
// upgrade — a plain GET, a wrong protocol token, a missing Connection token, a non-GET
// method, or a request with a body.
func TestNonUpgradeRequestRejected(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)

	cases := []struct {
		name       string
		method     string
		body       io.Reader
		header     http.Header
		wantStatus int
	}{
		{"plain GET", "GET", nil, nil, http.StatusUpgradeRequired},
		{"missing Connection token", "GET", nil, http.Header{"Upgrade": {"revln/4"}}, http.StatusUpgradeRequired},
		{"missing Upgrade token", "GET", nil, http.Header{"Connection": {"Upgrade"}}, http.StatusUpgradeRequired},
		{"wrong protocol token", "GET", nil, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}, http.StatusUpgradeRequired},
		{"stale version token", "GET", nil, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"revln/3"}}, http.StatusUpgradeRequired},
		{"wrong method", "POST", strings.NewReader(""), http.Header{"Connection": {"Upgrade"}, "Upgrade": {"revln/4"}}, http.StatusMethodNotAllowed},
		{"request with a body", "GET", strings.NewReader("body"), http.Header{"Connection": {"Upgrade"}, "Upgrade": {"revln/4"}}, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, endpoint, tc.body)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			for k, vs := range tc.header {
				for _, v := range vs {
					req.Header.Add(k, v)
				}
			}
			resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, resp.Body)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if tc.wantStatus == http.StatusUpgradeRequired && resp.Header.Get("Upgrade") != revhttp.UpgradeProtocol {
				t.Fatalf("426 advertises Upgrade %q, want the token it speaks, %q", resp.Header.Get("Upgrade"), revhttp.UpgradeProtocol)
			}
		})
	}
}

// TestClientAgainstV3Endpoint: a v4 consumer meeting a v3 box handler gets an
// *UpgradeError whose 426 status and message name the version the endpoint speaks.
func TestClientAgainstV3Endpoint(t *testing.T) {
	v3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Upgrade", "revln/3")
		w.Header().Set("Connection", "Upgrade")
		http.Error(w, "unsupported upgrade protocol: this endpoint speaks revln/3", http.StatusUpgradeRequired)
	}))
	defer v3.Close()
	_, err := revhttp.Listen(t.Context(), v3.URL+revhttp.DefaultPath, "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	ue, ok := errors.AsType[*revhttp.UpgradeError](err)
	if !ok || ue.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("Listen against a v3 endpoint = %v, want a 426 *UpgradeError", err)
	}
	if !strings.Contains(err.Error(), "revln/3") {
		t.Fatalf("error %q does not name the endpoint's version", err)
	}
}

// TestAuthMiddlewareAndHeaderForwarding: authentication is ordinary HTTP. The header the
// caller supplies reaches the middleware verbatim, and a rejection is a normal HTTP
// status the client can branch on.
func TestAuthMiddlewareAndHeaderForwarding(t *testing.T) {
	const token = "Bearer s3cr3t"
	var (
		mu   sync.Mutex
		seen []string
	)
	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, r.Header.Get("Authorization"))
			mu.Unlock()
			if r.Header.Get("Authorization") != token {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, auth)

	// Without the credential: a plain 401, before any upgrade.
	_, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	ue, ok := errors.AsType[*revhttp.UpgradeError](err)
	if !ok || ue.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated Listen = %v, want an *UpgradeError with 401", err)
	}
	if !strings.Contains(ue.Body, "unauthorized") {
		t.Fatalf("UpgradeError.Body = %q, want the middleware's message", ue.Body)
	}

	// With it: the upgrade succeeds and the header arrived verbatim.
	ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0",
		revhttp.ListenOptions{Header: http.Header{"Authorization": {token}}})
	if err != nil {
		t.Fatalf("authenticated Listen: %v", err)
	}
	defer ln.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != "" || seen[1] != token {
		t.Fatalf("middleware saw %q, want [\"\", %q]", seen, token)
	}
}

// TestInvalidHeadersRejected is the injection guard. A CR/LF or control byte in a value,
// an invalid field name, or a caller-controlled framing/hop-by-hop header must produce an
// ERROR — never a silent drop, which would let a caller believe a credential was sent.
func TestInvalidHeadersRejected(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)

	cases := []struct {
		name   string
		header http.Header
	}{
		{"CRLF in value", http.Header{"X-Test": {"a\r\nX-Evil: 1"}}},
		{"LF in value", http.Header{"X-Test": {"a\nX-Evil: 1"}}},
		{"CR in value", http.Header{"X-Test": {"a\rb"}}},
		{"NUL in value", http.Header{"X-Test": {"a\x00b"}}},
		{"control byte in value", http.Header{"X-Test": {"a\x07b"}}},
		{"space in field name", http.Header{"X Test": {"v"}}},
		{"colon in field name", http.Header{"X:Test": {"v"}}},
		{"empty field name", http.Header{"": {"v"}}},
		{"Connection", http.Header{"Connection": {"close"}}},
		{"Upgrade", http.Header{"Upgrade": {"websocket"}}},
		{"Content-Length", http.Header{"Content-Length": {"10"}}},
		{"Transfer-Encoding", http.Header{"Transfer-Encoding": {"chunked"}}},
		{"Host", http.Header{"Host": {"evil.example"}}},
		{"TE", http.Header{"Te": {"trailers"}}},
		{"Trailer", http.Header{"Trailer": {"X-Thing"}}},
		{"Keep-Alive", http.Header{"Keep-Alive": {"timeout=5"}}},
		{"Proxy-Connection", http.Header{"Proxy-Connection": {"keep-alive"}}},
		{"Expect", http.Header{"Expect": {"100-continue"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := revhttp.ValidateHeader(tc.header); err == nil {
				t.Fatalf("ValidateHeader accepted %v", tc.header)
			}
			ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0",
				revhttp.ListenOptions{Header: tc.header})
			if err == nil {
				ln.Close()
				t.Fatalf("Listen accepted %v — headers must never be silently dropped", tc.header)
			}
			if _, isUpgrade := errors.AsType[*revhttp.UpgradeError](err); isUpgrade {
				t.Fatalf("Listen reached the network with an invalid header (%v); it must fail locally", err)
			}
		})
	}

	// A tab is legal inside a value and must NOT be rejected.
	if err := revhttp.ValidateHeader(http.Header{"X-Test": {"a\tb"}}); err != nil {
		t.Fatalf("ValidateHeader rejected a legal horizontal tab: %v", err)
	}
	if err := revhttp.ValidateHeader(nil); err != nil {
		t.Fatalf("ValidateHeader(nil) = %v, want nil", err)
	}
}

// TestEndpointValidation: a malformed or non-HTTP endpoint fails locally with a clear
// error instead of dialing something unexpected.
func TestEndpointValidation(t *testing.T) {
	cases := []string{
		"",
		"://nope",
		"ftp://box.example/revln",
		"revln://box.example/revln",
		"http://",
		"/relative/path",
		"http://user:pass@box.example/revln",
	}
	for _, endpoint := range cases {
		t.Run(endpoint, func(t *testing.T) {
			if ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0", revhttp.ListenOptions{}); err == nil {
				ln.Close()
				t.Fatalf("Listen accepted endpoint %q", endpoint)
			}
		})
	}
	if _, err := revhttp.Listen(nilContext(), "http://x/revln", "tcp", "127.0.0.1:0", revhttp.ListenOptions{}); err == nil {
		t.Fatal("Listen accepted a nil context")
	}
}

// TestNewHandlerFailsClosed: a handler must not be mountable without a listen policy or
// a server — a nil policy would be an open relay that can never actually bind, i.e. a
// wiring mistake worth catching at construction.
func TestNewHandlerFailsClosed(t *testing.T) {
	if _, err := revhttp.NewHandler(nil, revhttp.HandlerOptions{}); err == nil {
		t.Fatal("NewHandler accepted a nil *revln.Server")
	}
	if _, err := revhttp.NewHandler(&revln.Server{}, revhttp.HandlerOptions{}); err == nil {
		t.Fatal("NewHandler accepted a Server with a nil Listen policy")
	}
}

// TestHandlerContextCancelsHijackedSession is the http.Server.Shutdown gap: Shutdown does
// NOT own hijacked connections, so the handler's parent context must be able to end
// in-flight sessions.
func TestHandlerContextCancelsHijackedSession(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{Context: ctx}, nil)

	ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	boundAddr := ln.Addr().String()

	acceptErr := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		acceptErr <- err
	}()

	cancel()

	select {
	case err := <-acceptErr:
		if err == nil {
			t.Fatal("Accept returned a conn after the handler context was cancelled")
		}
		if !errors.Is(err, revln.ErrSessionClosed) {
			t.Fatalf("Accept = %v, want a cause wrapping revln.ErrSessionClosed", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancelling the handler context did not end the hijacked session")
	}

	// The bound address on the box must be released too.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", boundAddr, 200*time.Millisecond); err != nil {
			return
		} else {
			c.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the box address is still accepting after the handler context was cancelled")
}

// TestServerShutdownDoesNotKillHijackedSession documents the flip side: because
// http.Server.Shutdown does not own hijacked conns, an established session SURVIVES it.
// That is the behavior HandlerOptions.Context exists to complement.
func TestServerShutdownDoesNotKillHijackedSession(t *testing.T) {
	h, err := revhttp.NewHandler(defaultBoxServer(), revhttp.HandlerOptions{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, h)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ln, err := revhttp.Listen(t.Context(), ts.URL+revhttp.DefaultPath, "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()

	shutCtx, shutCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer shutCancel()
	if err := ts.Config.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	// The relay still works.
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial after Shutdown: %v", err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "alive"); err != nil {
		t.Fatalf("write after Shutdown: %v", err)
	}
	got := make([]byte, 5)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "alive" {
		t.Fatalf("relay stopped working after http.Server.Shutdown: %q %v", got, err)
	}
}

// TestListenerCloseEndsUpgradedSession: closing the listener releases the box's address
// and, once nothing is in flight, tears the upgraded connection down.
func TestListenerCloseEndsUpgradedSession(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)
	ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	boundAddr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if l2, err := net.Listen("tcp", boundAddr); err == nil {
			l2.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("address %s not released after Listener.Close", boundAddr)
}

// TestPolicyRejectionSurvivesTheCarrier: a box-side policy refusal must reach the caller
// as the native typed error, not be flattened into an HTTP status by the adapter.
func TestPolicyRejectionSurvivesTheCarrier(t *testing.T) {
	// A dynamically chosen range keeps the test hermetic: it never depends on a
	// particular port being free, and the request below is refused for being non-loopback
	// regardless of which port it names.
	lo, hi := freeTCPRange(t)
	srv := &revln.Server{Listen: revln.LoopbackPolicy(lo, hi), MaxTTL: time.Minute}
	endpoint, _ := boxServer(t, srv, revhttp.HandlerOptions{}, nil)

	notLoopback := net.JoinHostPort("0.0.0.0", strconv.Itoa(lo))
	_, err := revhttp.Listen(t.Context(), endpoint, "tcp", notLoopback, revhttp.ListenOptions{})
	if !errors.Is(err, revln.ErrDenied) {
		t.Fatalf("Listen = %v, want revln.ErrDenied", err)
	}
	le, ok := errors.AsType[*revln.ListenError](err)
	if !ok || le.Code != revln.CodeDenied {
		t.Fatalf("Listen error %v is not a *revln.ListenError with CodeDenied", err)
	}
}

// TestSessionOptionsForwarded: revln.ListenOptions reach the native layer through the
// adapter — here, Once.
func TestSessionOptionsForwarded(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)
	ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0",
		revhttp.ListenOptions{Session: revln.ListenOptions{Once: true}})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	select {
	case ac := <-accepted:
		defer ac.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("no accept")
	}
	if _, err := ln.Accept(); !errors.Is(err, revln.ErrRemoteClosed) {
		t.Fatalf("second Accept with Once = %v, want revln.ErrRemoteClosed", err)
	}
}

// TestUpgradeOverTLS: an https endpoint works, which is the documented way to protect the
// credential and the relayed bytes.
func TestUpgradeOverTLS(t *testing.T) {
	h, err := revhttp.NewHandler(defaultBoxServer(), revhttp.HandlerOptions{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, h)
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	pool := ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	ln, err := revhttp.Listen(t.Context(), ts.URL+revhttp.DefaultPath, "tcp", "127.0.0.1:0",
		revhttp.ListenOptions{TLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}})
	if err != nil {
		t.Fatalf("Listen over TLS: %v", err)
	}
	defer ln.Close()
	if ln.Addr().String() == "" {
		t.Fatal("no bound address over TLS")
	}
}

// TestTLSVerificationIsEnforced: without the test CA the handshake must fail — the
// adapter does not silently skip verification.
func TestTLSVerificationIsEnforced(t *testing.T) {
	h, err := revhttp.NewHandler(defaultBoxServer(), revhttp.HandlerOptions{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, h)
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	if ln, err := revhttp.Listen(t.Context(), ts.URL+revhttp.DefaultPath, "tcp", "127.0.0.1:0",
		revhttp.ListenOptions{HandshakeTimeout: 5 * time.Second}); err == nil {
		ln.Close()
		t.Fatal("Listen accepted an untrusted TLS certificate")
	}
	if ln, err := revhttp.Listen(t.Context(), ts.URL+revhttp.DefaultPath, "tcp", "127.0.0.1:0",
		revhttp.ListenOptions{TLSConfig: &tls.Config{InsecureSkipVerify: true}}); err == nil {
		ln.Close()
		t.Fatal("Listen accepted TLSConfig.InsecureSkipVerify")
	}
}

// TestDialContextOverride: a caller-supplied transport is used verbatim.
func TestDialContextOverride(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)
	var dialed int
	var mu sync.Mutex
	ln, err := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0", revhttp.ListenOptions{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			mu.Lock()
			dialed++
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	mu.Lock()
	defer mu.Unlock()
	if dialed != 1 {
		t.Fatalf("DialContext called %d times, want 1", dialed)
	}
}

// TestNon101ResponseRejected: a server that answers 200 with an ordinary body must not
// be mistaken for a successful upgrade.
func TestNon101ResponseRejected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "definitely not an upgrade")
	}))
	defer ts.Close()
	_, err := revhttp.Listen(t.Context(), ts.URL+"/revln", "tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	ue, ok := errors.AsType[*revhttp.UpgradeError](err)
	if !ok {
		t.Fatalf("Listen = %v, want *UpgradeError", err)
	}
	if ue.StatusCode != http.StatusOK || !strings.Contains(ue.Body, "not an upgrade") {
		t.Fatalf("UpgradeError = %+v", ue)
	}
	if ue.Error() == "" {
		t.Fatal("UpgradeError.Error() is empty")
	}
}

// TestMalformed101Rejected: a 101 that does not actually offer our protocol is refused,
// so the native handshake never runs against an unknown peer.
func TestMalformed101Rejected(t *testing.T) {
	cases := []struct {
		name    string
		upgrade string
		connHdr string
	}{
		{"missing Upgrade", "", "Upgrade"},
		{"wrong protocol", "websocket", "Upgrade"},
		{"missing Connection", "revln/4", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				var b strings.Builder
				b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
				if tc.upgrade != "" {
					b.WriteString("Upgrade: " + tc.upgrade + "\r\n")
				}
				if tc.connHdr != "" {
					b.WriteString("Connection: " + tc.connHdr + "\r\n")
				}
				b.WriteString("\r\n")
				c.Write([]byte(b.String()))
				time.Sleep(2 * time.Second)
			}()
			_, err = revhttp.Listen(t.Context(), "http://"+ln.Addr().String()+"/revln",
				"tcp", "127.0.0.1:0", revhttp.ListenOptions{HandshakeTimeout: 3 * time.Second})
			ue, ok := errors.AsType[*revhttp.UpgradeError](err)
			if !ok {
				t.Fatalf("Listen = %v, want *UpgradeError", err)
			}
			if ue.Detail == "" {
				t.Fatalf("UpgradeError for a malformed 101 has no Detail: %+v", ue)
			}
		})
	}
}

// TestListenContextCancellation: a black-hole endpoint must not hang past ctx.
func TestListenContextCancellation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(30 * time.Second)
			c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := revhttp.Listen(ctx, "http://"+ln.Addr().String()+"/revln", "tcp", "127.0.0.1:0", revhttp.ListenOptions{}); err == nil {
		t.Fatal("Listen succeeded against a black-hole endpoint")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("Listen took %s — ctx did not abort the upgrade", d)
	}
}

// TestUpgradeProtocolIsVersioned: the HTTP token carries the native protocol version, so
// a version bump is visible (and rejectable) at the HTTP layer.
func TestUpgradeProtocolIsVersioned(t *testing.T) {
	want := fmt.Sprintf("revln/%d", revln.ProtocolVersion)
	if revhttp.UpgradeProtocol != want {
		t.Fatalf("UpgradeProtocol = %q, want %q", revhttp.UpgradeProtocol, want)
	}
}

// nilContext returns a nil context.Context. It exists so the "Listen must reject a nil
// context" assertion can be written without tripping the (otherwise correct) SA1012
// "do not pass a nil Context" check at the call site.
func nilContext() context.Context { return nil }

// TestWebSocketOverHTTPCarrier is the composite-stack acceptance check, and the
// strongest layering claim this package makes. The stack is, outermost first:
//
//	an RFC 6455 WebSocket
//	  over an ordinary http.Server
//	    serving a *revln.Listener
//	      whose session runs over an HTTP/1.1 101 upgrade carrier
//	        served by ANOTHER ordinary http.Server
//
// Two independent HTTP hijacks are nested inside each other, and neither layer knows
// about the other. The WebSocket code here is minimal and stdlib-only; revln and
// revln/http contains NO WebSocket support and must need none.
func TestWebSocketOverHTTPCarrier(t *testing.T) {
	// --- the box: the revln upgrade handler, i.e. the carrier ------------------
	h, err := revhttp.NewHandler(defaultBoxServer(), revhttp.HandlerOptions{Context: t.Context()})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	carrierMux := http.NewServeMux()
	carrierMux.Handle(revhttp.DefaultPath, h)
	boxHTTP := httptest.NewServer(carrierMux)
	defer boxHTTP.Close()

	ln, err := revhttp.Listen(t.Context(), boxHTTP.URL+revhttp.DefaultPath,
		"tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	// --- the application: an http.Server on the revln listener, speaking WS ----
	var (
		serverErr  error
		serverOnce sync.Once
	)
	appMux := http.NewServeMux()
	appMux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected a websocket upgrade", http.StatusBadRequest)
			return
		}
		key := r.Header.Get("Sec-WebSocket-Key")
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			serverOnce.Do(func() { serverErr = fmt.Errorf("hijack over revln: %w", err) })
			return
		}
		defer conn.Close()
		// The upgraded protocol owns the conn now; clear net/http's header deadlines.
		if err := conn.SetDeadline(time.Time{}); err != nil {
			serverOnce.Do(func() { serverErr = fmt.Errorf("clear deadlines after hijack: %w", err) })
			return
		}
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-5AB0DC85B11C"))
		if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"); err != nil {
			serverOnce.Do(func() { serverErr = err })
			return
		}
		if err := brw.Flush(); err != nil {
			serverOnce.Do(func() { serverErr = err })
			return
		}
		// Echo one text frame back, unmasked.
		payload, err := readMaskedTextFrame(brw.Reader)
		if err != nil {
			serverOnce.Do(func() { serverErr = fmt.Errorf("server read frame: %w", err) })
			return
		}
		if _, err := conn.Write(append([]byte{0x81, byte(len(payload))}, payload...)); err != nil {
			serverOnce.Do(func() { serverErr = fmt.Errorf("server write frame: %w", err) })
		}
	})
	app := &http.Server{Handler: appMux, ReadHeaderTimeout: 10 * time.Second}
	go app.Serve(ln)
	defer app.Close()

	// --- the client: a raw TCP dial to the port the BOX bound ------------------
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 10*time.Second)
	if err != nil {
		t.Fatalf("dial the bound address: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("SetDeadline: %v", err)
	}

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	if _, err := io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: "+ln.Addr().String()+"\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: "+key+"\r\nSec-WebSocket-Version: 13\r\n\r\n"); err != nil {
		t.Fatalf("write handshake: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read handshake response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		t.Fatalf("handshake status %s: %s", resp.Status, body)
	}
	want := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-5AB0DC85B11C"))
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != base64.StdEncoding.EncodeToString(want[:]) {
		t.Fatalf("Sec-WebSocket-Accept = %q, want %q", got, base64.StdEncoding.EncodeToString(want[:]))
	}

	// One masked client text frame, echoed back unmasked.
	const msg = "nested upgrades all the way down"
	frame := []byte{0x81, 0x80 | byte(len(msg))}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	frame = append(frame, mask[:]...)
	for i := range len(msg) {
		frame = append(frame, msg[i]^mask[i%4])
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		t.Fatalf("read echo header: %v", err)
	}
	if hdr[0] != 0x81 {
		t.Fatalf("echo first byte = %#x, want 0x81 (FIN|text)", hdr[0])
	}
	if hdr[1]&0x80 != 0 {
		t.Fatal("server-to-client frames must not be masked")
	}
	echo := make([]byte, int(hdr[1]&0x7F))
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("read echo payload: %v", err)
	}
	if string(echo) != msg {
		t.Fatalf("echo = %q, want %q", echo, msg)
	}
	if serverErr != nil {
		t.Fatalf("websocket server side: %v", serverErr)
	}
}

// readMaskedTextFrame reads one masked client text frame with a payload below 126 bytes,
// which is all this test sends.
func readMaskedTextFrame(r *bufio.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0]&0x0F != 0x1 {
		return nil, fmt.Errorf("opcode %#x is not text", hdr[0]&0x0F)
	}
	if hdr[1]&0x80 == 0 {
		return nil, errors.New("client-to-server frames must be masked")
	}
	n := int(hdr[1] & 0x7F)
	if n > 125 {
		return nil, fmt.Errorf("payload %d exceeds this minimal reader", n)
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return nil, err
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	return payload, nil
}

// freeTCPRange returns a small loopback TCP port range that is free right now, so tests
// exercise policy behavior without hard-coding a port that may be taken.
func freeTCPRange(t *testing.T) (lo, hi int) {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	lo = probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	return lo, lo + 9
}
