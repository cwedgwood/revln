// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"context"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Covers the trivial net.Conn/net.Addr accessors and no-op deadline setters.
func TestConnAccessors(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	if l.Addr().Network() != "tcp" || l.Addr().String() == "" {
		t.Fatalf("listener Addr bad: %v", l.Addr())
	}

	got := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			got <- c
		}
	}()
	br := r.dial(t)
	defer br.Close()
	br.Write([]byte("x"))

	select {
	case c := <-got:
		defer c.Close()
		la, ra := c.LocalAddr(), c.RemoteAddr()
		if la == nil || ra == nil {
			t.Fatal("conn addrs nil")
		}
		if la.String() == "" || ra.String() == "" {
			t.Fatal("conn addrs empty")
		}
		// RemoteAddr now carries the real box-side peer (a loopback TCP address).
		if ra.Network() != "tcp" {
			t.Fatalf("conn RemoteAddr network %q, want tcp", ra.Network())
		}
		if !strings.Contains(ra.String(), "127.0.0.1") && !strings.Contains(ra.String(), "[::1]") {
			t.Fatalf("conn RemoteAddr %q is not a loopback peer", ra.String())
		}
		if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("SetWriteDeadline: %v", err)
		}
		if err := c.SetDeadline(time.Time{}); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no accept")
	}
}

func TestReadDeadlineErrIsDeadlineExceeded(t *testing.T) {
	// A read-deadline expiry must surface os.ErrDeadlineExceeded (unwrappable) and
	// report Timeout()==true for generic net.Conn consumers.
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()
	readErr := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			readErr <- err
			return
		}
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err = c.Read(make([]byte, 8))
		readErr <- err
	}()
	br := r.dial(t)
	defer br.Close()
	select {
	case err := <-readErr:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("want os.ErrDeadlineExceeded, got %v", err)
		}
		ne, ok := errors.AsType[net.Error](err)
		if !ok || !ne.Timeout() {
			t.Fatalf("want Timeout()==true, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read deadline did not fire")
	}
}

// TestErrorCodeStrings covers the machine-readable listen result codes.
func TestErrorCodeStrings(t *testing.T) {
	for _, c := range []ErrorCode{CodeOK, CodeAddrInUse, CodeDenied, CodeBindFailed, CodeUnsupportedNetwork, CodeInternal, ErrorCode(200)} {
		if c.String() == "" {
			t.Fatalf("ErrorCode(%d).String() is empty", uint8(c))
		}
	}
	e := &ListenError{Code: CodeDenied, Network: "tcp", Address: "127.0.0.1:1", Message: "nope"}
	if s := e.Error(); !strings.Contains(s, "nope") || !strings.Contains(s, "127.0.0.1:1") {
		t.Fatalf("ListenError.Error() = %q", s)
	}
	bare := &ListenError{Code: CodeBindFailed, Network: "tcp", Address: "x"}
	if s := bare.Error(); !strings.Contains(s, "bind failed") {
		t.Fatalf("ListenError.Error() without a message = %q", s)
	}
	el := &ErrListen{Code: CodeDenied, Err: errors.New("inner")}
	if s := el.Error(); !strings.Contains(s, "inner") {
		t.Fatalf("ErrListen.Error() = %q", s)
	}
	if !errors.Is(el, el.Err) {
		t.Fatal("ErrListen must unwrap to Err")
	}
	if (&ErrListen{Code: CodeInternal}).Error() == "" {
		t.Fatal("ErrListen.Error() must never be empty")
	}
}

// TestServerTTLClamping: a consumer-requested TTL is clamped to the box's MaxTTL, and a
// zero request falls back to DefaultTTL then MaxTTL. A zero MaxTTL is NOT "unlimited" —
// it is the safe DefaultMaxTTL — because an unbounded session that outlives its consumer
// holds a bound port forever.
func TestServerTTLClamping(t *testing.T) {
	cases := []struct {
		name      string
		srv       Server
		requested uint32
		want      time.Duration
	}{
		{"clamped to MaxTTL", Server{MaxTTL: 10 * time.Second}, 99999, 10 * time.Second},
		{"honored below MaxTTL", Server{MaxTTL: 10 * time.Second}, 3, 3 * time.Second},
		{"falls back to DefaultTTL", Server{MaxTTL: time.Minute, DefaultTTL: 5 * time.Second}, 0, 5 * time.Second},
		{"falls back to MaxTTL", Server{MaxTTL: time.Minute}, 0, time.Minute},
		{"zero MaxTTL is the safe default", Server{}, 0, DefaultMaxTTL},
		{"negative MaxTTL is a deliberate opt-out", Server{MaxTTL: -1}, 0, 0},
		{"overflowing request is clamped", Server{MaxTTL: time.Hour}, ^uint32(0), time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.srv.ttlFor(tc.requested); got != tc.want {
				t.Fatalf("ttlFor(%d) = %s, want %s", tc.requested, got, tc.want)
			}
		})
	}
}

func TestServerValidateRejectsNegativeDurations(t *testing.T) {
	for _, srv := range []Server{
		{DefaultTTL: -time.Second},
		{HandshakeTimeout: -time.Second},
	} {
		if err := srv.Validate(); err == nil {
			t.Fatalf("Validate accepted %+v", srv)
		}
	}
}

// TestServerMaxConnsDefaults: 0 means the safe default, negative means a deliberate
// unlimited.
func TestServerMaxConnsDefaults(t *testing.T) {
	if got := (&Server{}).maxConns(); got != DefaultMaxConns {
		t.Fatalf("zero MaxConns = %d, want DefaultMaxConns (%d)", got, DefaultMaxConns)
	}
	if got := (&Server{MaxConns: -1}).maxConns(); got != 0 {
		t.Fatalf("negative MaxConns = %d, want 0 (unlimited)", got)
	}
	if got := (&Server{MaxConns: 7}).maxConns(); got != 7 {
		t.Fatalf("MaxConns 7 = %d", got)
	}
}

func TestNextConnectionIDSkipsReservedZero(t *testing.T) {
	var next atomic.Uint32
	next.Store(math.MaxUint32)
	if got := nextConnectionID(&next); got != 1 {
		t.Fatalf("wrapped connID = %d, want 1 (0 is reserved for control)", got)
	}
}

// TestServeValidatesArguments: nil carrier / nil context are refused, not panicked on.
func TestServeValidatesArguments(t *testing.T) {
	srv := &Server{Listen: LoopbackPolicy(0, 0)}
	if err := srv.Serve(t.Context(), nil); err == nil {
		t.Fatal("Serve accepted a nil carrier")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if err := srv.Serve(nilContext(), c1); err == nil {
		t.Fatal("Serve accepted a nil context")
	}
}

func TestListenRejectsNilContext(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	if _, err := Listen(nilContext(), c1, "tcp", "127.0.0.1:0", ListenOptions{}); err == nil {
		t.Fatal("Listen accepted a nil context")
	}
	_ = c2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c2.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("Listen did not take ownership and close the carrier: peer read = %v", err)
	}
}

// nilContext returns a nil context.Context. It exists so the "Serve must reject a nil
// context" assertion can be written without tripping the (otherwise correct) SA1012
// "do not pass a nil Context" check at the call site.
func nilContext() context.Context { return nil }
