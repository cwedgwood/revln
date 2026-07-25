// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"
)

// This file is the NATIVE test harness. Every core test drives the protocol over a real
// carrier (a loopback TCP pair, or net.Pipe for the handshake tests) — never over HTTP.
// HTTP is only one carrier adapter and is exercised separately in ./http.

// tcpCarrier returns the two ends of a real loopback TCP connection: the consumer end
// and the box end. A real socket (not net.Pipe) is the default because it has genuine
// buffering, half-close and deadline behavior.
func tcpCarrier(t *testing.T) (consumer, box net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("carrier listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	errc := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		accepted <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("carrier dial: %v", err)
	}
	select {
	case b := <-accepted:
		return c, b
	case err := <-errc:
		c.Close()
		t.Fatalf("carrier accept: %v", err)
	case <-time.After(5 * time.Second):
		c.Close()
		t.Fatal("carrier accept timed out")
	}
	return nil, nil
}

// relayOpts configures startRelay. The zero value gives a safe default box (loopback
// policy, any port) listening on an ephemeral loopback port.
type relayOpts struct {
	// Server is the box-side template. A nil Server.Listen is replaced with
	// LoopbackPolicy(0, 0); set it explicitly (including to a rejecting policy) to test
	// policy behavior.
	Server Server
	// Listen configures the consumer side.
	Listen ListenOptions
	// Network/Address is what the consumer asks the box to bind. Defaults: "tcp",
	// "127.0.0.1:0" (an ephemeral port, so Addr must come back from the box).
	Network string
	Address string
	// KeepPolicy suppresses the default LoopbackPolicy substitution, so a nil
	// Server.Listen really is nil (fail-closed test).
	KeepPolicy bool
}

// relay is a live consumer<->box session over a native carrier.
type relay struct {
	L        *Listener
	Serve    <-chan error // receives Server.Serve's return value once the session ends
	Consumer net.Conn     // the consumer end of the carrier (owned by L)
	Box      net.Conn     // the box end of the carrier
	cancel   context.CancelFunc
}

// startRelay brings up a box Server over a fresh TCP carrier and returns the consumer
// Listener. It fails the test if the listen request is refused; use startRelayErr to
// assert a refusal.
func startRelay(t *testing.T, o relayOpts) *relay {
	t.Helper()
	r, err := startRelayErr(t, o)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	return r
}

// startRelayErr is startRelay but returns the Listen error instead of failing, so
// handshake/policy rejections can be asserted.
func startRelayErr(t *testing.T, o relayOpts) (*relay, error) {
	t.Helper()
	if o.Server.Listen == nil && !o.KeepPolicy {
		o.Server.Listen = LoopbackPolicy(0, 0)
	}
	if o.Network == "" {
		o.Network = "tcp"
	}
	if o.Address == "" {
		o.Address = "127.0.0.1:0"
	}
	consumer, box := tcpCarrier(t)
	srv := o.Server
	// t.Context() is cancelled just before this test's cleanups run, so a session can
	// never outlive the test that created it even if an assertion fails early. The extra
	// WithCancel keeps an explicit lever for the error path below.
	ctx, cancel := context.WithCancel(t.Context())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, box)
		box.Close()
	}()
	l, err := Listen(t.Context(), consumer, o.Network, o.Address, o.Listen)
	if err != nil {
		cancel()
		<-serveErr
		return nil, err
	}
	r := &relay{L: l, Serve: serveErr, Consumer: consumer, Box: box, cancel: cancel}
	t.Cleanup(func() {
		l.Close()
		cancel()
	})
	return r, nil
}

// Addr is the address the box actually bound.
func (r *relay) Addr() string { return r.L.Addr().String() }

// dial connects to the box's bound address, i.e. plays the part of the client
// on the box.
func (r *relay) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.DialTimeout(r.L.Addr().Network(), r.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial box %s: %v", r.Addr(), err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// accept1 dials the box's bound address and returns the pair: the consumer-side accepted
// conn and the box-side dialing conn.
func (r *relay) accept1(t *testing.T) (c net.Conn, br net.Conn) {
	t.Helper()
	accepted := make(chan net.Conn, 1)
	go func() {
		if ac, err := r.L.Accept(); err == nil {
			accepted <- ac
		}
	}()
	br = r.dial(t)
	select {
	case c = <-accepted:
		return c, br
	case <-time.After(5 * time.Second):
		br.Close()
		t.Fatal("no accept")
		return nil, nil
	}
}

// connCount reports how many virtual conns the listener is currently tracking. In-package
// so it can read the private map — it proves reap actually happens.
func (r *relay) connCount() int {
	r.L.mu.Lock()
	defer r.L.mu.Unlock()
	return len(r.L.conns)
}

// waitConnCount polls until the listener tracks want conns, or fails.
func (r *relay) waitConnCount(t *testing.T, want int, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if r.connCount() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("listener tracks %d conns, want %d after %s", r.connCount(), want, within)
}

// serveResult waits for the box session to end and returns Serve's error.
func (r *relay) serveResult(t *testing.T, within time.Duration) error {
	t.Helper()
	select {
	case err := <-r.Serve:
		return err
	case <-time.After(within):
		t.Fatalf("box session did not end within %s", within)
		return nil
	}
}

// freePort returns a currently-unused loopback TCP port (best effort; small race).
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

// portOf extracts the numeric port from a host:port string.
func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	var n int
	if _, err := fmt.Sscanf(p, "%d", &n); err != nil {
		t.Fatalf("port %q: %v", p, err)
	}
	return n
}
