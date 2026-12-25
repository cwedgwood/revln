// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// stalledSocketRelay uses an unread, unbuffered socket, so no undelivered data can
// disappear into kernel buffers and cause the box to acknowledge it.
func stalledSocketRelay(t *testing.T, linger time.Duration) (*relay, net.Conn) {
	t.Helper()
	gate := &gatedListener{conns: make(chan net.Conn, 1), closed: make(chan struct{})}
	r := startRelay(t, relayOpts{
		Server: Server{Listen: func(context.Context, string, string) (net.Listener, error) {
			return gate, nil
		}},
		Listen: ListenOptions{CloseLinger: linger},
	})
	app, socket := net.Pipe()
	t.Cleanup(func() { app.Close(); socket.Close() })
	gate.conns <- socket
	c, err := r.L.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("undelivered")); err != nil {
		t.Fatal(err)
	}
	return r, c
}

// TestCloseWaitsForDelivery is the core guarantee: Write; Close; <immediate listener
// teardown> must NOT lose the last write. With the delivery-ACK flush, Close blocks
// until the box has delivered the bytes + FIN to its loopback peer, so tearing the
// listener down the instant Close returns cannot drop them. Close must report nil
// (delivery confirmed).
func TestCloseWaitsForDelivery(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	payload := make([]byte, 25)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand: %v", err)
	}

	c, br := r.accept1(t)
	defer br.Close()

	// Read the box-side peer concurrently; it should receive the whole payload then EOF.
	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(br)
		got <- b
	}()

	if _, err := c.Write(payload); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("Close reported %v, want nil (delivery should be confirmed)", err)
	}
	// Tear the whole session down IMMEDIATELY after Close returns. That is the race this
	// asserts against: Close only returns nil once the box confirmed delivery, so a
	// teardown one instruction later cannot lose the payload.
	l.Close()

	select {
	case b := <-got:
		if !bytes.Equal(b, payload) {
			t.Fatalf("peer received %d bytes %x, want %d bytes %x", len(b), b, len(payload), payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("peer never received the payload")
	}
}

// TestPeerResetPropagates: when the box-side peer RSTs, the box must propagate it as a
// Reset so the consumer conn observes ErrReset (not a silent close or EOF), and the conn
// must be reaped — no leak.
func TestPeerResetPropagates(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	c, br := r.accept1(t)
	// RST the box-side peer: SO_LINGER 0 + Close sends a reset.
	if err := br.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatalf("SetLinger: %v", err)
	}
	br.Close()

	// The consumer Read must observe the reset (ErrReset), not io.EOF or net.ErrClosed.
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 64)
	if _, err := c.Read(buf); !errors.Is(err, ErrReset) {
		t.Fatalf("Read after peer RST = %v, want ErrReset", err)
	}
	// A write after reset is also ErrReset.
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrReset) {
		t.Fatalf("Write after peer RST = %v, want ErrReset", err)
	}
	c.Close()
	// The conn must be reaped (no leak).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.connCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("conn still in listener map after reset — leak (count=%d)", r.connCount())
}

// goroutineParkedIn reports whether any goroutine's stack currently mentions frame.
func goroutineParkedIn(frame string) bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return strings.Contains(string(buf[:n]), frame)
}

// TestPeerResetReapsBoxWriter guards the box side of a peer RST. connCount (above) only
// proves the CONSUMER conn is reaped; the box's per-conn writer goroutine is a separate
// leak. When the dialed peer RSTs with no consumer->box data queued, the box pump sends a
// Reset and exits, but the writer sits in cnd.Wait(). The consumer, now also reset, emits
// no return frame (correct wire economy),
// so nothing would ever set recvFin/reset on the box conn. The pump's reset path must
// therefore release the parked writer itself; this asserts it does, promptly, rather
// than leaving it parked until the session TTL.
func TestPeerResetReapsBoxWriter(t *testing.T) {
	const writerFrame = "revln.(*boxConn).writer"
	// MaxTTL 0 selects DefaultMaxTTL (30 minutes), far beyond this test's own timeout,
	// so a leaked goroutine would still be parked when the assertion below runs.
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	c, br := r.accept1(t)

	// The box writer goroutine must exist while the conn is live (sanity: otherwise the
	// test could pass vacuously). The box starts it just after sending Accept, so the
	// consumer can see the conn a moment before the goroutine exists.
	for wait := time.Now().Add(3 * time.Second); !goroutineParkedIn(writerFrame); time.Sleep(time.Millisecond) {
		if time.Now().After(wait) {
			t.Fatalf("expected a box writer goroutine for the live conn")
		}
	}

	// RST the box-side peer with NO consumer->box data queued: the writer has nothing to
	// drain, so only the pump's reset path can release it.
	if err := br.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatalf("SetLinger: %v", err)
	}
	br.Close()

	// Drain the consumer side so it observes the reset and closes (well-behaved consumer).
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if _, err := c.Read(buf); !errors.Is(err, ErrReset) {
		t.Fatalf("Read after peer RST = %v, want ErrReset", err)
	}
	c.Close()

	// The box writer goroutine must be gone well before any TTL — poll the stack dump.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !goroutineParkedIn(writerFrame) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("box writer goroutine still parked after peer RST — leak")
}

// TestDoubleCloseIsCheap: a second Close (idiomatic explicit Close + deferred Close)
// must be idempotent and NOT re-linger another full CloseLinger on the sad path.
func TestDoubleCloseIsCheap(t *testing.T) {
	_, c := stalledSocketRelay(t, 300*time.Millisecond)

	if err := c.Close(); !errors.Is(err, ErrFlushTimeout) {
		t.Fatalf("first Close = %v, want ErrFlushTimeout", err)
	}
	// Second Close must return immediately (memoized), not re-linger 300ms.
	start := time.Now()
	err2 := c.Close()
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("second Close took %s — it re-lingered instead of being idempotent", d)
	}
	if !errors.Is(err2, ErrFlushTimeout) {
		t.Fatalf("second Close = %v, want the memoized ErrFlushTimeout", err2)
	}
}

// TestClosePromptModeDoesNotBlock: CloseLinger < 0 selects the prompt close — Close
// returns immediately without waiting for a delivery ACK (and reports nil).
func TestClosePromptModeDoesNotBlock(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{CloseLinger: -1}})
	l := r.L
	defer l.Close()

	c, br := r.accept1(t)
	defer br.Close()

	if _, err := c.Write([]byte("hi")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	start := time.Now()
	if err := c.Close(); err != nil {
		t.Fatalf("prompt Close reported %v, want nil", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("prompt Close took %s, want near-immediate", d)
	}
}

// TestCloseFlushTimeout: when the box cannot deliver (the socket never reads, so
// the box writer blocks and never ACKs), Close must NOT hang —
// it returns ErrFlushTimeout within the bounded CloseLinger and closes anyway.
func TestCloseFlushTimeout(t *testing.T) {
	r, c := stalledSocketRelay(t, 300*time.Millisecond)

	start := time.Now()
	err := c.Close()
	elapsed := time.Since(start)
	if !errors.Is(err, ErrFlushTimeout) {
		t.Fatalf("Close reported %v, want ErrFlushTimeout", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("Close took %s, far past the 300ms linger — not bounded", elapsed)
	}
	if elapsed < 250*time.Millisecond {
		t.Fatalf("Close returned in %s, before the 300ms linger — did it wait at all?", elapsed)
	}
	// On timeout Close aborts the conn (emits Reset) so the parked sender
	// unblocks and the conn is actually reaped — not left in the map/goroutines until
	// teardown. It must drain from the listener map shortly after Close returns.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if r.connCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("conn still in listener map after Close timeout — not reaped (count=%d)", r.connCount())
}
