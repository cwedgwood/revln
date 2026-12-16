// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

type closeWriter interface{ CloseWrite() error }

// TestHalfCloseRemoteFINDoesNotBlockWrite: the client half-closes its write side;
// the consumer conn must see io.EOF on Read yet still be able to Write a response that
// reaches the (still-readable) client.
func TestHalfCloseRemoteFINDoesNotBlockWrite(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		req, _ := io.ReadAll(c) // reads until the remote FIN
		c.Write(append([]byte("resp:"), req...))
		if cw, ok := c.(closeWriter); ok {
			cw.CloseWrite()
		}
	}()

	br := r.dial(t).(*net.TCPConn)
	defer br.Close()
	br.Write([]byte("hello"))
	if err := br.CloseWrite(); err != nil { // half-close: box pump sees EOF
		t.Fatalf("CloseWrite: %v", err)
	}
	br.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if string(got) != "resp:hello" {
		t.Fatalf("got %q, want resp:hello (Write after remote FIN was blocked?)", got)
	}
}

// TestClientCloseWriteSignalsPeerEOF: the consumer CloseWrite must surface as EOF to
// the box-side peer while the consumer can still Read the peer's reply.
func TestClientCloseWriteSignalsPeerEOF(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	consumerGot := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.Write([]byte("ping"))
		c.(closeWriter).CloseWrite() // half-close our write side
		reply, _ := io.ReadAll(c)    // read side still open
		consumerGot <- reply
	}()

	br := r.dial(t).(*net.TCPConn)
	defer br.Close()
	br.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(br) // "ping" then EOF (consumer half-closed)
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(got) != "ping" {
		t.Fatalf("client got %q, want ping", got)
	}
	br.Write([]byte("pong"))
	br.CloseWrite()
	select {
	case reply := <-consumerGot:
		if string(reply) != "pong" {
			t.Fatalf("consumer got %q, want pong", reply)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("consumer never received the reply after CloseWrite")
	}
}

// TestWriteDeadlineNonFatal: an expired write deadline fails only that Write (soft),
// does NOT tear the listener down, and a later Write (deadline cleared) is delivered.
func TestWriteDeadlineNonFatal(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()
	br := r.dial(t)
	defer br.Close()
	br.Write([]byte("x"))
	var c net.Conn
	select {
	case c = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("no accept")
	}

	c.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := c.Write([]byte("dropped")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("want os.ErrDeadlineExceeded, got %v", err)
	}
	// Listener must be alive: clear the deadline and a fresh write must be delivered.
	c.SetWriteDeadline(time.Time{})
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("post-timeout write failed (listener torn down?): %v", err)
	}
	got := make([]byte, 5)
	br.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q, want hello (timed-out write should not have been sent)", got)
	}
}

// TestBidirectionalLargeTransfer: full-duplex large echo through one conn exercises
// the outbound queue + backpressure in both directions plus half-close teardown.
func TestBidirectionalLargeTransfer(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		io.Copy(c, c) // echo until the client half-closes
		if cw, ok := c.(closeWriter); ok {
			cw.CloseWrite()
		}
	}()

	br := r.dial(t).(*net.TCPConn)
	defer br.Close()
	src := make([]byte, 3*maxFrame+7)
	rand.Read(src)

	gotCh := make(chan []byte, 1)
	go func() {
		br.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, _ := io.ReadAll(br)
		gotCh <- b
	}()
	if _, err := br.Write(src); err != nil {
		t.Fatalf("write: %v", err)
	}
	br.CloseWrite() // signal EOF so the echo terminates
	select {
	case got := <-gotCh:
		if !bytes.Equal(got, src) {
			t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(src))
		}
	case <-time.After(12 * time.Second):
		t.Fatal("bidirectional transfer timed out")
	}
}

// TestHandshakeStatusLineBounded: an oversized/unterminated status line must fail the
// handshake with a bounded-read error, not OOM/hang.
// TestHandshakeResponseBounded: a hostile box cannot force an unbounded allocation
// during the handshake — the response frame is bounded by maxFrame, and each control
// field is bounded again by its own length cap.
func TestHandshakeResponseBounded(t *testing.T) {
	consumer, box := tcpCarrier(t)
	defer consumer.Close()
	defer box.Close()
	go func() {
		_ = writePreamble(box)
		cw := newChanWriter(box)
		// A ListenResponse whose address field claims 65535 bytes but is truncated.
		p := []byte{byte(CodeOK), DefaultReceiveWindowMiB}
		p = append(p, 0, 0) // empty message
		p = append(p, 0, 3, 't', 'c', 'p')
		p = append(p, 0xff, 0xff) // absurd address length
		p = append(p, bytes.Repeat([]byte("a"), 300)...)
		_ = cw.writeFrame(frameListenResponse, controlConnID, p)
		io.Copy(io.Discard, box)
	}()
	_, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0",
		ListenOptions{HandshakeTimeout: 2 * time.Second})
	if err == nil {
		t.Fatal("Listen accepted an over-long address field")
	}
	if !strings.Contains(err.Error(), "address") {
		t.Fatalf("error %v does not name the offending field", err)
	}
}

// TestHandshakeRejectsOversizedFrame: a frame header claiming more than maxFrame is
// rejected without allocating it.
func TestHandshakeRejectsOversizedFrame(t *testing.T) {
	consumer, box := tcpCarrier(t)
	defer consumer.Close()
	defer box.Close()
	go func() {
		_ = writePreamble(box)
		box.Write([]byte{frameListenResponse, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff})
		io.Copy(io.Discard, box)
	}()
	_, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0",
		ListenOptions{HandshakeTimeout: 2 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("Listen = %v, want an oversize-frame rejection", err)
	}
}

// TestNoReadLoopLeakOnStalledClose: a stalled connection (consumer not draining, its
// buffer saturated so readLoop parks in feed) must not leak the readLoop goroutine
// when the listener is closed.
func TestNoReadLoopLeakOnStalledClose(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	cleanup := func() {}

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()
	br := r.dial(t)
	var c net.Conn
	select {
	case c = <-accepted:
	case <-time.After(3 * time.Second):
		br.Close()
		l.Close()
		cleanup()
		t.Fatal("no accept")
	}

	base := runtime.NumGoroutine()
	// Flood so the consumer-side buffer saturates and readLoop parks in feed().
	go func() { br.Write(make([]byte, 8<<20)) }()
	time.Sleep(400 * time.Millisecond)

	// Close everything. With the leak, readLoop stays parked in feed() forever.
	l.Close()
	c.Close()
	br.Close()
	cleanup()

	deadline := time.Now().Add(3 * time.Second)
	for {
		time.Sleep(100 * time.Millisecond)
		n := runtime.NumGoroutine()
		if n <= base+2 { // tolerance for scheduler/background goroutines
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak after stalled close: baseline≈%d, still %d", base, n)
		}
	}
}

// TestNoSenderLeakAfterRemoteFINThenSessionEnd: after a remote FIN ends the read half,
// the write-half sender stays live (that is correct — half-close is independent). The
// SESSION teardown must still reach and stop it: the conn must not have been dropped
// from the teardown set on the FIN. This exercises half-close teardown
// leak, retargeted at the current lifecycle — Listener.Close alone deliberately leaves
// an accepted conn alone, so the drain timeout is what ends the session here.
func TestNoSenderLeakAfterRemoteFINThenSessionEnd(t *testing.T) {
	base := runtime.NumGoroutine()
	r := startRelay(t, relayOpts{Listen: ListenOptions{DrainTimeout: 200 * time.Millisecond}})
	l := r.L

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()
	br := r.dial(t).(*net.TCPConn)
	var c net.Conn
	select {
	case c = <-accepted:
	case <-time.After(3 * time.Second):
		br.Close()
		l.Close()
		t.Fatal("no accept")
	}

	// Peer half-closes -> box FIN -> consumer read half hits EOF; write half stays open.
	br.CloseWrite()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	io.ReadAll(c) // drains to io.EOF (remote FIN observed)

	// Deliberately do NOT close c: rely solely on the session teardown to stop its sender.
	l.Close()
	br.Close()

	deadline := time.Now().Add(5 * time.Second)
	for {
		time.Sleep(100 * time.Millisecond)
		if n := runtime.NumGoroutine(); n <= base+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sender leak after remote FIN + session end: baseline%s%d, still %d", "~", base, runtime.NumGoroutine())
		}
	}
}

// TestSetDeadlineAfterCloseAuthoritative: deadline setters on a closed/half-closed
// conn return net.ErrClosed and do not re-arm a timer that would re-root the conn.
func TestSetDeadlineAfterCloseAuthoritative(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	newConn := func() net.Conn {
		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := l.Accept(); err == nil {
				accepted <- c
			}
		}()
		br := r.dial(t)
		t.Cleanup(func() { br.Close() })
		br.Write([]byte("x"))
		select {
		case c := <-accepted:
			return c
		case <-time.After(3 * time.Second):
			t.Fatal("no accept")
			return nil
		}
	}

	// Full Close: both setters authoritative.
	c := newConn()
	c.Close()
	for name, err := range map[string]error{
		"SetReadDeadline":  c.SetReadDeadline(time.Now().Add(time.Hour)),
		"SetWriteDeadline": c.SetWriteDeadline(time.Now().Add(time.Hour)),
		"SetDeadline":      c.SetDeadline(time.Now().Add(time.Hour)),
	} {
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("%s after Close = %v, want net.ErrClosed", name, err)
		}
	}

	// Half-close (CloseWrite): write setter dead, read setter still live.
	c2 := newConn()
	c2.(closeWriter).CloseWrite()
	if err := c2.SetWriteDeadline(time.Now().Add(time.Hour)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("SetWriteDeadline after CloseWrite = %v, want net.ErrClosed", err)
	}
	if err := c2.SetReadDeadline(time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("SetReadDeadline on live read half = %v, want nil", err)
	}
	c2.Close()
}

// TestRemoteAddrIsRealPeer: the consumer listener's conn.RemoteAddr() reports the real
// box-side peer (a loopback TCP addr with an ephemeral port), and differs per conn.
func TestRemoteAddrIsRealPeer(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	seen := map[string]bool{}
	for range 2 {
		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := l.Accept(); err == nil {
				accepted <- c
			}
		}()
		br := r.dial(t)
		var c net.Conn
		select {
		case c = <-accepted:
		case <-time.After(3 * time.Second):
			br.Close()
			t.Fatal("no accept")
		}
		ra := c.RemoteAddr()
		if ra == nil {
			t.Fatal("RemoteAddr nil")
		}
		if ra.Network() != "tcp" {
			t.Fatalf("RemoteAddr network %q, want tcp", ra.Network())
		}
		host, port, err := net.SplitHostPort(ra.String())
		if err != nil || port == "0" || port == "" {
			t.Fatalf("RemoteAddr %q is not host:port with an ephemeral port: %v", ra.String(), err)
		}
		if host != "127.0.0.1" && host != "::1" {
			t.Fatalf("RemoteAddr host %q is not loopback", host)
		}
		seen[ra.String()] = true
		c.Close()
		br.Close()
	}
	if len(seen) != 2 {
		t.Fatalf("expected 2 distinct peer addrs, got %d: %v", len(seen), seen)
	}
}
