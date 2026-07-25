// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// TestLocalCloseErrorsAreClosed: after WE close our own conn (graceful or abortive), our
// OWN subsequent Read/Write must report net.ErrClosed — not the peer-facing ErrReset /
// ErrBrokenPipe. (Only the PEER observes the reset.)
func TestLocalCloseErrorsAreClosed(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{CloseLinger: -1}})
	l := r.L
	defer l.Close()

	// Abortive local close.
	c1, br1 := r.accept1(t)
	defer br1.Close()
	if rc, ok := c1.(interface{ ResetClose() error }); ok {
		if err := rc.ResetClose(); err != nil {
			t.Fatalf("ResetClose: %v", err)
		}
	} else {
		t.Fatal("conn has no ResetClose")
	}
	if _, err := c1.Read(make([]byte, 4)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after our ResetClose = %v, want net.ErrClosed", err)
	}
	if _, err := c1.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after our ResetClose = %v, want net.ErrClosed", err)
	}

	// Graceful local close (prompt via CloseLinger<0).
	c2, br2 := r.accept1(t)
	defer br2.Close()
	c2.Close()
	if _, err := c2.Read(make([]byte, 4)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Read after our Close = %v, want net.ErrClosed", err)
	}
	if _, err := c2.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after our Close = %v, want net.ErrClosed", err)
	}
}

// TestCloseWriteThenCloseNoSpuriousTimeout verifies that if the peer
// half-closes its write FIRST (so remoteEOF is already set), then the consumer does
// Write+CloseWrite, the sender exits immediately on remoteEOF. The conn must NOT be reaped
// before the box's delivery ACK arrives — otherwise a following Close() would stall the
// full CloseLinger and wrongly return ErrFlushTimeout. Close must return promptly with nil.
func TestCloseWriteThenCloseNoSpuriousTimeout(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{CloseLinger: 2 * time.Second}})
	l := r.L
	defer l.Close()

	c, br := r.accept1(t)
	defer br.Close()

	// Peer half-closes its write side FIRST → the consumer sees data then EOF (remoteEOF set).
	if _, err := br.Write([]byte("req")); err != nil {
		t.Fatalf("br.Write: %v", err)
	}
	br.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	rb := make([]byte, 16)
	if n, err := c.Read(rb); err != nil || string(rb[:n]) != "req" {
		t.Fatalf("c.Read req = %q err=%v", rb[:n], err)
	}
	if _, err := c.Read(rb); err != io.EOF {
		t.Fatalf("c.Read after peer CloseWrite = %v, want io.EOF", err)
	}

	// Now remoteEOF is set. Write a response and CloseWrite: the sender emits data+Fin and
	// exits on remoteEOF. The box delivers it and ACKs.
	if _, err := c.Write([]byte("resp")); err != nil {
		t.Fatalf("c.Write: %v", err)
	}
	c.(interface{ CloseWrite() error }).CloseWrite()
	_ = br.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, _ := io.ReadAll(br)
	if string(got) != "resp" {
		t.Fatalf("br got %q, want resp", got)
	}

	// Close must be prompt (the ACK is delivered, conn not reaped early), NOT a linger stall.
	start := time.Now()
	err := c.Close()
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Close = %v, want nil (delivery ACK should not have been dropped)", err)
	}
	if elapsed > time.Second {
		t.Fatalf("Close took %s — it stalled on the linger; the ACK was dropped by an early reap", elapsed)
	}
}

// TestConcurrentCloseConsistent: multiple goroutines calling Close() on the same conn
// must all observe the SAME result — a concurrent second Close must not return a stale
// nil (false "delivered") while the first is still lingering.
func TestConcurrentCloseConsistent(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{CloseLinger: 400 * time.Millisecond}})
	l := r.L
	defer l.Close()

	c, br := r.accept1(t)
	defer br.Close() // br never reads → the flush times out

	go func() { _, _ = c.Write(make([]byte, 4<<20)) }()
	time.Sleep(100 * time.Millisecond)

	const n = 4
	errs := make(chan error, n)
	for range n {
		go func() { errs <- c.Close() }()
	}
	got := make([]error, 0, n)
	for range n {
		got = append(got, <-errs)
	}
	// All callers must agree: none may report success (nil) while another reports timeout.
	for i, e := range got {
		if !errors.Is(e, ErrFlushTimeout) {
			t.Fatalf("concurrent Close #%d = %v, want all ErrFlushTimeout (no stale nil)", i, e)
		}
	}
}

// TestAcceptBacklogDoesNotBlockDataPlane: inbound connections that are relayed but not
// yet Accept()ed must not freeze the demultiplexer for an already-established
// connection. The backlog is a bounded queue the read loop appends to without blocking,
// so data frames for a live connection keep flowing while conns pile up unaccepted.
func TestAcceptBacklogDoesNotBlockDataPlane(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{CloseLinger: -1}})
	l := r.L
	defer l.Close()

	// Establish and Accept one connection.
	cA, brA := r.accept1(t)
	defer cA.Close()
	defer brA.Close()

	// Open 20 more connections but do NOT Accept them — they sit in the backlog, well
	// clear of it being empty, while the data plane must keep flowing.
	var extra []net.Conn
	for range 20 {
		br := r.dial(t)
		extra = append(extra, br)
	}
	defer func() {
		for _, br := range extra {
			br.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond) // let all 20 frameAccepts arrive at the readLoop

	// The established conn A must still round-trip promptly despite the un-accepted backlog.
	if _, err := brA.Write([]byte("ping")); err != nil {
		t.Fatalf("brA.Write: %v", err)
	}
	_ = cA.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 4)
	if _, err := cA.Read(got); err != nil {
		t.Fatalf("cA.Read blocked by un-accepted backlog: %v", err)
	}
	if string(got) != "ping" {
		t.Fatalf("cA read %q, want ping", got)
	}
	if _, err := cA.Write([]byte("pong")); err != nil {
		t.Fatalf("cA.Write: %v", err)
	}
	_ = brA.SetReadDeadline(time.Now().Add(3 * time.Second))
	rb := make([]byte, 4)
	if _, err := brA.Read(rb); err != nil {
		t.Fatalf("brA.Read: %v", err)
	}
	if string(rb) != "pong" {
		t.Fatalf("brA read %q, want pong", rb)
	}
}
