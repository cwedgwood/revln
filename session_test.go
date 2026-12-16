// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// TestOnceAcceptsExactlyOne pins the Once semantics: the box accepts exactly ONE
// connection and releases the bound port, and the session then stays up for that one
// connection rather than ending when any connection finishes.
func TestOnceAcceptsExactlyOne(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{Once: true}})
	l := r.L
	defer l.Close()

	a, bra := r.accept1(t) // the one allowed connection
	defer a.Close()
	defer bra.Close()

	// A second client must not produce a second Accept: the box took its one-shot conn and
	// released the port. Best-effort dial (may be refused once the port is released).
	if c, err := net.DialTimeout("tcp", r.Addr(), 500*time.Millisecond); err == nil {
		defer c.Close()
	}
	got := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			got <- c
		}
	}()
	select {
	case c := <-got:
		c.Close()
		t.Fatal("Once listener accepted a second connection")
	case <-time.After(1 * time.Second):
		// good — exactly one accepted
	}
}

// TestMaxConnsCeiling guards Config.MaxConns: connections beyond the ceiling are dropped
// (the loopback client sees its connection closed) rather than relayed.
func TestMaxConnsCeiling(t *testing.T) {
	r := startRelay(t, relayOpts{Server: Server{MaxConns: 1}})
	l := r.L
	defer l.Close()

	a, bra := r.accept1(t) // fills the single slot
	defer a.Close()
	defer bra.Close()

	// A second client connects, but MaxConns rejects it: the box closes the accepted
	// socket, so this peer sees EOF and no second Accept is delivered.
	br2, err := net.DialTimeout("tcp", r.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	defer br2.Close()
	_ = br2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br2.Read(make([]byte, 1)); err == nil {
		t.Fatal("second connection was not rejected by MaxConns")
	}
	got := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			got <- c
		}
	}()
	select {
	case c := <-got:
		c.Close()
		t.Fatal("Accept returned a conn beyond MaxConns")
	case <-time.After(1 * time.Second):
		// good — the ceiling held
	}
}

// TestAcceptSurfacesProtocolViolation guards both the decoder hardening (a malformed or
// unknown frame is session-fatal) and the Accept cause plumbing (the terminal cause is
// surfaced as ErrProtocol, not a bare net.ErrClosed). It uses a hand-rolled "box" that
// completes the native handshake and then writes an out-of-spec frame.
func TestAcceptSurfacesProtocolViolation(t *testing.T) {
	cases := []struct {
		name    string
		typ     byte
		connID  uint32
		payload []byte
	}{
		{"fin_with_payload", frameFin, 1, []byte("bad")},
		{"ack_with_payload", frameAck, 1, []byte("bad")},
		{"stopsending_with_payload", frameStopSending, 1, []byte("bad")},
		{"short_window_update", frameWindowUpdate, 1, []byte{0, 0, 0}},
		{"unknown_type", 0x40, 1, nil},
		{"data_on_control_id", frameData, controlConnID, []byte("x")},
		{"accept_on_control_id", frameAccept, controlConnID, nil},
		{"consumer_only_frame_from_box", frameCloseListener, controlConnID, nil},
		{"duplicate_listen_response", frameListenResponse, controlConnID, (&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:1"}).encode()},
		{"oversized_reset_reason", frameReset, 1, bytes.Repeat([]byte("r"), maxResetReason+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			consumer, box := tcpCarrier(t)
			defer consumer.Close()
			defer box.Close()
			go func() {
				// Minimal conforming box: preamble + a successful ListenResponse, then the
				// offending frame.
				if err := readPreamble(box); err != nil {
					return
				}
				_ = writePreamble(box)
				if _, _, _, err := readFrame(box); err != nil {
					return
				}
				cw := newChanWriter(box)
				rs := &listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:1"}
				if err := cw.writeFrame(frameListenResponse, controlConnID, rs.encode()); err != nil {
					return
				}
				_ = cw.writeFrame(tc.typ, tc.connID, tc.payload)
				io.Copy(io.Discard, box)
			}()

			l, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{})
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			defer l.Close()
			if _, err := l.Accept(); !errors.Is(err, ErrProtocol) || !errors.Is(err, ErrSessionClosed) {
				t.Fatalf("Accept after %s = %v, want ErrProtocol and ErrSessionClosed", tc.name, err)
			}
		})
	}
}
