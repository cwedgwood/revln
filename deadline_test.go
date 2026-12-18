// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

// opaqueDeadlineConn is a carrier whose deadlines work but whose expiry errors do not
// match os.ErrDeadlineExceeded, as net.Conn specifies. It reproduces carriers such as
// github.com/coder/websocket's NetConn: an I/O call blocked when the deadline fires
// fails with a "context canceled" error, and one started after expiry with
// context.DeadlineExceeded. Everything else passes through unchanged.
type opaqueDeadlineConn struct{ net.Conn }

var (
	errOpaqueReadCanceled  = errors.New("failed to get reader: context canceled")
	errOpaqueWriteCanceled = errors.New("failed to write msg: context canceled")
)

func (c opaqueDeadlineConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, opaqueDeadline(err, errOpaqueReadCanceled)
}

func (c opaqueDeadlineConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, opaqueDeadline(err, errOpaqueWriteCanceled)
}

func opaqueDeadline(err, blocked error) error {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	// Alternate between the two forms the real carrier produces, so both are covered.
	if time.Now().UnixNano()%2 == 0 {
		return context.DeadlineExceeded
	}
	return blocked
}

// TestServeCleanCloseOverOpaqueDeadlineCarrier: Serve stops its own read loop at teardown
// by expiring the carrier's read deadline. That stop must be recognised as its own even
// when the carrier reports the expiry in a non-standard form, or every clean session
// over such a carrier would be reported as a failure.
func TestServeCleanCloseOverOpaqueDeadlineCarrier(t *testing.T) {
	for range 20 {
		consumer, box := tcpCarrier(t)
		srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(t.Context(), opaqueDeadlineConn{box}); box.Close() }()

		l, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{CloseLinger: -1})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		// One relayed connection, fully settled, then an orderly close.
		peer, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		peer.Close()
		if _, err := io.ReadAll(c); err != nil {
			t.Fatal(err)
		}
		c.Close()
		if err := l.Close(); err != nil {
			t.Fatalf("Listener.Close: %v", err)
		}
		if err := serveResultWithin(t, served, 5*time.Second); err != nil {
			t.Fatalf("Serve after a clean close over an opaque-deadline carrier = %v, want nil", err)
		}
	}
}

// TestServeAbruptEndOverOpaqueDeadlineCarrierIsAnError: recognising our own stop must not
// hide a carrier that ends while the session is still live.
func TestServeAbruptEndOverOpaqueDeadlineCarrierIsAnError(t *testing.T) {
	t.Run("consumer vanishes", func(t *testing.T) {
		consumer, box := tcpCarrier(t)
		srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(t.Context(), opaqueDeadlineConn{box}); box.Close() }()
		if _, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{CloseLinger: -1}); err != nil {
			t.Fatalf("Listen: %v", err)
		}
		consumer.Close() // no CloseSession: the listener is still bound
		if err := serveResultWithin(t, served, 5*time.Second); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Serve after the consumer vanished = %v, want ErrSessionClosed", err)
		}
	})
	t.Run("external deadline while live", func(t *testing.T) {
		consumer, box := tcpCarrier(t)
		defer consumer.Close()
		srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(t.Context(), opaqueDeadlineConn{box}); box.Close() }()
		l, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{CloseLinger: -1})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer l.Close()
		_ = box.SetReadDeadline(time.Now()) // not Serve's doing
		if err := serveResultWithin(t, served, 5*time.Second); err == nil {
			t.Fatal("Serve returned nil after an external deadline ended a live session")
		}
	})
}

// TestServeTTLWithWedgedCarrierReportsTTL: when the TTL ends a session whose carrier has
// stopped draining, a relay goroutine blocked writing to the carrier is released by
// Serve's own write deadline. That failure is the teardown's doing; the session ended
// because the TTL expired, and Serve must say so whatever form the carrier's error takes.
func TestServeTTLWithWedgedCarrierReportsTTL(t *testing.T) {
	for _, wrap := range []struct {
		name string
		fn   func(net.Conn) net.Conn
	}{
		{"standard", func(c net.Conn) net.Conn { return c }},
		{"opaque", func(c net.Conn) net.Conn { return opaqueDeadlineConn{c} }},
	} {
		t.Run(wrap.name, func(t *testing.T) {
			consumerEnd, boxEnd := net.Pipe() // unbuffered: an unread frame blocks its writer
			defer consumerEnd.Close()
			peer := newRawPeer(t, consumerEnd)
			srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: 500 * time.Millisecond}
			served := make(chan error, 1)
			go func() { served <- srv.Serve(t.Context(), wrap.fn(boxEnd)); boxEnd.Close() }()

			if err := writePreamble(consumerEnd); err != nil {
				t.Fatal(err)
			}
			if err := readPreamble(peer.br); err != nil {
				t.Fatal(err)
			}
			rq := &listenRequest{ReceiveWindowMiB: maxReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"}
			peer.mustSend(frameListenRequest, controlConnID, rq.encode())
			typ, _, payload, err := peer.recv()
			if err != nil || typ != frameListenResponse {
				t.Fatalf("listen response: type %#x, %v", typ, err)
			}
			rs, err := decodeListenResponse(payload)
			if err != nil || rs.Code != CodeOK {
				t.Fatalf("listen response %+v, %v", rs, err)
			}
			client, err := net.Dial("tcp", rs.Address)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, _, _, err := peer.recv(); err != nil { // the Accept; nothing is read after it
				t.Fatal(err)
			}
			go func() { _, _ = client.Write(make([]byte, 1<<20)) }() // the box relay blocks writing Data

			err = serveResultWithin(t, served, 5*time.Second)
			if err == nil || err.Error() != "revln: session TTL 500ms expired" {
				t.Fatalf("Serve = %v, want the TTL expiry", err)
			}
		})
	}
}
