// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Golden v4 wire bytes, written out by hand from PROTOCOL.md rather than produced by the
// codec, so a codec change that silently alters the wire format fails here.

var goldenPreamble = []byte("REVLN\x00\x00\x04")

// goldenRequest is TTL 60 s, Once, the given receive window, "tcp" "127.0.0.1:0".
func goldenRequest(windowMiB byte) []byte {
	return []byte{
		0x00, 0x00, 0x00, 0x3c, // ttlSeconds = 60
		0x01,      // flags = Once
		windowMiB, // receiveWindowMiB
		0x00, 0x03, 't', 'c', 'p',
		0x00, 0x0b, '1', '2', '7', '.', '0', '.', '0', '.', '1', ':', '0',
	}
}

// goldenOK is a success advertising the given receive window, bound "tcp" "127.0.0.1:4242".
func goldenOK(windowMiB byte) []byte {
	return []byte{
		0x00,       // code = OK
		windowMiB,  // receiveWindowMiB
		0x00, 0x00, // message = ""
		0x00, 0x03, 't', 'c', 'p',
		0x00, 0x0e, '1', '2', '7', '.', '0', '.', '0', '.', '1', ':', '4', '2', '4', '2',
	}
}

// goldenDenied is a policy refusal: code 2, no window, message "no", no bound address.
var goldenDenied = []byte{
	0x02,                 // code = Denied
	0x00,                 // receiveWindowMiB: a refusal carries none
	0x00, 0x02, 'n', 'o', // message
	0x00, 0x00, // network = ""
	0x00, 0x00, // address = ""
}

func TestWireFixtures(t *testing.T) {
	var pre bytes.Buffer
	if err := writePreamble(&pre); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pre.Bytes(), goldenPreamble) {
		t.Fatalf("preamble = %x, want %x", pre.Bytes(), goldenPreamble)
	}

	for _, w := range []uint8{minReceiveWindowMiB, DefaultReceiveWindowMiB, maxReceiveWindowMiB} {
		rq := listenRequest{TTLSeconds: 60, Once: true, ReceiveWindowMiB: w, Network: "tcp", Address: "127.0.0.1:0"}
		if got := rq.encode(); !bytes.Equal(got, goldenRequest(w)) {
			t.Errorf("request window %d encodes as %x, want %x", w, got, goldenRequest(w))
		}
		if got, err := decodeListenRequest(goldenRequest(w)); err != nil || *got != rq {
			t.Errorf("request window %d decodes as %+v, %v; want %+v", w, got, err, rq)
		}

		rs := listenResponse{Code: CodeOK, ReceiveWindowMiB: w, Network: "tcp", Address: "127.0.0.1:4242"}
		if got := rs.encode(); !bytes.Equal(got, goldenOK(w)) {
			t.Errorf("response window %d encodes as %x, want %x", w, got, goldenOK(w))
		}
		if got, err := decodeListenResponse(goldenOK(w)); err != nil || *got != rs {
			t.Errorf("response window %d decodes as %+v, %v; want %+v", w, got, err, rs)
		}
	}

	denied := listenResponse{Code: CodeDenied, Message: "no"}
	if got := denied.encode(); !bytes.Equal(got, goldenDenied) {
		t.Errorf("refusal encodes as %x, want %x", got, goldenDenied)
	}
	if got, err := decodeListenResponse(goldenDenied); err != nil || *got != denied {
		t.Errorf("refusal decodes as %+v, %v; want %+v", got, err, denied)
	}
}

func TestWireFixturesRejectBadWindows(t *testing.T) {
	for _, w := range []byte{0, maxReceiveWindowMiB + 1, 0xff} {
		if _, err := decodeListenRequest(goldenRequest(w)); !errors.Is(err, ErrProtocol) {
			t.Errorf("request window %d: decode = %v, want ErrProtocol", w, err)
		}
		if _, err := decodeListenResponse(goldenOK(w)); !errors.Is(err, ErrProtocol) {
			t.Errorf("response window %d: decode = %v, want ErrProtocol", w, err)
		}
	}
	refusal := bytes.Clone(goldenDenied)
	refusal[1] = DefaultReceiveWindowMiB
	if _, err := decodeListenResponse(refusal); !errors.Is(err, ErrProtocol) {
		t.Errorf("refusal carrying a window: decode = %v, want ErrProtocol", err)
	}
}

func TestWireFixturesRejectTruncationAndTrailingBytes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		full   []byte
		decode func([]byte) error
	}{
		{"request", goldenRequest(DefaultReceiveWindowMiB), func(p []byte) error { _, err := decodeListenRequest(p); return err }},
		{"ok", goldenOK(DefaultReceiveWindowMiB), func(p []byte) error { _, err := decodeListenResponse(p); return err }},
		{"denied", goldenDenied, func(p []byte) error { _, err := decodeListenResponse(p); return err }},
	} {
		for n := range len(tc.full) {
			if tc.decode(tc.full[:n]) == nil {
				t.Errorf("%s truncated to %d of %d bytes was accepted", tc.name, n, len(tc.full))
			}
		}
		if tc.decode(append(bytes.Clone(tc.full), 0)) == nil {
			t.Errorf("%s with a trailing byte was accepted", tc.name)
		}
	}
}

// v3Preamble is what a peer built against the previous native protocol sends.
var v3Preamble = []byte("REVLN\x00\x00\x03")

// carriers runs a handshake test over a buffered TCP carrier and over net.Pipe, which has
// no buffering at all: a handshake that relies on the peer reading before it writes
// deadlocks on the second.
func carriers(t *testing.T, run func(t *testing.T, consumer, box net.Conn)) {
	t.Run("tcp", func(t *testing.T) {
		consumer, box := tcpCarrier(t)
		defer consumer.Close()
		defer box.Close()
		run(t, consumer, box)
	})
	t.Run("pipe", func(t *testing.T) {
		consumer, box := net.Pipe()
		defer consumer.Close()
		defer box.Close()
		run(t, consumer, box)
	})
}

// TestConsumerRefusesV3Box: a v4 consumer meeting a v3 box fails with a *VersionError
// naming both versions, not a generic handshake, timeout or EOF failure. Like the real v3
// box, the fake one answers a mismatch with its preamble without reading the request.
func TestConsumerRefusesV3Box(t *testing.T) {
	v3Refusal := []byte{frameListenResponse, 0, 0, 0, 0, 0, 0, 0, 7, byte(CodeInternal), 0, 0, 0, 0, 0, 0}
	for _, tc := range []struct {
		name  string
		reply func(box net.Conn)
	}{
		{"preamble only", func(box net.Conn) { _, _ = box.Write(v3Preamble) }},
		// A v3 box also sends its refusal and closes at once, possibly before the
		// consumer has read anything; the preamble already delivered must be decoded.
		{"refuses and closes", func(box net.Conn) {
			_, _ = box.Write(v3Preamble)
			_, _ = box.Write(v3Refusal)
			box.Close()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			carriers(t, func(t *testing.T, consumer, box net.Conn) {
				// The consumer is slow to read and its later writes lag: anything it
				// sends after its preamble reaches a box that has already closed.
				consumer = &laggingConn{Conn: consumer}
				go func() {
					if _, err := io.ReadFull(box, make([]byte, preambleLen)); err == nil {
						tc.reply(box)
					}
				}()
				start := time.Now()
				_, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{HandshakeTimeout: 5 * time.Second})
				ve, ok := errors.AsType[*VersionError](err)
				if !ok || ve.Local != 4 || ve.Remote != 3 {
					t.Fatalf("Listen against a v3 box = %v, want *VersionError{Local: 4, Remote: 3}", err)
				}
				if !strings.Contains(err.Error(), "local v4, remote v3") {
					t.Fatalf("error %q does not name both versions", err)
				}
				if d := time.Since(start); d > 2*time.Second {
					t.Fatalf("mismatch took %v to surface; it must not wait for the handshake deadline", d)
				}
			})
		})
	}
}

// laggingConn delays its first Read, and every Write after the first.
type laggingConn struct {
	net.Conn
	reads, writes int
}

func (c *laggingConn) Read(p []byte) (int, error) {
	if c.reads++; c.reads == 1 {
		time.Sleep(100 * time.Millisecond)
	}
	return c.Conn.Read(p)
}

func (c *laggingConn) Write(p []byte) (int, error) {
	if c.writes++; c.writes > 1 {
		time.Sleep(20 * time.Millisecond)
	}
	return c.Conn.Write(p)
}

// TestBoxRefusesV3Consumer: a v4 box meeting a v3 consumer still sends its own preamble,
// so the older consumer can report the version it met, and Serve reports the mismatch.
// The fake consumer behaves like the v3 code: preamble, frame header and payload as three
// writes, then the preamble read, then close. The box's owner closes the carrier as soon
// as Serve returns, so the box must not return before the consumer has finished.
func TestBoxRefusesV3Consumer(t *testing.T) {
	carriers(t, func(t *testing.T, consumer, box net.Conn) {
		srv := &Server{Listen: LoopbackPolicy(0, 0), HandshakeTimeout: 5 * time.Second}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(t.Context(), box); box.Close() }()

		v3Payload := []byte{0, 0, 0, 0, 0x10, 0x00, 0x03, 't', 'c', 'p', 0x00, 0x0b,
			'1', '2', '7', '.', '0', '.', '0', '.', '1', ':', '0'} // no window byte
		v3Header := []byte{frameListenRequest, 0, 0, 0, 0, 0, 0, 0, byte(len(v3Payload))}
		_ = consumer.SetDeadline(time.Now().Add(2 * time.Second))
		for _, chunk := range [][]byte{v3Preamble, v3Header, v3Payload} {
			time.Sleep(10 * time.Millisecond) // let the box run ahead of each write
			if _, err := consumer.Write(chunk); err != nil {
				t.Fatalf("v3 consumer could not finish its request: %v", err)
			}
		}
		got := make([]byte, preambleLen)
		if _, err := io.ReadFull(consumer, got); err != nil || !bytes.Equal(got, goldenPreamble) {
			t.Fatalf("box answered a v3 consumer with %x, %v; want its v4 preamble %x", got, err, goldenPreamble)
		}
		consumer.Close()
		err := serveResultWithin(t, served, 2*time.Second)
		if ve, ok := errors.AsType[*VersionError](err); !ok || ve.Local != 4 || ve.Remote != 3 {
			t.Fatalf("Serve against a v3 consumer = %v, want *VersionError{Local: 4, Remote: 3}", err)
		}
	})
}

// TestBoxPreambleDoesNotWaitForRequest: the box sends its preamble as soon as it has
// validated the consumer's, because the consumer sends its request only after reading it.
func TestBoxPreambleDoesNotWaitForRequest(t *testing.T) {
	carriers(t, func(t *testing.T, consumer, box net.Conn) {
		srv := &Server{Listen: LoopbackPolicy(0, 0), HandshakeTimeout: 5 * time.Second}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { _ = srv.Serve(ctx, box); box.Close() }()

		_ = consumer.SetDeadline(time.Now().Add(2 * time.Second))
		if err := writePreamble(consumer); err != nil {
			t.Fatal(err)
		}
		if err := readPreamble(consumer); err != nil {
			t.Fatalf("box preamble before the request: %v", err)
		}
		rq := listenRequest{ReceiveWindowMiB: 1, Network: "tcp", Address: "127.0.0.1:0"}
		if err := newChanWriter(consumer).writeFrame(frameListenRequest, controlConnID, rq.encode()); err != nil {
			t.Fatal(err)
		}
		typ, _, payload, err := readFrame(consumer)
		if err != nil || typ != frameListenResponse {
			t.Fatalf("listen response: type %#x, %v", typ, err)
		}
		if rs, err := decodeListenResponse(payload); err != nil || rs.Code != CodeOK {
			t.Fatalf("listen response %+v, %v; want OK", rs, err)
		}
	})
}

// TestPolicyErrorWithoutValidCodeIsInternal: a refusal can never go out as success, and
// an undefined code would be rejected by the consumer, hiding the policy's message.
func TestPolicyErrorWithoutValidCodeIsInternal(t *testing.T) {
	for _, code := range []ErrorCode{CodeOK, ErrorCode(200)} {
		consumer, box := net.Pipe()
		srv := &Server{Listen: func(context.Context, string, string) (net.Listener, error) {
			return nil, &ErrListen{Code: code, Message: "refused"}
		}}
		go func() { _ = srv.Serve(t.Context(), box); box.Close() }()
		_, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{HandshakeTimeout: 2 * time.Second})
		le, ok := errors.AsType[*ListenError](err)
		if !ok || le.Code != CodeInternal || le.Message != "refused" {
			t.Errorf("policy code %d: Listen = %v, want *ListenError{Code: CodeInternal, Message: \"refused\"}", code, err)
		}
	}
}

// TestOpeningWriteFailureIsReportedPromptly: when a side cannot send its opening, it
// says so at once instead of waiting out the handshake deadline in a read that the
// peer will never satisfy.
func TestOpeningWriteFailureIsReportedPromptly(t *testing.T) {
	t.Run("consumer", func(t *testing.T) {
		consumer, box := tcpCarrier(t)
		defer box.Close()
		if err := consumer.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{HandshakeTimeout: 5 * time.Second})
		if err == nil || !strings.Contains(err.Error(), "send preamble") || time.Since(start) > 2*time.Second {
			t.Fatalf("Listen with a closed write half = %v after %v, want a prompt send failure", err, time.Since(start))
		}
	})
	t.Run("box", func(t *testing.T) {
		consumer, box := tcpCarrier(t)
		defer consumer.Close()
		defer box.Close()
		if err := box.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		srv := &Server{Listen: LoopbackPolicy(0, 0), HandshakeTimeout: 5 * time.Second}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(t.Context(), box) }()
		if err := writePreamble(consumer); err != nil {
			t.Fatal(err)
		}
		err := serveResultWithin(t, served, 2*time.Second)
		if err == nil || !strings.Contains(err.Error(), "send preamble") {
			t.Fatalf("Serve with a closed write half = %v, want the send failure", err)
		}
	})
}

// TestWrongMagicIsRecognisedFromSixBytes: a peer is identified as not revln by its first
// six bytes, without waiting for a version it will never send.
func TestWrongMagicIsRecognisedFromSixBytes(t *testing.T) {
	carriers(t, func(t *testing.T, consumer, box net.Conn) {
		go func() {
			_, _ = io.ReadFull(box, make([]byte, preambleLen))
			_, _ = box.Write([]byte("HTTP/1")) // six bytes, then silence
		}()
		_, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{HandshakeTimeout: 5 * time.Second})
		if !errors.Is(err, ErrNotRevln) {
			t.Fatalf("Listen against six non-revln bytes = %v, want ErrNotRevln", err)
		}
	})
}

// pausedCancelConn delays applying an expired deadline, the one a cancellation callback
// sets, until released, recording the last deadline actually applied.
type pausedCancelConn struct {
	net.Conn
	entered, release, applied chan struct{}
	last                      atomic.Pointer[time.Time]
}

func (c *pausedCancelConn) SetDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		close(c.entered)
		<-c.release
		defer close(c.applied)
	}
	c.last.Store(&t)
	return c.Conn.SetDeadline(t)
}

// TestServeCancellationDoesNotLeakADeadline: Serve restores the caller's carrier to no
// deadline even when its cancellation callback was still running as the handshake ended.
func TestServeCancellationDoesNotLeakADeadline(t *testing.T) {
	consumerEnd, boxEnd := net.Pipe()
	defer consumerEnd.Close()
	defer boxEnd.Close()
	box := &pausedCancelConn{Conn: boxEnd, entered: make(chan struct{}), release: make(chan struct{}), applied: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	srv := &Server{Listen: LoopbackPolicy(0, 0), HandshakeTimeout: 5 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, box) }()

	// Cancel, hold the callback, and let the handshake end on its own: a v3 consumer
	// reads the box preamble and goes away.
	if _, err := consumerEnd.Write(v3Preamble); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-box.entered
	if _, err := io.ReadFull(consumerEnd, make([]byte, preambleLen)); err != nil {
		t.Fatal(err)
	}
	consumerEnd.Close()
	time.Sleep(50 * time.Millisecond) // Serve would return here if it did not wait
	close(box.release)
	<-box.applied
	if err := serveResultWithin(t, served, 2*time.Second); err == nil {
		t.Fatal("Serve after cancellation returned nil")
	}
	if last := box.last.Load(); last == nil || !last.IsZero() {
		t.Fatalf("carrier left with deadline %v after Serve returned, want none", last)
	}
}
