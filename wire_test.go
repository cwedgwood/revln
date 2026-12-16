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
	carriers(t, func(t *testing.T, consumer, box net.Conn) {
		go func() {
			if _, err := io.ReadFull(box, make([]byte, preambleLen)); err == nil {
				_, _ = box.Write(v3Preamble)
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
}

// TestBoxRefusesV3Consumer: a v4 box meeting a v3 consumer still sends its own preamble,
// so the older consumer can report the version it met, and Serve reports the mismatch.
func TestBoxRefusesV3Consumer(t *testing.T) {
	carriers(t, func(t *testing.T, consumer, box net.Conn) {
		srv := &Server{Listen: LoopbackPolicy(0, 0), HandshakeTimeout: 5 * time.Second}
		served := make(chan error, 1)
		go func() { served <- srv.Serve(t.Context(), box); box.Close() }()

		// A v3 consumer writes its preamble and ListenRequest (v3 layout: no window byte)
		// before it reads anything.
		v3Request := []byte{frameListenRequest, 0, 0, 0, 0, 0, 0, 0, 0x17,
			0, 0, 0, 0, 0x10, 0x00, 0x03, 't', 'c', 'p', 0x00, 0x0b,
			'1', '2', '7', '.', '0', '.', '0', '.', '1', ':', '0'}
		_ = consumer.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := consumer.Write(v3Preamble); err != nil {
			t.Fatal(err)
		}
		if _, err := consumer.Write(v3Request); err != nil {
			t.Fatalf("v3 consumer could not finish its request: %v", err)
		}
		got := make([]byte, preambleLen)
		if _, err := io.ReadFull(consumer, got); err != nil || !bytes.Equal(got, goldenPreamble) {
			t.Fatalf("box answered a v3 consumer with %x, %v; want its v4 preamble %x", got, err, goldenPreamble)
		}
		err := serveResultWithin(t, served, 2*time.Second)
		if ve, ok := errors.AsType[*VersionError](err); !ok || ve.Local != 4 || ve.Remote != 3 {
			t.Fatalf("Serve against a v3 consumer = %v, want *VersionError{Local: 4, Remote: 3}", err)
		}
	})
}

// TestBoxPreambleDoesNotWaitForRequest: pipelining the ListenRequest is optional, so a
// consumer may read the box preamble before it sends the request.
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
