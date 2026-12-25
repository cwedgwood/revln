// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// ---- protocol.go -----------------------------------------------------------

func TestFrameRoundTrip(t *testing.T) {
	cases := []struct {
		typ     byte
		id      uint32
		payload []byte
	}{
		{frameAccept, 1, nil},
		{frameData, 2, []byte("hello")},
		{frameData, 3, []byte{0x00, 0x01, 0xff, 0xfe, 0x80}}, // 8-bit clean
		{frameFin, 4, []byte("bye")},
		{frameData, 5, bytes.Repeat([]byte("x"), maxFrame)}, // exactly max
	}
	var buf bytes.Buffer
	cw := newChanWriter(&buf)
	for _, c := range cases {
		if err := cw.writeFrame(c.typ, c.id, c.payload); err != nil {
			t.Fatalf("writeFrame %d: %v", c.typ, err)
		}
	}
	for i, c := range cases {
		typ, id, payload, err := readFrame(&buf)
		if err != nil {
			t.Fatalf("readFrame %d: %v", i, err)
		}
		if typ != c.typ || id != c.id || !bytes.Equal(payload, c.payload) {
			t.Fatalf("case %d: got (%d,%d,%dB) want (%d,%d,%dB)", i, typ, id, len(payload), c.typ, c.id, len(c.payload))
		}
	}
}

func TestWriteFrameRejectsOversize(t *testing.T) {
	var buf bytes.Buffer
	cw := newChanWriter(&buf)
	if err := cw.writeFrame(frameData, 1, make([]byte, maxFrame+1)); err == nil {
		t.Fatal("expected oversize payload to be rejected")
	}
}

// writeRecorder records each Write separately, as a carrier that wraps every Write in a
// message or record of its own would see them.
type writeRecorder struct{ writes [][]byte }

func (w *writeRecorder) Write(p []byte) (int, error) {
	w.writes = append(w.writes, bytes.Clone(p))
	return len(p), nil
}

// TestEachFrameIsOneWrite: a frame reaches the carrier in a single Write, header and
// payload together, so a carrier that turns each Write into a message carries whole
// frames.
func TestEachFrameIsOneWrite(t *testing.T) {
	rec := &writeRecorder{}
	cw := newChanWriter(rec)
	src := make([]byte, 2*maxDataFrame+123)
	rand.Read(src)
	if _, err := cw.writeData(7, src); err != nil {
		t.Fatal(err)
	}
	if err := cw.writeFrame(frameFin, 7, nil); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, maxFrame) // larger than any Data frame we send
	if err := cw.writeFrame(frameData, 8, big); err != nil {
		t.Fatal(err)
	}
	if err := cw.writeFrame(frameWindowUpdate, 7, []byte{0, 0, 0, 1}); err != nil {
		t.Fatal(err)
	}
	if len(rec.writes) != 6 {
		t.Fatalf("%d writes for 6 frames", len(rec.writes))
	}
	var got []byte
	for i, w := range rec.writes {
		typ, id, payload, err := readFrame(bytes.NewReader(w))
		if err != nil || frameHdrLen+len(payload) != len(w) {
			t.Fatalf("write %d (%d bytes) is not exactly one frame: %v", i, len(w), err)
		}
		if typ == frameData && id == 7 {
			got = append(got, payload...)
		}
	}
	if !bytes.Equal(got, src) {
		t.Fatal("Data frames do not reassemble to what was written")
	}
	if cap(cw.buf) > frameHdrLen+maxDataFrame {
		t.Fatalf("writer kept a %d-byte buffer after a large frame", cap(cw.buf))
	}
}

// TestFrameBufferIsReused: a full Data frame, the common case in a bulk transfer, is
// assembled in the writer's kept buffer rather than a fresh allocation every time.
func TestFrameBufferIsReused(t *testing.T) {
	cw := newChanWriter(io.Discard)
	payload := make([]byte, maxDataFrame)
	allocs := testing.AllocsPerRun(100, func() {
		if err := cw.writeFrame(frameData, 1, payload); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("%.0f allocations per full Data frame, want none once the buffer is kept", allocs)
	}
}

func TestWriteDataChunks(t *testing.T) {
	var buf bytes.Buffer
	cw := newChanWriter(&buf)
	total := maxDataFrame*2 + 123
	src := make([]byte, total)
	rand.Read(src)
	if n, err := cw.writeData(7, src); err != nil || n != total {
		t.Fatalf("writeData: n=%d err=%v (want n=%d)", n, err, total)
	}
	// Expect ceil(total/maxDataFrame)=3 frames, reassembling to src.
	var got []byte
	frames := 0
	for buf.Len() > 0 {
		typ, id, p, err := readFrame(&buf)
		if err != nil {
			t.Fatalf("readFrame: %v", err)
		}
		if typ != frameData || id != 7 {
			t.Fatalf("unexpected frame typ=%d id=%d", typ, id)
		}
		if len(p) > maxDataFrame {
			t.Fatalf("chunk %d exceeds maxDataFrame", len(p))
		}
		got = append(got, p...)
		frames++
	}
	if frames != 3 {
		t.Fatalf("got %d frames, want 3", frames)
	}
	if !bytes.Equal(got, src) {
		t.Fatal("reassembled data mismatch")
	}
}

func TestReadFrameRejectsOversizeLength(t *testing.T) {
	// Hand-craft a header claiming a length > maxFrame.
	hdr := []byte{frameData, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff}
	if _, _, _, err := readFrame(bytes.NewReader(hdr)); err == nil {
		t.Fatal("expected oversize length to be rejected")
	}
}

// ---- BindLoopback / LoopbackPolicy -----------------------------------------

func TestBindLoopbackAndReuse(t *testing.T) {
	p := freePort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
	ln, err := BindLoopback("tcp", addr)
	if err != nil {
		t.Fatalf("BindLoopback: %v", err)
	}
	// A second bind of the same port must fail (collision signal).
	if l2, err := BindLoopback("tcp", addr); err == nil {
		l2.Close()
		ln.Close()
		t.Fatal("expected second BindLoopback to fail")
	}
	ln.Close()
	// After close, the port is bindable again.
	ln3, err := BindLoopback("tcp", addr)
	if err != nil {
		t.Fatalf("BindLoopback after close: %v", err)
	}
	ln3.Close()
}

func TestBindLoopbackIsNotPublic(t *testing.T) {
	ln, err := BindLoopback("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("BindLoopback: %v", err)
	}
	defer ln.Close()
	ip := ln.Addr().(*net.TCPAddr).IP
	if !ip.IsLoopback() {
		t.Fatalf("listener bound non-loopback %v", ip)
	}
}

// TestBindLoopbackDualStack proves both 127.0.0.1 and [::1] answer on the SAME port,
// including when an ephemeral port (0) was requested — the v6 bind reuses the port v4
// actually got. Windows resolves "localhost" to ::1 first, so a v4-only bind would
// silently misdeliver.
func TestBindLoopbackDualStack(t *testing.T) {
	ln, err := BindLoopback("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("BindLoopback: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if port == 0 {
		t.Fatal("ephemeral bind reported port 0")
	}
	accepted := make(chan string, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c.LocalAddr().String()
			c.Close()
		}
	}()
	for _, host := range []string{"127.0.0.1", "::1"} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
		if err != nil {
			if host == "::1" {
				t.Logf("no IPv6 loopback on this machine (%v) — v4-only is the documented fallback", err)
				continue
			}
			t.Fatalf("dial %s: %v", host, err)
		}
		c.Close()
		select {
		case <-accepted:
		case <-time.After(3 * time.Second):
			t.Fatalf("fan-in listener did not accept the %s connection", host)
		}
	}
}

func TestLoopbackPolicyRejects(t *testing.T) {
	inRange := LoopbackPolicy(20000, 20010)
	anyPort := LoopbackPolicy(0, 0)
	cases := []struct {
		name          string
		policy        ListenFunc
		network, addr string
		wantCode      ErrorCode
	}{
		{"non-loopback host", anyPort, "tcp", "0.0.0.0:0", CodeDenied},
		{"routable host", anyPort, "tcp", "10.0.0.5:8080", CodeDenied},
		{"unsupported network", anyPort, "udp", "127.0.0.1:0", CodeUnsupportedNetwork},
		{"unix network", anyPort, "unix", "/tmp/x", CodeUnsupportedNetwork},
		{"not host:port", anyPort, "tcp", "127.0.0.1", CodeDenied},
		{"port below range", inRange, "tcp", "127.0.0.1:19999", CodeDenied},
		{"port above range", inRange, "tcp", "127.0.0.1:20011", CodeDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := tc.policy(t.Context(), tc.network, tc.addr)
			if err == nil {
				ln.Close()
				t.Fatalf("policy accepted %s %s, want refusal", tc.network, tc.addr)
			}
			el, ok := errors.AsType[*ErrListen](err)
			if !ok {
				t.Fatalf("policy error %v is not an *ErrListen", err)
			}
			if el.Code != tc.wantCode {
				t.Fatalf("code = %v, want %v (%v)", el.Code, tc.wantCode, err)
			}
		})
	}
}

func TestLoopbackPolicyAcceptsInRange(t *testing.T) {
	p := freePort(t)
	pol := LoopbackPolicy(p, p)
	ln, err := pol(t.Context(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
	if err != nil {
		t.Fatalf("policy refused an in-range port: %v", err)
	}
	defer ln.Close()
	if got := ln.Addr().(*net.TCPAddr).Port; got != p {
		t.Fatalf("bound port %d, want %d", got, p)
	}
}

func TestLoopbackPolicySelectsEphemeralPortInsideRange(t *testing.T) {
	first := freePort(t)
	last := first + 10
	if last > 65535 {
		first -= 10
		last = first + 10
	}
	ln, err := LoopbackPolicy(first, last)(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("policy refused port 0 inside configured range: %v", err)
	}
	defer ln.Close()
	got := ln.Addr().(*net.TCPAddr).Port
	if got < first || got > last {
		t.Fatalf("port 0 selected %d, want a port in %d-%d", got, first, last)
	}
}

func TestLoopbackPolicyRejectsInvalidRange(t *testing.T) {
	for _, ports := range [][2]int{{-1, 10}, {10, 0}, {20, 10}, {1, 65536}} {
		ln, err := LoopbackPolicy(ports[0], ports[1])(t.Context(), "tcp", "127.0.0.1:0")
		if ln != nil {
			ln.Close()
			t.Fatalf("invalid range %d-%d returned a listener", ports[0], ports[1])
		}
		el, ok := errors.AsType[*ErrListen](err)
		if !ok || el.Code != CodeDenied {
			t.Fatalf("invalid range %d-%d error = %v, want CodeDenied", ports[0], ports[1], err)
		}
	}
}

type acceptErrorListener struct{ err error }

func (l *acceptErrorListener) Accept() (net.Conn, error) { return nil, l.err }
func (l *acceptErrorListener) Close() error              { return nil }
func (l *acceptErrorListener) Addr() net.Addr {
	return boundAddr{network: "tcp", address: "127.0.0.1:1"}
}

func TestFanInSurfacesSubListenerAcceptError(t *testing.T) {
	want := errors.New("accept failed")
	ln := newFanIn(&acceptErrorListener{err: want}, nil)
	defer ln.Close()
	if _, err := ln.Accept(); !errors.Is(err, want) {
		t.Fatalf("Accept error = %v, want %v", err, want)
	}
}

// ---- end-to-end over a native carrier --------------------------------------

func TestEndToEndEcho(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	// consumer side: echo whatever arrives.
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		io.Copy(c, c)
		c.Close()
	}()

	// client side: connect to the box's loopback, send binary, expect echo.
	br := r.dial(t)
	defer br.Close()
	payload := []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n\x00\x01\xff\xfe")
	if _, err := br.Write(payload); err != nil {
		t.Fatalf("client write: %v", err)
	}
	got := make([]byte, len(payload))
	br.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch:\n got %q\nwant %q", got, payload)
	}
}

func TestLargeTransfer(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		io.Copy(c, c)
		c.Close()
	}()

	br := r.dial(t)
	defer br.Close()
	src := make([]byte, 3*maxFrame+7) // forces multi-frame chunking both ways
	rand.Read(src)

	got := make([]byte, len(src))
	var werr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		br.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, werr = io.ReadFull(br, got)
	}()
	if _, err := br.Write(src); err != nil {
		t.Fatalf("write: %v", err)
	}
	<-done
	if werr != nil {
		t.Fatalf("read: %v", werr)
	}
	if !bytes.Equal(got, src) {
		t.Fatal("large transfer corrupted")
	}
}

func TestMultipleConnections(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	// Echo server for N concurrent accepts.
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { io.Copy(c, c); c.Close() }(c)
		}
	}()

	const N = 8
	var wg sync.WaitGroup
	errs := make(chan error, N)
	for i := range N {
		wg.Go(func() {
			br, err := net.DialTimeout("tcp", r.Addr(), 2*time.Second)
			if err != nil {
				errs <- err
				return
			}
			defer br.Close()
			msg := fmt.Appendf(nil, "conn-%d-payload", i)
			br.Write(msg)
			got := make([]byte, len(msg))
			br.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(br, got); err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, msg) {
				errs <- fmt.Errorf("conn %d mismatch: %q", i, got)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent conn: %v", err)
		}
	}
}

func TestCloseFromClientSide(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.Write([]byte("hi"))
		c.Close() // the consumer closes → box-side dialed conn should see EOF
	}()

	br := r.dial(t)
	defer br.Close()
	br.SetReadDeadline(time.Now().Add(3 * time.Second))
	data, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("client ReadAll: %v", err)
	}
	if string(data) != "hi" {
		t.Fatalf("got %q want %q", data, "hi")
	}
}

func TestCloseFromBoxSide(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	gotEOF := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			gotEOF <- err
			return
		}
		buf := make([]byte, 64)
		n, _ := c.Read(buf) // reads "ping"
		_ = n
		_, err = c.Read(buf) // should be io.EOF after the box conn closes
		gotEOF <- err
	}()

	br := r.dial(t)
	br.Write([]byte("ping"))
	time.Sleep(50 * time.Millisecond)
	br.Close() // box side closes → client conn Read should EOF

	select {
	case err := <-gotEOF:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for EOF")
	}
}

// ---- handshake and policy error paths --------------------------------------

// TestListenAddrInUse: the box's bind fails because the address is taken, so Listen
// returns a typed *ListenError that matches ErrAddrInUse (and syscall.EADDRINUSE).
func TestListenAddrInUse(t *testing.T) {
	occ, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy: %v", err)
	}
	defer occ.Close()

	_, err = startRelayErr(t, relayOpts{Address: occ.Addr().String()})
	if !errors.Is(err, ErrAddrInUse) {
		t.Fatalf("Listen = %v, want ErrAddrInUse", err)
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("Listen = %v, want it to also match syscall.EADDRINUSE", err)
	}
	le, ok := errors.AsType[*ListenError](err)
	if !ok || le.Code != CodeAddrInUse {
		t.Fatalf("Listen error %v is not a *ListenError with CodeAddrInUse", err)
	}
}

// TestListenPolicyRejection: a policy refusal comes back as CodeDenied and matches
// ErrDenied — and, crucially, nothing was bound.
func TestListenPolicyRejection(t *testing.T) {
	_, err := startRelayErr(t, relayOpts{
		Server:  Server{Listen: LoopbackPolicy(20000, 20010)},
		Address: "127.0.0.1:30000",
	})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("Listen = %v, want ErrDenied", err)
	}
	le, ok := errors.AsType[*ListenError](err)
	if !ok || le.Code != CodeDenied {
		t.Fatalf("Listen error %v is not a *ListenError with CodeDenied", err)
	}
	if !strings.Contains(le.Message, "20000-20010") {
		t.Fatalf("message %q does not explain the range", le.Message)
	}
}

// TestListenUnsupportedNetwork: an unsupported network is refused with its own code
// (and still matches ErrDenied, so the "not going to happen" branch is one check).
func TestListenUnsupportedNetwork(t *testing.T) {
	_, err := startRelayErr(t, relayOpts{Network: "udp", Address: "127.0.0.1:0"})
	le, ok := errors.AsType[*ListenError](err)
	if !ok || le.Code != CodeUnsupportedNetwork {
		t.Fatalf("Listen = %v, want *ListenError with CodeUnsupportedNetwork", err)
	}
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("unsupported network should also match ErrDenied, got %v", err)
	}
}

// TestNilPolicyFailsClosed is the security invariant: a Server with no listen policy
// must bind NOTHING and refuse with CodeDenied — never fall back to some default.
func TestNilPolicyFailsClosed(t *testing.T) {
	_, err := startRelayErr(t, relayOpts{KeepPolicy: true, Address: "127.0.0.1:0"})
	le, ok := errors.AsType[*ListenError](err)
	if !ok || le.Code != CodeDenied {
		t.Fatalf("Listen against a policy-less Server = %v, want *ListenError with CodeDenied", err)
	}
	if !strings.Contains(le.Message, "no listen policy") {
		t.Fatalf("message %q does not say why", le.Message)
	}
}

// TestServeNilPolicyReturnsError: the box side reports the fail-closed refusal too.
func TestServeNilPolicyReturnsError(t *testing.T) {
	consumer, box := tcpCarrier(t)
	defer consumer.Close()
	srv := &Server{}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(t.Context(), box); box.Close() }()
	if _, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{}); err == nil {
		t.Fatal("Listen succeeded against a policy-less Server")
	}
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "fail closed") {
			t.Fatalf("Serve = %v, want a fail-closed error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return")
	}
}

// TestHandshakeRejectsNonRevlnPeer: a carrier connected to something that is not revln
// at all (an HTTP server, a proxy error page) is rejected by the magic, not mis-framed.
func TestHandshakeRejectsNonRevlnPeer(t *testing.T) {
	consumer, box := tcpCarrier(t)
	defer consumer.Close()
	defer box.Close()
	go func() {
		// Speak plausible-but-wrong bytes, then hold the connection open.
		box.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
		io.Copy(io.Discard, box)
	}()
	_, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0",
		ListenOptions{HandshakeTimeout: 2 * time.Second})
	if !errors.Is(err, ErrNotRevln) {
		t.Fatalf("Listen against a non-revln peer = %v, want ErrNotRevln", err)
	}
}

// TestHandshakeVersionMismatch: a peer announcing a different native version fails fast
// with a *VersionError, before any frame is parsed.
func TestHandshakeVersionMismatch(t *testing.T) {
	consumer, box := tcpCarrier(t)
	defer consumer.Close()
	defer box.Close()
	go func() {
		var pre [8]byte
		copy(pre[:], protoMagic)
		pre[6], pre[7] = 0x00, 0x63 // v99
		box.Write(pre[:])
		io.Copy(io.Discard, box)
	}()
	_, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0",
		ListenOptions{HandshakeTimeout: 2 * time.Second})
	ve, ok := errors.AsType[*VersionError](err)
	if !ok {
		t.Fatalf("Listen against v99 peer = %v, want *VersionError", err)
	}
	if ve.Local != ProtocolVersion || ve.Remote != 99 {
		t.Fatalf("VersionError{Local:%d, Remote:%d}, want {%d, 99}", ve.Local, ve.Remote, ProtocolVersion)
	}
}

// TestServerRejectsNonRevlnConsumer is the mirror: the box must not be fooled either.
func TestServerRejectsNonRevlnConsumer(t *testing.T) {
	consumer, box := tcpCarrier(t)
	defer consumer.Close()
	srv := &Server{Listen: LoopbackPolicy(0, 0), HandshakeTimeout: 2 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(t.Context(), box); box.Close() }()
	consumer.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	select {
	case err := <-errc:
		if !errors.Is(err, ErrNotRevln) {
			t.Fatalf("Serve = %v, want ErrNotRevln", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not reject the non-revln consumer")
	}
}

// TestServerRejectsMalformedListenRequest covers the hostile-bounds surface of the
// control frames: a truncated request, an oversized network/address, a wrong first
// frame, a control frame on a data connID, and a data frame on the reserved control id.
func TestServerRejectsMalformedListenRequest(t *testing.T) {
	cases := []struct {
		name    string
		typ     byte
		connID  uint32
		payload []byte
	}{
		{"truncated request", frameListenRequest, controlConnID, []byte{0, 0}},
		{"oversized network", frameListenRequest, controlConnID, (&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: strings.Repeat("t", maxNetworkLen+1), Address: "127.0.0.1:0"}).encode()},
		{"oversized address", frameListenRequest, controlConnID, (&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: strings.Repeat("1", maxAddrLen+1)}).encode()},
		{"trailing bytes", frameListenRequest, controlConnID, append((&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"}).encode(), 'x')},
		{"wrong first frame", frameData, 1, []byte("hello")},
		{"control frame on data id", frameListenRequest, 7, (&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"}).encode()},
		{"data frame on control id", frameData, controlConnID, []byte("x")},
		{"unknown frame type", 0x7f, controlConnID, nil},
		{"empty network", frameListenRequest, controlConnID, (&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "", Address: "127.0.0.1:0"}).encode()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			consumer, box := tcpCarrier(t)
			defer consumer.Close()
			var policyCalled atomic.Bool
			srv := &Server{
				Listen: func(ctx context.Context, network, address string) (net.Listener, error) {
					policyCalled.Store(true)
					return LoopbackPolicy(0, 0)(ctx, network, address)
				},
				HandshakeTimeout: 2 * time.Second,
			}
			errc := make(chan error, 1)
			go func() { errc <- srv.Serve(t.Context(), box); box.Close() }()
			if err := writePreamble(consumer); err != nil {
				t.Fatalf("writePreamble: %v", err)
			}
			cw := newChanWriter(consumer)
			if err := cw.writeFrame(tc.typ, tc.connID, tc.payload); err != nil {
				t.Fatalf("writeFrame: %v", err)
			}
			select {
			case err := <-errc:
				if err == nil {
					t.Fatal("Serve accepted a malformed listen request")
				}
				if policyCalled.Load() {
					t.Fatal("a malformed request reached the listen policy")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Serve did not reject the malformed request")
			}
		})
	}
}

// TestListenRequestedNetworkAddressReachTheBox proves the request really is what the
// policy sees — the consumer's network/address are not silently rewritten.
func TestListenRequestedNetworkAddressReachTheBox(t *testing.T) {
	type seen struct{ network, address string }
	got := make(chan seen, 1)
	p := freePort(t)
	want := seen{"tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(p))}
	r := startRelay(t, relayOpts{
		Network: want.network,
		Address: want.address,
		Server: Server{Listen: func(ctx context.Context, network, address string) (net.Listener, error) {
			got <- seen{network, address}
			return LoopbackPolicy(0, 0)(ctx, network, address)
		}},
	})
	defer r.L.Close()
	select {
	case s := <-got:
		if s != want {
			t.Fatalf("policy saw %+v, want %+v", s, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("policy was never called")
	}
}

// TestPortZeroReportsActualBoundAddr: requesting an ephemeral port must work, and
// Listener.Addr must report the port the BOX actually bound — otherwise nothing above
// the listener (http.Server, redirect URLs) can advertise a reachable address.
func TestPortZeroReportsActualBoundAddr(t *testing.T) {
	r := startRelay(t, relayOpts{Address: "127.0.0.1:0"})
	defer r.L.Close()
	addr := r.L.Addr()
	if addr.Network() != "tcp" {
		t.Fatalf("Addr().Network() = %q, want tcp", addr.Network())
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		t.Fatalf("Addr() %q is not host:port: %v", addr, err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("Addr() host = %q, want 127.0.0.1", host)
	}
	if port := portOf(t, addr.String()); port == 0 {
		t.Fatal("Addr() still reports port 0 — the actual bound port was not returned")
	}
	// And it is genuinely reachable: dialing it produces an accepted conn.
	c, br := r.accept1(t)
	defer c.Close()
	defer br.Close()
}

// TestListenValidatesOptions: bad options are rejected before anything is dialed or
// bound — no silent clamping to a "reasonable" value.
func TestListenValidatesOptions(t *testing.T) {
	cases := []struct {
		name string
		opts ListenOptions
	}{
		{"negative TTL", ListenOptions{TTL: -time.Second}},
		{"negative backlog", ListenOptions{Backlog: -1}},
		{"absurd backlog", ListenOptions{Backlog: maxBacklog + 1}},
		{"negative handshake timeout", ListenOptions{HandshakeTimeout: -time.Second}},
		{"negative drain timeout", ListenOptions{DrainTimeout: -time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c2.Close()
			if _, err := Listen(t.Context(), c1, "tcp", "127.0.0.1:0", tc.opts); err == nil {
				t.Fatalf("Listen accepted %+v", tc.opts)
			}
		})
	}
	if _, err := Listen(t.Context(), nil, "tcp", "127.0.0.1:0", ListenOptions{}); err == nil {
		t.Fatal("Listen accepted a nil carrier")
	}
	c1, c2 := net.Pipe()
	defer c2.Close()
	if _, err := Listen(t.Context(), c1, "", "127.0.0.1:0", ListenOptions{}); err == nil {
		t.Fatal("Listen accepted an empty network")
	}
	for _, tc := range []struct{ name, network, address string }{
		{"network", "tc\xffp", "127.0.0.1:0"},
		{"address", "tcp", "127.0.0.1:0\xff"},
	} {
		t.Run("invalid UTF-8 "+tc.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c2.Close()
			if _, err := Listen(t.Context(), c1, tc.network, tc.address, ListenOptions{}); err == nil {
				t.Fatalf("Listen accepted invalid UTF-8 %s", tc.name)
			}
		})
	}
}

// TestListenHandshakeCancel: a black-hole peer that never answers must not hang Listen
// past ctx.
func TestListenHandshakeCancel(t *testing.T) {
	consumer, box := tcpCarrier(t)
	defer box.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Listen(ctx, consumer, "tcp", "127.0.0.1:0", ListenOptions{})
	if err == nil {
		t.Fatal("Listen succeeded against a black-hole peer")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Listen took %s — ctx did not abort the handshake", d)
	}
}

// ---- lifecycle: TTL, once, listener close ----------------------------------

// TestTTLExpiryAbortsSession: a TTL is a SESSION failure, not a graceful listener close.
// Accept and every relayed conn must surface a cause wrapping ErrSessionClosed, which is
// how an application tells "the transport died" from "I closed my listener".
func TestTTLExpiryAbortsSession(t *testing.T) {
	r := startRelay(t, relayOpts{
		Server: Server{MaxTTL: 300 * time.Millisecond, DefaultTTL: 300 * time.Millisecond},
	})
	l := r.L
	defer l.Close()

	c, br := r.accept1(t)
	defer br.Close()

	acceptErr := make(chan error, 1)
	go func() {
		_, err := l.Accept()
		acceptErr <- err
	}()
	select {
	case err := <-acceptErr:
		if !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Accept after TTL = %v, want a cause wrapping ErrSessionClosed", err)
		}
		if errors.Is(err, ErrRemoteClosed) {
			t.Fatalf("Accept after TTL = %v, must not look like a graceful remote close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TTL did not tear the session down")
	}
	// The already-accepted conn is ABORTED with the session cause, not net.ErrClosed.
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 8)); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Read on a live conn after TTL = %v, want a cause wrapping ErrSessionClosed", err)
	}
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Write on a live conn after TTL = %v, want a cause wrapping ErrSessionClosed", err)
	}
	// The box reports the TTL too.
	if err := r.serveResult(t, 5*time.Second); err == nil || !strings.Contains(err.Error(), "TTL") {
		t.Fatalf("Serve = %v, want a TTL error", err)
	}
}

// TestTTLReleasesBoundAddress: after the TTL the box's bound address stops accepting.
func TestTTLReleasesBoundAddress(t *testing.T) {
	r := startRelay(t, relayOpts{
		Server: Server{MaxTTL: 300 * time.Millisecond, DefaultTTL: 300 * time.Millisecond},
	})
	addr := r.Addr()
	defer r.L.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return // released, as expected
		}
		c.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("box address still accepting after TTL")
}

// TestOnce: the box stops accepting after the first connection and says so, but the
// accepted connection keeps working — Once releases the port, it does not kill the conn.
func TestOnce(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{Once: true}})
	l := r.L
	defer l.Close()

	c, br := r.accept1(t)
	defer br.Close()

	// The accepted conn still round-trips.
	if _, err := br.Write([]byte("one")); err != nil {
		t.Fatalf("br.Write: %v", err)
	}
	buf := make([]byte, 3)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "one" {
		t.Fatalf("accepted conn read %q err=%v, want \"one\"", buf, err)
	}
	if _, err := c.Write(buf); err != nil {
		t.Fatalf("accepted conn write: %v", err)
	}
	got := make([]byte, 3)
	_ = br.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "one" {
		t.Fatalf("box peer read %q err=%v", got, err)
	}
	c.Close()

	// A further Accept reports the REMOTE close (which also matches net.ErrClosed).
	if _, err := l.Accept(); !errors.Is(err, ErrRemoteClosed) {
		t.Fatalf("Accept after once = %v, want ErrRemoteClosed", err)
	} else if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ErrRemoteClosed must also match net.ErrClosed, got %v", err)
	}

	// And the bound address is released.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		nc, err := net.DialTimeout("tcp", r.Addr(), 200*time.Millisecond)
		if err != nil {
			return
		}
		nc.Close()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("once listener still accepting after the first connection")
}

// TestListenerCloseReleasesRemoteAddress: Close must release the bound address on the
// box promptly, so a retry can bind it again.
func TestListenerCloseReleasesRemoteAddress(t *testing.T) {
	r := startRelay(t, relayOpts{})
	addr := r.Addr()
	r.L.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			ln.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("address %s not released after Listener.Close", addr)
}

// TestListenerCloseLeavesAcceptedConnUsable is THE net.Listener-semantics test, and what
// makes http.Server.Shutdown drain correctly: closing the listener must stop accepting
// and release the port, but must NOT disturb a connection already handed to the
// application.
func TestListenerCloseLeavesAcceptedConnUsable(t *testing.T) {
	r := startRelay(t, relayOpts{})
	c, br := r.accept1(t)
	defer br.Close()
	addr := r.Addr()

	if err := r.L.Close(); err != nil {
		t.Fatalf("Listener.Close: %v", err)
	}
	// Accept is unblocked with net.ErrClosed (our own close is authoritative).
	if _, err := r.L.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
	// The remote address is released.
	deadline := time.Now().Add(3 * time.Second)
	released := false
	for time.Now().Before(deadline) {
		if ln, err := net.Listen("tcp", addr); err == nil {
			ln.Close()
			released = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !released {
		t.Fatalf("address %s not released after Listener.Close", addr)
	}
	// The accepted conn is STILL a working, bidirectional byte pipe.
	if _, err := c.Write([]byte("still-here")); err != nil {
		t.Fatalf("write on an accepted conn after Listener.Close: %v", err)
	}
	got := make([]byte, 10)
	_ = br.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "still-here" {
		t.Fatalf("box peer read %q err=%v, want still-here", got, err)
	}
	if _, err := br.Write([]byte("and-back!!")); err != nil {
		t.Fatalf("br.Write: %v", err)
	}
	back := make([]byte, 10)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(c, back); err != nil || string(back) != "and-back!!" {
		t.Fatalf("accepted conn read %q err=%v, want and-back!!", back, err)
	}
}

// TestCarrierClosesOnceAcceptedConnsDrain: once the application closes the last conn it
// had accepted, the session (and the carrier) shuts down on its own — no leak, and no
// need for the application to know revln exists.
func TestCarrierClosesOnceAcceptedConnsDrain(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{CloseLinger: -1}})
	c, br := r.accept1(t)
	defer br.Close()

	r.L.Close()

	// The session must still be up: the box has not returned.
	select {
	case err := <-r.Serve:
		t.Fatalf("box session ended while an accepted conn was still open: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	c.Close()

	if err := r.serveResult(t, 5*time.Second); err != nil {
		t.Fatalf("box session ended with %v, want a clean end after the drain", err)
	}
	// The carrier really is closed.
	_ = r.Consumer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := r.Consumer.Read(make([]byte, 1)); err == nil {
		t.Fatal("carrier still readable after the session drained")
	}
}

// TestListenerCloseDrainTimeoutAborts: an application that abandons an accepted conn
// must not pin the session forever when DrainTimeout is set.
func TestListenerCloseDrainTimeoutAborts(t *testing.T) {
	r := startRelay(t, relayOpts{Listen: ListenOptions{DrainTimeout: 200 * time.Millisecond}})
	c, br := r.accept1(t)
	defer br.Close()

	r.L.Close()
	// Never close c: the drain timer must fire and abort it with the session cause.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := c.Write([]byte("x")); errors.Is(err, ErrSessionClosed) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("drain timeout never aborted the abandoned conn")
}

// TestListenerCloseWithEmptyBacklogEndsSession: no accepted conns means Close is a full,
// immediate shutdown.
func TestListenerCloseWithEmptyBacklogEndsSession(t *testing.T) {
	r := startRelay(t, relayOpts{})
	r.L.Close()
	if err := r.serveResult(t, 5*time.Second); err != nil {
		t.Fatalf("Serve = %v, want a clean end", err)
	}
}

func TestAcceptAfterClose(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	l.Close()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}
}

// ---- deadlines -------------------------------------------------------------

func TestReadDeadline(t *testing.T) {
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
		c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		buf := make([]byte, 16)
		_, err = c.Read(buf) // no data will arrive → deadline fires
		readErr <- err
	}()

	br := r.dial(t) // connect but send nothing
	defer br.Close()

	select {
	case err := <-readErr:
		// net.Error is the interface a generic net.Conn consumer type-switches on; a
		// relayed deadline must satisfy it exactly as a kernel socket's does.
		ne, ok := errors.AsType[net.Error](err)
		if !ok || !ne.Timeout() {
			t.Fatalf("expected timeout error, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("read deadline did not fire")
	}
}

func TestWriteAfterClose(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		c.Close()
		if _, err := c.Write([]byte("x")); err == nil {
			t.Errorf("expected Write after Close to fail")
		}
	}()
	br := r.dial(t)
	defer br.Close()
	<-done
}

// TestNetPipeCarrier proves the "any ordered, reliable, 8-bit-clean net.Conn" claim in
// the package documentation is literal: an in-memory net.Pipe carries a full session,
// with no sockets, no buffering and no half-close support underneath. The runnable
// examples rely on this, so it is a documentation guarantee as much as a code one.
func TestNetPipeCarrier(t *testing.T) {
	consumer, box := net.Pipe()
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(t.Context(), box) }()

	ln, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{})
	if err != nil {
		t.Fatalf("Listen over a net.Pipe carrier: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()

	peer, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial the bound address: %v", err)
	}
	defer peer.Close()
	if _, err := io.WriteString(peer, "over-a-pipe"); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len("over-a-pipe"))
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(peer, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "over-a-pipe" {
		t.Fatalf("echo = %q", got)
	}
}
