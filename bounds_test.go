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
	"math"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestBackpressureBoundsMemory: with the consumer not reading, the relay
// must stop absorbing bytes (bounded memory) rather than buffer without limit, then
// resume and deliver everything intact once the consumer drains.
func TestBackpressureBoundsMemory(t *testing.T) {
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
	var c net.Conn
	select {
	case c = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("no accept")
	}
	defer c.Close()

	const total = 64 << 20 // 64 MiB
	src := make([]byte, total)
	rand.Read(src)

	// Phase 1: consumer idle. Kernel socket buffering differs dramatically by platform
	// (Windows loopback can absorb the whole payload), so inspect the relay's own buffer
	// directly rather than treating application Write blocking as a memory meter.
	br.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
	n, _ := br.Write(src)
	rc := c.(*conn)
	rc.mu.Lock()
	buffered := len(rc.buf)
	rc.mu.Unlock()
	if hardCap := 2 * DefaultReceiveWindowMiB * mib; buffered > hardCap {
		t.Fatalf("relay buffered %d bytes, hard cap is %d", buffered, hardCap)
	}
	t.Logf("kernel accepted %d bytes; relay retained %d bytes", n, buffered)

	// Phase 2: drain on the consumer side; the rest must flow and match.
	got := make([]byte, 0, total)
	readErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 1<<20)
		for len(got) < total {
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			m, err := c.Read(buf)
			got = append(got, buf[:m]...)
			if err != nil {
				readErr <- err
				return
			}
		}
		readErr <- nil
	}()

	br.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := br.Write(src[n:]); err != nil {
		t.Fatalf("resume write: %v", err)
	}
	if err := <-readErr; err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("drain read: %v", err)
	}
	if !bytes.Equal(got[:total], src) {
		t.Fatal("data corrupted across backpressure boundary")
	}
}

// TestSlowConnDoesNotBlockOthers: a connection whose peer socket is slow to drain
// must not block delivery on a second, independent connection. Each box-side connection
// drains to its socket on its own goroutine, so a blocked socket write backpressures
// only its own flow. Conn A's client stops reading while the consumer writes ~900 KiB to it
// (under the 1 MiB per-conn cap, so the dispatch loop is not saturated); conn B must
// still round-trip. (A FULLY stalled conn — buffer saturated past the cap — is covered
// separately by TestHoLIsolation, which asserts per-conn windowing keeps one saturated
// conn from head-of-line-blocking the others.)
func TestSlowConnDoesNotBlockOthers(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	// Consumer side: read a 1-byte tag; 'B' echoes, 'A' writes ~900 KiB then idles.
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				tag := make([]byte, 1)
				if _, err := io.ReadFull(c, tag); err != nil {
					return
				}
				switch tag[0] {
				case 'B':
					io.Copy(c, c)
				case 'A':
					c.Write(make([]byte, 900<<10)) // client A won't read → A's writer blocks alone
				}
			}(c)
		}
	}()

	// A: the client never reads what the consumer sends it, so A's box-side writer blocks
	// on the socket. Only A may stall; the shared read loop must keep serving B.
	brA := r.dial(t)
	defer brA.Close()
	brA.Write([]byte{'A'})

	time.Sleep(200 * time.Millisecond) // let A's writer block on the un-drained socket

	// B: independent flow must still round-trip promptly.
	brB := r.dial(t)
	defer brB.Close()
	brB.Write([]byte{'B'})
	msg := []byte("independent-flow-ping")
	brB.Write(msg)
	got := make([]byte, len(msg))
	brB.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(brB, got); err != nil {
		t.Fatalf("B did not round-trip while A's socket was blocked (HoL regression): %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("B echo mismatch: %q", got)
	}
}

// TestWriteDeadline: a write whose deadline has passed returns a timeout that unwraps
// to os.ErrDeadlineExceeded and reports Timeout()==true.
func TestWriteDeadline(t *testing.T) {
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

	c.SetWriteDeadline(time.Now().Add(-time.Second)) // already expired
	_, err := c.Write([]byte("hello"))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("want os.ErrDeadlineExceeded, got %v", err)
	}
	ne, ok := errors.AsType[net.Error](err)
	if !ok || !ne.Timeout() {
		t.Fatalf("want Timeout()==true, got %v", err)
	}
}

// TestTTLOverflowStillCapped: a client-supplied ttl large enough to overflow the
// nanosecond multiply must NOT wrap to a non-positive duration that disables the
// timer — MaxTTL must still tear the session down.
func TestTTLOverflowStillCapped(t *testing.T) {
	r := startRelay(t, relayOpts{
		Server: Server{MaxTTL: 300 * time.Millisecond},
		Listen: ListenOptions{TTL: time.Duration(math.MaxInt64)},
	})
	l := r.L
	defer l.Close()

	acceptErr := make(chan error, 1)
	go func() { _, err := l.Accept(); acceptErr <- err }()
	select {
	case err := <-acceptErr:
		if !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Accept after MaxTTL = %v, want a cause wrapping ErrSessionClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("MaxTTL did not tear the session down — overflow disabled the timer")
	}
}

// TestBindLoopbackV6InUseIsCollision: if [::1]:port is held by another process while
// 127.0.0.1:port is free, BindLoopback must FAIL (localhost may resolve to ::1 first,
// so binding v4-only risks misdelivery) and release the v4 listener.
func TestBindLoopbackV6InUseIsCollision(t *testing.T) {
	p := freePort(t)
	v6, err := net.Listen("tcp", fmt.Sprintf("[::1]:%d", p))
	if err != nil {
		t.Skipf("no IPv6 loopback available: %v", err)
	}
	defer v6.Close()

	if ln, err := BindLoopback("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
		ln.Close()
		t.Fatal("expected collision when [::1] is already in use")
	} else if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("want EADDRINUSE, got %v", err)
	}
	// v4 must have been released, not leaked.
	l, e := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
	if e != nil {
		t.Fatalf("v4 listener leaked after failed dual bind: %v", e)
	}
	l.Close()
}

// TestListenErrorMessagePopulated: a policy refusal carries the box's diagnostic text
// all the way to the consumer, so the operator can see WHY without box logs.
func TestListenErrorMessagePopulated(t *testing.T) {
	_, err := startRelayErr(t, relayOpts{
		Server:  Server{Listen: LoopbackPolicy(20000, 20010)},
		Address: "127.0.0.1:30000",
	})
	le, ok := errors.AsType[*ListenError](err)
	if !ok {
		t.Fatalf("want *ListenError, got %v", err)
	}
	if le.Code != CodeDenied {
		t.Fatalf("want CodeDenied, got %v", le.Code)
	}
	if !strings.Contains(le.Message, "outside allowed range") {
		t.Fatalf("ListenError.Message not populated with the box message: %q", le.Message)
	}
}

// failAfter is an io.Writer that accepts writes until a byte limit, then errors.
type failAfter struct {
	written int
	limit   int
}

func (w *failAfter) Write(p []byte) (int, error) {
	if w.written >= w.limit {
		return 0, errors.New("failAfter: limit reached")
	}
	w.written += len(p)
	return len(p), nil
}

// TestWriteDataPartialCount: after a mid-stream failure, writeData reports the bytes
// actually committed (net.Conn contract) — not zero.
func TestWriteDataPartialCount(t *testing.T) {
	fw := &failAfter{limit: frameHdrLen + maxDataFrame} // exactly one full frame fits
	cw := newChanWriter(fw)
	src := make([]byte, maxDataFrame*2) // two frames
	n, err := cw.writeData(1, src)
	if err == nil {
		t.Fatal("expected writeData to fail on the second frame")
	}
	if n != maxDataFrame {
		t.Fatalf("committed count = %d, want %d (one frame)", n, maxDataFrame)
	}
}

// TestAcceptAfterCloseWithQueued: a connection queued at close time must not be
// handed out by Accept — closed is authoritative.
func TestAcceptAfterCloseWithQueued(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	br := r.dial(t) // triggers an accept → queued into acceptCh
	defer br.Close()
	time.Sleep(150 * time.Millisecond) // let the readLoop enqueue it
	l.Close()
	if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("want net.ErrClosed for a queued conn after Close, got %v", err)
	}
}

// TestConcurrentWriteClose: concurrent Write and Close on the same conn must be
// race-free and not panic (run under -race).
func TestConcurrentWriteClose(t *testing.T) {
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

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { c.Write([]byte("data")) })
	}
	wg.Go(func() { c.Close() })
	wg.Wait()
}

// TestControlFrameCodecRoundTrip: the control payloads survive a round trip, including
// an empty address (a request the policy will interpret) and a long-but-legal message.
func TestControlFrameCodecRoundTrip(t *testing.T) {
	rq := &listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp6", Address: "[::1]:8080", TTLSeconds: 4242, Once: true}
	got, err := decodeListenRequest(rq.encode())
	if err != nil {
		t.Fatalf("decodeListenRequest: %v", err)
	}
	if *got != *rq {
		t.Fatalf("round trip: %+v != %+v", got, rq)
	}
	rs := &listenResponse{Code: CodeAddrInUse, Message: strings.Repeat("m", maxMessageLen), Network: "tcp", Address: "127.0.0.1:1"}
	gotRs, err := decodeListenResponse(rs.encode())
	if err != nil {
		t.Fatalf("decodeListenResponse: %v", err)
	}
	if *gotRs != *rs {
		t.Fatalf("round trip: %+v != %+v", gotRs, rs)
	}
}

// TestControlFrameCodecRejectsMalformed proves every bound is enforced on decode, not
// merely on encode — the decoder is the hostile-input surface.
func TestControlFrameCodecRejectsMalformed(t *testing.T) {
	if _, err := decodeListenRequest(nil); err == nil {
		t.Fatal("empty ListenRequest accepted")
	}
	if _, err := decodeListenRequest([]byte{0, 0, 0, 0}); err == nil {
		t.Fatal("truncated ListenRequest accepted")
	}
	over := (&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: strings.Repeat("t", maxNetworkLen+1), Address: "127.0.0.1:0"}).encode()
	if _, err := decodeListenRequest(over); err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("oversized network: %v, want a length-bound rejection", err)
	}
	over = (&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: strings.Repeat("1", maxAddrLen+1)}).encode()
	if _, err := decodeListenRequest(over); err == nil || !strings.Contains(err.Error(), "exceeds max") {
		t.Fatalf("oversized address: %v, want a length-bound rejection", err)
	}
	if _, err := decodeListenRequest(append(rqBytes(), 'x')); err == nil {
		t.Fatal("trailing bytes accepted")
	}
	if _, err := decodeListenResponse(nil); err == nil {
		t.Fatal("empty ListenResponse accepted")
	}
	if _, err := decodeListenResponse([]byte{byte(CodeOK), DefaultReceiveWindowMiB, 0}); err == nil {
		t.Fatal("truncated ListenResponse accepted")
	}
}

func rqBytes() []byte {
	return (&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"}).encode()
}

// TestCheckFrameRules pins the v4 structural contract: control frames only on connID 0,
// data frames never on connID 0, Reset MAY carry a bounded reason while Fin/Ack/
// StopSending/CloseListener MUST NOT, and every unknown type is a violation.
func TestCheckFrameRules(t *testing.T) {
	ok := []struct {
		typ     byte
		id      uint32
		payload []byte
	}{
		{frameData, 1, []byte("x")},
		{frameFin, 1, nil},
		{frameAck, 1, nil},
		{frameStopSending, 1, nil},
		{frameReset, 1, nil},
		{frameReset, 1, []byte("peer went away")},
		{frameWindowUpdate, 1, []byte{0, 0, 0, 1}},
		{frameAccept, 1, []byte("127.0.0.1:1")},
		{frameListenRequest, controlConnID, rqBytes()},
		{frameCloseListener, controlConnID, nil},
		{frameListenerClosed, controlConnID, []byte("once")},
		{frameCloseSession, controlConnID, nil},
		{frameSessionClosed, controlConnID, nil},
	}
	for _, c := range ok {
		if err := checkFrame(c.typ, c.id, c.payload); err != nil {
			t.Fatalf("checkFrame(0x%02x, %d, %dB) = %v, want nil", c.typ, c.id, len(c.payload), err)
		}
	}
	bad := []struct {
		name    string
		typ     byte
		id      uint32
		payload []byte
	}{
		{"data on control id", frameData, controlConnID, []byte("x")},
		{"fin on control id", frameFin, controlConnID, nil},
		{"control on data id", frameListenRequest, 1, rqBytes()},
		{"fin with payload", frameFin, 1, []byte("x")},
		{"ack with payload", frameAck, 1, []byte("x")},
		{"stopsending with payload", frameStopSending, 1, []byte("x")},
		{"closelistener with payload", frameCloseListener, controlConnID, []byte("x")},
		{"closesession with payload", frameCloseSession, controlConnID, []byte("x")},
		{"sessionclosed with payload", frameSessionClosed, controlConnID, []byte("x")},
		{"oversized reset reason", frameReset, 1, bytes.Repeat([]byte("r"), maxResetReason+1)},
		{"short window update", frameWindowUpdate, 1, []byte{0, 0, 0}},
		{"long window update", frameWindowUpdate, 1, []byte{0, 0, 0, 0, 0}},
		{"oversized accept addr", frameAccept, 1, bytes.Repeat([]byte("a"), maxAddrLen+1)},
		{"unknown type 0x00", 0x00, 1, nil},
		{"unknown type 0x0e", 0x0e, controlConnID, nil},
		{"unknown type 0xff", 0xff, 1, nil},
	}
	for _, c := range bad {
		if err := checkFrame(c.typ, c.id, c.payload); err == nil {
			t.Fatalf("%s: checkFrame accepted an out-of-spec frame", c.name)
		}
	}
}

// TestPreambleRoundTripAndRejection covers the self-identifying handshake bytes.
func TestPreambleRoundTripAndRejection(t *testing.T) {
	var buf bytes.Buffer
	if err := writePreamble(&buf); err != nil {
		t.Fatalf("writePreamble: %v", err)
	}
	if buf.Len() != preambleLen {
		t.Fatalf("preamble is %d bytes, want %d", buf.Len(), preambleLen)
	}
	if err := readPreamble(bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatalf("readPreamble: %v", err)
	}
	if err := readPreamble(strings.NewReader("NOTREVLN")); !errors.Is(err, ErrNotRevln) {
		t.Fatalf("readPreamble(garbage) = %v, want ErrNotRevln", err)
	}
	wrong := append([]byte(protoMagic), 0x00, 0x01)
	if _, ok := errors.AsType[*VersionError](readPreamble(bytes.NewReader(wrong))); !ok {
		t.Fatalf("readPreamble of a mismatched version did not report a *VersionError")
	}
	if err := readPreamble(strings.NewReader("REV")); err == nil {
		t.Fatal("readPreamble accepted a truncated preamble")
	}
}

// TestRemoteClosedErrorMessage: the remote-close error names its reason when the box
// supplied one, and still reads sensibly when it did not.
func TestRemoteClosedErrorMessage(t *testing.T) {
	bare := &remoteClosedError{}
	if !strings.Contains(bare.Error(), "stopped accepting") {
		t.Fatalf("bare remote-close error = %q", bare.Error())
	}
	withReason := &remoteClosedError{reason: "once: single connection accepted"}
	if !strings.Contains(withReason.Error(), "once: single connection accepted") {
		t.Fatalf("remote-close error dropped its reason: %q", withReason.Error())
	}
	if !errors.Is(withReason, net.ErrClosed) || !errors.Is(withReason, ErrRemoteClosed) {
		t.Fatal("a remote-close error must match both net.ErrClosed and ErrRemoteClosed")
	}
}

// TestBacklogFullRefusesNewConns: beyond ListenOptions.Backlog a new inbound connection
// is RESET like a full listen queue, rather than queued (which would grow memory by one
// window per conn) or dropped silently.
func TestBacklogFullRefusesNewConns(t *testing.T) {
	const backlog = 2
	r := startRelay(t, relayOpts{Listen: ListenOptions{Backlog: backlog, CloseLinger: -1}})

	// Fill the backlog without accepting anything.
	var queued []net.Conn
	for range backlog {
		queued = append(queued, r.dial(t))
	}
	r.waitConnCount(t, backlog, 3*time.Second)

	// Every further peer must be refused: the box resets its connection. A reset can arrive
	// before a non-blocking connect reports completion, so a dial that fails with a reset is
	// a refusal too. Our own read deadline expiring is NOT a refusal: the box left the
	// connection open.
	isReset := func(err error) bool {
		return slices.ContainsFunc(errnoReset, func(e error) bool { return errors.Is(err, e) })
	}
	for i := range 4 {
		c, err := net.DialTimeout(r.L.Addr().Network(), r.Addr(), 3*time.Second)
		if err != nil {
			if isReset(err) {
				continue
			}
			t.Fatalf("overflow peer %d: dial box %s: %v", i, r.Addr(), err)
		}
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := c.Read(make([]byte, 1))
		c.Close()
		if n != 0 || !(errors.Is(err, io.EOF) || isReset(err)) {
			t.Fatalf("overflow peer %d: Read = (%d, %v), want a reset or EOF from the box", i, n, err)
		}
	}
	// The listener never grew past the backlog.
	if got := r.connCount(); got > backlog {
		t.Fatalf("listener tracks %d conns, above the configured backlog %d", got, backlog)
	}
	// The queued connections are still accept-able.
	for i := range queued {
		c, err := r.L.Accept()
		if err != nil {
			t.Fatalf("Accept %d after a full backlog: %v", i, err)
		}
		c.Close()
	}
}

// TestBoxAbortsFlowControlViolation: a consumer that sends more Data than its window
// permits must be RESET by the box rather than allowed to grow its buffer without
// bound. Driven by a hand-rolled consumer, because the real client honors its window.
func TestBoxAbortsFlowControlViolation(t *testing.T) {
	consumer, box := tcpCarrier(t)
	defer consumer.Close()
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: 30 * time.Second}
	serveErr := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { serveErr <- srv.Serve(ctx, box); box.Close() }()

	if err := writePreamble(consumer); err != nil {
		t.Fatalf("writePreamble: %v", err)
	}
	if err := readPreamble(consumer); err != nil {
		t.Fatalf("readPreamble: %v", err)
	}
	cw := newChanWriter(consumer)
	rq := &listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"}
	if err := cw.writeFrame(frameListenRequest, controlConnID, rq.encode()); err != nil {
		t.Fatalf("send request: %v", err)
	}
	typ, _, payload, err := readFrame(consumer)
	if err != nil || typ != frameListenResponse {
		t.Fatalf("listen response: typ=0x%02x err=%v", typ, err)
	}
	rs, err := decodeListenResponse(payload)
	if err != nil || rs.Code != CodeOK {
		t.Fatalf("listen response: %+v err=%v", rs, err)
	}

	// A peer connects to the bound address so the box relays it to us as an Accept.
	peer, err := net.DialTimeout("tcp", rs.Address, 3*time.Second)
	if err != nil {
		t.Fatalf("dial bound address: %v", err)
	}
	defer peer.Close()
	// Shrink the peer's receive buffer so the box's socket write blocks quickly; loopback
	// autotuning would otherwise absorb megabytes and the box would never buffer enough
	// to notice the violation.
	if tc, ok := peer.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}

	var connID uint32
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_ = consumer.SetReadDeadline(deadline)
		typ, id, _, err := readFrame(consumer)
		if err != nil {
			t.Fatalf("read frame while waiting for Accept: %v", err)
		}
		if typ == frameAccept {
			connID = id
			break
		}
	}
	if connID == 0 {
		t.Fatal("box never sent an Accept")
	}
	_ = consumer.SetReadDeadline(time.Time{})

	// Blast far past the box's receive window (and its twice-the-window hard cap) without
	// ever waiting for a WindowUpdate. Reading the box's replies concurrently keeps the
	// carrier moving.
	sawReset := make(chan struct{})
	go func() {
		for {
			typ, id, _, err := readFrame(consumer)
			if err != nil {
				return
			}
			if typ == frameReset && id == connID {
				close(sawReset)
				return
			}
		}
	}()
	chunk := make([]byte, 256<<10)
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-sawReset:
			return // the box caught the violation
		default:
		}
		_ = consumer.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := cw.writeData(connID, chunk); err != nil {
			break // the carrier stopped accepting our flood, which also means it noticed
		}
	}
	select {
	case <-sawReset:
	case <-time.After(15 * time.Second):
		t.Fatal("box did not reset a connection that blew through its flow-control window")
	}
}
