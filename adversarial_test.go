// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// This file holds the adversarial and race regressions: a peer that is hostile,
// reordering, silent, or simply not reading. They drive the wire directly rather than
// through a cooperating implementation of the other side, because the properties under
// test — a read loop that never blocks, memory that stays bounded while a write is
// stuck, an end that is only "clean" when it really was — are exactly the ones a
// cooperating peer never exercises.

// --- a peer that speaks frames by hand ---------------------------------------

// rawPeer is one end of a carrier driven frame by frame from a test. Both roles use it:
// as a fake BOX opposite a real Listener, and as a fake CONSUMER opposite a real
// Server.
type rawPeer struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
	cw *chanWriter
}

func newRawPeer(t *testing.T, c net.Conn) *rawPeer {
	return &rawPeer{t: t, c: c, br: bufio.NewReader(c), cw: newChanWriter(c)}
}

// send writes one frame. Errors are reported, not fatal: a test that has just made the
// peer terminate the session legitimately races the carrier closing.
func (p *rawPeer) send(typ byte, id uint32, payload []byte) error {
	return p.cw.writeFrame(typ, id, payload)
}

func (p *rawPeer) mustSend(typ byte, id uint32, payload []byte) {
	p.t.Helper()
	if err := p.send(typ, id, payload); err != nil {
		p.t.Fatalf("send frame 0x%02x: %v", typ, err)
	}
}

func (p *rawPeer) recv() (typ byte, id uint32, payload []byte, err error) {
	return readFrame(p.br)
}

// expect reads frames until one of type typ arrives, failing on anything unexpected or
// on a timeout. It tolerates WindowUpdate, which the consumer may emit at any moment.
func (p *rawPeer) expect(typ byte, within time.Duration) (uint32, []byte) {
	p.t.Helper()
	type frame struct {
		typ     byte
		id      uint32
		payload []byte
		err     error
	}
	out := make(chan frame, 1)
	go func() {
		for {
			ft, id, pl, err := p.recv()
			if err != nil || ft != frameWindowUpdate {
				out <- frame{ft, id, pl, err}
				return
			}
		}
	}()
	select {
	case f := <-out:
		if f.err != nil {
			p.t.Fatalf("waiting for frame 0x%02x: %v", typ, f.err)
		}
		if f.typ != typ {
			p.t.Fatalf("got frame 0x%02x, want 0x%02x", f.typ, typ)
		}
		return f.id, f.payload
	case <-time.After(within):
		p.t.Fatalf("no frame 0x%02x within %s", typ, within)
		return 0, nil
	}
}

// drain reads and discards frames until the carrier ends. Tests call it to release a
// peer that deliberately stopped reading, so teardown can complete.
func (p *rawPeer) drain() {
	go func() {
		for {
			if _, _, _, err := p.recv(); err != nil {
				return
			}
		}
	}()
}

// fakeBoxListen brings up a real consumer Listener against a hand-driven box. respond
// receives the consumer's ListenRequest and returns the raw ListenResponse payload to
// answer with, so a test can send a malformed or hostile response.
func fakeBoxListen(t *testing.T, opts ListenOptions, respond func(*listenRequest) []byte) (*Listener, *rawPeer, error) {
	t.Helper()
	consumerEnd, boxEnd := net.Pipe()
	peer := newRawPeer(t, boxEnd)

	type result struct {
		l   *Listener
		err error
	}
	res := make(chan result, 1)
	go func() {
		l, err := Listen(t.Context(), consumerEnd, "tcp", "127.0.0.1:0", opts)
		res <- result{l, err}
	}()

	if err := readPreamble(peer.br); err != nil {
		t.Fatalf("box read consumer preamble: %v", err)
	}
	if err := writePreamble(boxEnd); err != nil {
		t.Fatalf("box write preamble: %v", err)
	}
	typ, _, payload, err := peer.recv()
	if err != nil {
		t.Fatalf("box read listen request: %v", err)
	}
	if typ != frameListenRequest {
		t.Fatalf("first consumer frame is 0x%02x, want ListenRequest", typ)
	}
	rq, err := decodeListenRequest(payload)
	if err != nil {
		t.Fatalf("decode listen request: %v", err)
	}
	if err := peer.send(frameListenResponse, controlConnID, respond(rq)); err != nil {
		t.Fatalf("box send listen response: %v", err)
	}

	r := <-res
	if r.err != nil {
		boxEnd.Close()
		return nil, peer, r.err
	}
	t.Cleanup(func() { r.l.Close(); boxEnd.Close() })
	return r.l, peer, nil
}

// okResponse is the ordinary successful handshake answer.
func okResponse(*listenRequest) []byte {
	return (&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:4242"}).encode()
}

// --- 1. the demultiplexer must never write to the carrier it reads ------------

// TestReadLoopNeverBlocksOnControlWrites is the deadlock regression.
//
// The carrier is ONE bidirectional stream. If the consumer's read loop performed a
// synchronous carrier write — refusing a late inbound connection with a Reset, say —
// then a peer that has stopped reading would block that write, the read loop would stop
// draining, and an already-accepted connection would silently stop receiving data. Over
// an unbuffered net.Pipe that is immediate and total.
//
// Here the fake box stops reading entirely and then keeps sending. The consumer must
// keep draining regardless, and the connection the application is holding must keep
// working.
func TestReadLoopNeverBlocksOnControlWrites(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{CloseLinger: -1}, okResponse)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	peer.mustSend(frameAccept, 1, []byte("127.0.0.1:1111"))
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}

	// From here the box NEVER reads the carrier again. Anything the consumer wants to
	// write is stuck; only its read loop can keep the session alive.
	if err := l.Close(); err != nil {
		t.Fatalf("Listener.Close: %v", err)
	}

	// A late inbound connection must be refused without the read loop touching the wire.
	peer.mustSend(frameAccept, 2, []byte("127.0.0.1:2222"))
	// ...and the already-accepted connection must still receive data.
	peer.mustSend(frameData, 1, []byte("still draining"))

	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	got := make([]byte, len("still draining"))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("accepted conn stopped draining after Close raced a new Accept: %v", err)
	}
	if string(got) != "still draining" {
		t.Fatalf("accepted conn read %q", got)
	}

	// More frames, still with nobody reading the other direction: the read loop must not
	// have wedged.
	for i := range 32 {
		peer.mustSend(frameAccept, uint32(100+i), nil)
	}
	peer.mustSend(frameData, 1, []byte("!"))
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatalf("read loop wedged after 32 refused Accepts: %v", err)
	}

	peer.drain() // let teardown complete
	c.Close()
}

// TestReadLoopNeverBlocksOnControlWritesStress runs the race repeatedly, with the Close
// and the incoming Accept genuinely concurrent, so a regression that only sometimes
// deadlocks still fails. The per-iteration deadline is what turns a hang into a
// failure rather than a timeout of the whole package.
func TestReadLoopNeverBlocksOnControlWritesStress(t *testing.T) {
	for i := range 100 {
		func() {
			l, peer, err := fakeBoxListen(t, ListenOptions{CloseLinger: -1}, okResponse)
			if err != nil {
				t.Fatalf("iteration %d: Listen: %v", i, err)
			}
			defer peer.drain()

			peer.mustSend(frameAccept, 1, []byte("127.0.0.1:1111"))
			c, err := l.Accept()
			if err != nil {
				t.Fatalf("iteration %d: Accept: %v", i, err)
			}
			defer c.Close()

			var wg sync.WaitGroup
			wg.Go(func() { l.Close() })
			wg.Go(func() {
				// Errors are expected once the session ends; the point is not to hang.
				_ = peer.send(frameAccept, 2, []byte("127.0.0.1:2222"))
				_ = peer.send(frameData, 1, []byte("x"))
			})

			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatalf("iteration %d: Close racing Accept deadlocked", i)
			}
		}()
	}
}

// TestControlQueueOverflowIsTerminal proves the non-blocking control path is BOUNDED. A
// peer that floods refusable Accepts while never reading the carrier cannot make the
// consumer queue an unbounded number of pending Resets: the session fails instead.
func TestControlQueueOverflowIsTerminal(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{Backlog: 1, CloseLinger: -1}, okResponse)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer peer.drain()

	// The box never reads, so every queued Reset stays queued. Send well past the bound.
	for i := range ctlQueueDepth + 64 {
		if err := peer.send(frameAccept, uint32(i+1), nil); err != nil {
			break // the consumer terminated and closed the carrier: exactly the point
		}
	}

	// The first Accept filled the backlog of 1; drain it, then the loop must end with the
	// overflow cause rather than blocking forever.
	if c, err := l.Accept(); err == nil {
		c.Close()
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := l.Accept()
		if err != nil {
			if !errors.Is(err, ErrControlOverflow) {
				t.Fatalf("Accept after a control flood = %v, want ErrControlOverflow", err)
			}
			if !errors.Is(err, ErrSessionClosed) {
				t.Fatalf("overflow cause %v does not wrap ErrSessionClosed", err)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("Accept never reported the control-queue overflow")
		}
	}
}

// --- 2. late Accept after ListenerClosed --------------------------------------

// TestAcceptAfterListenerClosedIsRefused: once the box has announced ListenerClosed the
// application has been told no further connections are coming. A subsequent Accept frame
// — from a hostile peer, or simply reordered relative to a connection the box was
// already relaying — must be refused with a Reset and MUST NOT reach the application.
func TestAcceptAfterListenerClosedIsRefused(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{CloseLinger: -1}, okResponse)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer peer.drain()

	peer.mustSend(frameAccept, 1, []byte("127.0.0.1:1111"))
	first, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept #1: %v", err)
	}

	peer.mustSend(frameListenerClosed, controlConnID, []byte("host closed the listener"))
	peer.mustSend(frameAccept, 2, []byte("127.0.0.1:2222"))

	// The second connection must come back as a Reset on the wire, not as an Accept
	// result. Read it before draining, so the assertion is on the actual frame.
	id, _ := peer.expect(frameReset, 5*time.Second)
	if id != 2 {
		t.Fatalf("box saw Reset for connID %d, want 2", id)
	}

	// And the application's Accept loop ends, rather than yielding conn 2.
	c, err := l.Accept()
	if err == nil {
		c.Close()
		t.Fatal("Accept returned a connection after ListenerClosed")
	}
	if !errors.Is(err, ErrRemoteClosed) {
		t.Fatalf("Accept after ListenerClosed = %v, want ErrRemoteClosed", err)
	}
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ErrRemoteClosed must also satisfy net.ErrClosed, got %v", err)
	}

	// The first connection is untouched: ListenerClosed stops accepting, nothing else.
	peer.mustSend(frameData, 1, []byte("alive"))
	_ = first.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 5)
	if _, err := io.ReadFull(first, got); err != nil {
		t.Fatalf("first conn stopped working after ListenerClosed: %v", err)
	}
	if string(got) != "alive" {
		t.Fatalf("first conn read %q, want \"alive\"", got)
	}
	first.Close()

	// No leak: the refused connection was never registered.
	l.mu.Lock()
	tracked := len(l.conns)
	l.mu.Unlock()
	if tracked > 1 {
		t.Fatalf("listener tracks %d conns after refusing a late Accept, want at most 1", tracked)
	}
}

// TestBoxRefusesRegistrationAfterListenerClose is the box-side mirror: once the bound
// address has been released, a connection accepted in the race window must be dropped
// rather than relayed — otherwise the consumer receives an Accept after ListenerClosed,
// which it (correctly) refuses, leaking the connection on the box.
func TestBoxRefusesRegistrationAfterListenerClose(t *testing.T) {
	gate := make(chan net.Conn)
	closed := make(chan struct{})
	policy := func(ctx context.Context, network, address string) (net.Listener, error) {
		return &gatedListener{conns: gate, closed: closed}, nil
	}
	r := startRelay(t, relayOpts{Server: Server{Listen: policy}})

	// Release the listener; the box announces ListenerClosed and stops accepting.
	if err := r.L.Close(); err != nil {
		t.Fatalf("Listener.Close: %v", err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("box never closed the bound listener")
	}

	// A connection that arrives after that must not be relayed.
	local, remote := net.Pipe()
	defer local.Close()
	select {
	case gate <- remote:
	case <-time.After(time.Second):
		return // the accept loop already exited, which is equally correct
	}
	// The box drops it: the peer end is closed rather than relayed.
	_ = local.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := local.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection accepted after listener close was relayed")
	}
}

// gatedListener hands out connections a test supplies, so the accept race window can be
// entered deliberately.
type gatedListener struct {
	conns    chan net.Conn
	closed   chan struct{}
	closeOne sync.Once
}

func (g *gatedListener) Accept() (net.Conn, error) {
	select {
	case c := <-g.conns:
		return c, nil
	case <-g.closed:
		return nil, net.ErrClosed
	}
}

func (g *gatedListener) Close() error {
	g.closeOne.Do(func() { close(g.closed) })
	return nil
}

func (g *gatedListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

// --- 3. box receive memory accounting -----------------------------------------

// blockedConn is a net.Conn whose Write blocks until it is released, so a test can hold
// the box's socket write open and inspect what is retained behind it.
type blockedConn struct {
	release  chan struct{}
	mu       sync.Mutex
	inWrite  int // bytes currently inside a blocked Write
	maxWrite int
	written  int
}

type closeReadRecordingConn struct {
	net.Conn
	closeReadCalled atomic.Bool
	deadlineCalled  atomic.Bool
}

func (c *closeReadRecordingConn) CloseRead() error {
	c.closeReadCalled.Store(true)
	return nil
}

func (c *closeReadRecordingConn) SetReadDeadline(t time.Time) error {
	if !t.IsZero() {
		c.deadlineCalled.Store(true)
	}
	return nil
}

func TestStopSendingUsesCloseReadAndDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	socket := &closeReadRecordingConn{Conn: a}
	bc := newBoxConn(1, socket, nil, nil, sessionWindows(1, 1), func(error) {})

	bc.recvStopSending()

	if !socket.closeReadCalled.Load() {
		t.Fatal("StopSending did not CloseRead the box-side socket")
	}
	if !socket.deadlineCalled.Load() {
		t.Fatal("StopSending did not expire the read deadline to unblock a pending Windows read")
	}
}

func newBlockedConn() *blockedConn { return &blockedConn{release: make(chan struct{})} }

func (b *blockedConn) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.inWrite = len(p)
	b.maxWrite = max(b.maxWrite, len(p))
	b.mu.Unlock()
	<-b.release
	b.mu.Lock()
	b.inWrite = 0
	b.written += len(p)
	b.mu.Unlock()
	return len(p), errors.New("blockedConn: released")
}

func (b *blockedConn) held() (inWrite, maxWrite int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.inWrite, b.maxWrite
}

func (b *blockedConn) Read([]byte) (int, error)         { <-b.release; return 0, io.EOF }
func (b *blockedConn) Close() error                     { return nil }
func (b *blockedConn) LocalAddr() net.Addr              { return dummyAddr{} }
func (b *blockedConn) RemoteAddr() net.Addr             { return dummyAddr{} }
func (b *blockedConn) SetDeadline(time.Time) error      { return nil }
func (b *blockedConn) SetReadDeadline(time.Time) error  { return nil }
func (b *blockedConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "test" }
func (dummyAddr) String() string  { return "test" }

// TestBoxRetainedBytesIncludeTheBlockedSocketWrite: the per-connection hard cap is on
// RETAINED bytes, not on queue length. A blocked socket write must not let the
// connection hold a chunk outside the accounting and admit another full window behind
// it — the published bound is twice the receive window.
func TestBoxRetainedBytesIncludeTheBlockedSocketWrite(t *testing.T) {
	const recvMiB = 3
	const hardCap = 2 * recvMiB * mib
	sock := newBlockedConn()
	sink := &countingWriter{}
	cw := newChanWriter(sink)
	var fatalErr atomic.Pointer[error]
	ctl := newCtlWriter(cw, func(err error) { fatalErr.CompareAndSwap(nil, &err) })
	defer ctl.stop()

	bc := newBoxConn(1, sock, cw, ctl, sessionWindows(recvMiB, 8), func(err error) {
		fatalErr.CompareAndSwap(nil, &err)
	})
	writerDone := make(chan struct{})
	go func() { defer close(writerDone); bc.writer() }()

	// Park the writer inside a socket write.
	bc.put(make([]byte, recvMiB*mib))
	waitFor(t, 5*time.Second, "writer to block in a socket write", func() bool {
		in, _ := sock.held()
		return in > 0
	})
	if _, maxWrite := sock.held(); maxWrite > boxWriteChunk {
		t.Fatalf("a single socket write carried %d bytes, above boxWriteChunk %d", maxWrite, boxWriteChunk)
	}

	// Exactly reach the hard cap. The chunk inside the blocked write still counts, so this
	// tops the connection up to the hard cap and no further.
	bc.mu.Lock()
	room := hardCap - bc.retainedLocked()
	bc.mu.Unlock()
	bc.put(make([]byte, room))

	bc.mu.Lock()
	retained := bc.retainedLocked()
	wasReset := bc.reset
	bc.mu.Unlock()
	if retained != hardCap {
		t.Fatalf("retained %d bytes at the cap, want exactly %d", retained, hardCap)
	}
	if wasReset {
		t.Fatal("the connection was reset at exactly the cap, which is within spec")
	}
	if in, _ := sock.held(); in == 0 {
		t.Fatal("the socket write completed; the accounting under test was not exercised")
	}

	// One byte past the cap is a flow-control violation: reset, not more memory.
	bc.put([]byte{0})
	waitFor(t, 5*time.Second, "the connection to be reset at the cap", func() bool {
		bc.mu.Lock()
		defer bc.mu.Unlock()
		return bc.reset
	})
	bc.mu.Lock()
	retained = bc.retainedLocked()
	bc.mu.Unlock()
	if retained > hardCap {
		t.Fatalf("retained %d bytes after the violation, above the %d hard cap", retained, hardCap)
	}
	waitFor(t, 5*time.Second, "a Reset frame to be emitted", func() bool {
		return sink.frames(frameReset) > 0
	})

	close(sock.release)
	select {
	case <-writerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("box writer did not exit after release")
	}
}

// countingWriter is a carrier sink that counts frames by type without any blocking, so
// a unit test can assert what was emitted.
type countingWriter struct {
	mu    sync.Mutex
	buf   []byte
	byTyp map[byte]int
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.byTyp == nil {
		w.byTyp = map[byte]int{}
	}
	w.buf = append(w.buf, p...)
	for len(w.buf) >= frameHdrLen {
		n := int(w.buf[5])<<24 | int(w.buf[6])<<16 | int(w.buf[7])<<8 | int(w.buf[8])
		if len(w.buf) < frameHdrLen+n {
			break
		}
		w.byTyp[w.buf[0]]++
		w.buf = w.buf[frameHdrLen+n:]
	}
	return len(p), nil
}

func (w *countingWriter) frames(typ byte) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.byTyp[typ]
}

func waitFor(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestConsumerSendQueueIncludesTheInFlightChunk is the mirror property on the consumer's
// write side: the 1 MiB send queue counts the chunk currently inside a carrier write, so
// a wedged carrier cannot make one connection hold two windows.
func TestConsumerSendQueueIncludesTheInFlightChunk(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{CloseLinger: -1}, okResponse)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer peer.drain()

	peer.mustSend(frameAccept, 1, []byte("127.0.0.1:1111"))
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer c.Close()

	// The box never reads, so the sender parks inside a carrier write with a chunk in
	// hand. Writing a full window on top must block rather than be accepted.
	inner := c.(*conn)
	go func() { _, _ = c.Write(make([]byte, maxSendQueue)) }()
	waitFor(t, 5*time.Second, "the sender to take a chunk into a carrier write", func() bool {
		inner.mu.Lock()
		defer inner.mu.Unlock()
		return inner.oinflight > 0
	})

	_ = c.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	n, err := c.Write(make([]byte, maxSendQueue))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("Write with a full outbound account = (%d, %v), want os.ErrDeadlineExceeded", n, err)
	}
	inner.mu.Lock()
	queued := inner.queuedLocked()
	inner.mu.Unlock()
	if queued > maxSendQueue {
		t.Fatalf("outbound account is %d bytes, above the %d cap", queued, maxSendQueue)
	}
}

// --- 4. EOF classification -----------------------------------------------------

// fakeConsumerServe brings up a real box Server against a hand-driven consumer. It
// returns the raw consumer end, the box's ListenResponse, and a channel carrying Serve's
// result.
func fakeConsumerServe(t *testing.T, srv *Server, rq *listenRequest) (*rawPeer, *listenResponse, <-chan error) {
	t.Helper()
	consumerEnd, boxEnd := net.Pipe()
	peer := newRawPeer(t, consumerEnd)

	served := make(chan error, 1)
	go func() {
		served <- srv.Serve(t.Context(), boxEnd)
		boxEnd.Close()
	}()
	t.Cleanup(func() { consumerEnd.Close() })

	if err := writePreamble(consumerEnd); err != nil {
		t.Fatalf("consumer write preamble: %v", err)
	}
	if err := readPreamble(peer.br); err != nil {
		t.Fatalf("consumer read box preamble: %v", err)
	}
	if err := peer.send(frameListenRequest, controlConnID, rq.encode()); err != nil {
		t.Fatalf("consumer send listen request: %v", err)
	}
	typ, _, payload, err := peer.recv()
	if err != nil {
		t.Fatalf("consumer read listen response: %v", err)
	}
	if typ != frameListenResponse {
		t.Fatalf("box answered with frame 0x%02x, want ListenResponse", typ)
	}
	rs, err := decodeListenResponse(payload)
	if err != nil {
		t.Fatalf("decode listen response: %v", err)
	}
	return peer, rs, served
}

func serveResultWithin(t *testing.T, served <-chan error, within time.Duration) error {
	t.Helper()
	select {
	case err := <-served:
		return err
	case <-time.After(within):
		t.Fatalf("Serve did not return within %s", within)
		return nil
	}
}

// TestServeAbruptEOFWithOpenListenerIsAnError: a consumer that simply vanishes — the
// process died, the network dropped — is not an orderly shutdown. Reporting nil there
// would tell the host "the session ended cleanly" while a bound address was still in
// use and no CloseSession had ever arrived.
func TestServeAbruptEOFWithOpenListenerIsAnError(t *testing.T) {
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	peer, rs, served := fakeConsumerServe(t, srv, &listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"})
	if rs.Code != CodeOK {
		t.Fatalf("listen refused: %v", rs.Code)
	}
	peer.c.Close() // abrupt: no CloseSession, listener still bound

	err := serveResultWithin(t, served, 10*time.Second)
	if err == nil {
		t.Fatal("Serve returned nil after an abrupt carrier EOF with the listener still open")
	}
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Serve = %v, want a cause wrapping ErrSessionClosed", err)
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("Serve = %v, want the carrier EOF to remain visible", err)
	}
}

// TestServeAbruptEOFWithLiveConnIsAnError: the same, with a relayed connection in flight.
// Losing the carrier here aborts a live connection, which is emphatically not clean.
func TestServeAbruptEOFWithLiveConnIsAnError(t *testing.T) {
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	peer, rs, served := fakeConsumerServe(t, srv, &listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"})
	if rs.Code != CodeOK {
		t.Fatalf("listen refused: %v", rs.Code)
	}

	dialed, err := net.DialTimeout("tcp", rs.Address, 5*time.Second)
	if err != nil {
		t.Fatalf("dial the box's bound address: %v", err)
	}
	defer dialed.Close()
	peer.expect(frameAccept, 5*time.Second) // the relay is live

	peer.c.Close()
	err = serveResultWithin(t, served, 10*time.Second)
	if err == nil {
		t.Fatal("Serve returned nil after an abrupt carrier EOF with a live connection")
	}
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Serve = %v, want a cause wrapping ErrSessionClosed", err)
	}
}

// TestServeCleanCloseSessionReturnsNil: the orderly path still reports success. This is
// the ONLY shape that does.
func TestServeCleanCloseSessionReturnsNil(t *testing.T) {
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	peer, rs, served := fakeConsumerServe(t, srv, &listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"})
	if rs.Code != CodeOK {
		t.Fatalf("listen refused: %v", rs.Code)
	}

	// CloseSession alone, with no preceding CloseListener: the box must treat it as
	// implying the listener release (PROTOCOL.md §6).
	peer.mustSend(frameCloseSession, controlConnID, nil)
	peer.expect(frameListenerClosed, 5*time.Second)
	peer.expect(frameSessionClosed, 5*time.Second)
	peer.c.Close()

	if err := serveResultWithin(t, served, 10*time.Second); err != nil {
		t.Fatalf("Serve after a clean CloseSession drain = %v, want nil", err)
	}
}

func TestServeCloseSessionWithoutReadingAckIsAbrupt(t *testing.T) {
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	peer, rs, served := fakeConsumerServe(t, srv, &listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"})
	if rs.Code != CodeOK {
		t.Fatalf("listen refused: %v", rs.Code)
	}

	// A clean close is a two-sided exchange. Merely sending CloseSession and then
	// disappearing before reading SessionClosed must not be reported as success.
	peer.mustSend(frameCloseSession, controlConnID, nil)
	peer.c.Close()

	err := serveResultWithin(t, served, 10*time.Second)
	if err == nil {
		t.Fatal("Serve returned nil when the consumer vanished before SessionClosed")
	}
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Serve = %v, want ErrSessionClosed", err)
	}
}

// TestCloseSessionImpliesListenerRelease asserts the normative shortcut end to end
// against the real consumer: a Listener.Close with nothing to drain releases the bound
// address even though no CloseListener frame is ever sent.
func TestCloseSessionImpliesListenerRelease(t *testing.T) {
	r := startRelay(t, relayOpts{})
	bound := r.Addr()
	if err := r.L.Close(); err != nil {
		t.Fatalf("Listener.Close: %v", err)
	}
	if err := r.serveResult(t, 10*time.Second); err != nil {
		t.Fatalf("Serve after a listener close with nothing to drain = %v, want nil", err)
	}
	// The address must be free again.
	waitFor(t, 5*time.Second, "the bound address to be released", func() bool {
		ln, err := net.Listen("tcp", bound)
		if err != nil {
			return false
		}
		ln.Close()
		return true
	})
}

// --- 5. the carrier deadline contract ------------------------------------------

// noDeadlineConn is a net.Conn that refuses deadlines, like a byte-stream adapter that
// never implemented them. It is a perfectly ordinary conn in every other respect, which
// is exactly why the contract has to be checked rather than assumed.
type noDeadlineConn struct {
	net.Conn
	closed atomic.Bool
}

type deadlineRecordingConn struct {
	net.Conn
	mu    sync.Mutex
	calls []time.Time
}

func (c *deadlineRecordingConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.calls = append(c.calls, t)
	c.mu.Unlock()
	return c.Conn.SetDeadline(t)
}

func (c *deadlineRecordingConn) lastDeadline() (time.Time, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.calls) == 0 {
		return time.Time{}, 0
	}
	return c.calls[len(c.calls)-1], len(c.calls)
}

var errNoDeadlineSupport = errors.New("this conn does not implement deadlines")

func (c *noDeadlineConn) SetDeadline(time.Time) error      { return errNoDeadlineSupport }
func (c *noDeadlineConn) SetReadDeadline(time.Time) error  { return errNoDeadlineSupport }
func (c *noDeadlineConn) SetWriteDeadline(time.Time) error { return errNoDeadlineSupport }
func (c *noDeadlineConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// TestListenRejectsACarrierWithoutDeadlines: Listen owns its carrier, so it fails fast
// AND closes it. The alternative — discovering this during teardown — is a hang.
func TestListenRejectsACarrierWithoutDeadlines(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	carrier := &noDeadlineConn{Conn: a}

	done := make(chan error, 1)
	go func() {
		_, err := Listen(t.Context(), carrier, "tcp", "127.0.0.1:0", ListenOptions{})
		done <- err
	}()

	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Listen hung on a carrier that rejects deadlines")
	}
	if !errors.Is(err, ErrNoDeadlines) {
		t.Fatalf("Listen = %v, want ErrNoDeadlines", err)
	}
	if !carrier.closed.Load() {
		t.Fatal("Listen owns the carrier and must close it when setup fails")
	}
}

// TestServeRejectsACarrierWithoutDeadlines: Serve does NOT own its carrier, so it must
// report the same condition without closing it.
func TestServeRejectsACarrierWithoutDeadlines(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	carrier := &noDeadlineConn{Conn: a}

	srv := &Server{Listen: LoopbackPolicy(0, 0)}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(t.Context(), carrier) }()

	var err error
	select {
	case err = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve hung on a carrier that rejects deadlines")
	}
	if !errors.Is(err, ErrNoDeadlines) {
		t.Fatalf("Serve = %v, want ErrNoDeadlines", err)
	}
	if carrier.closed.Load() {
		t.Fatal("Serve does not own the carrier and must not close it")
	}
}

// TestServeRestoresTheCarrierDeadline: Serve borrows the carrier's deadlines for its own
// teardown, so it must hand the connection back without one.
func TestServeRestoresTheCarrierDeadline(t *testing.T) {
	consumerEnd, boxEnd := net.Pipe()
	defer consumerEnd.Close()
	defer boxEnd.Close()
	carrier := &deadlineRecordingConn{Conn: boxEnd}

	srv := &Server{Listen: LoopbackPolicy(0, 0)}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(t.Context(), carrier) }()

	consumerEnd.Close() // not revln at all: the handshake fails immediately
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	last, calls := carrier.lastDeadline()
	if calls < 2 {
		t.Fatalf("Serve called SetDeadline %d times, want setup plus restoration", calls)
	}
	if !last.IsZero() {
		t.Fatalf("last carrier deadline = %s, want zero restoration", last)
	}
}

// --- 6. hostile handshake responses --------------------------------------------

// TestConsumerRejectsMalformedListenResponses: the ListenResponse is the box's identity
// claim. A consumer that accepts a partial or malformed one publishes a Listener whose
// reported endpoint may not exist, which is worse than failing.
func TestConsumerRejectsMalformedListenResponses(t *testing.T) {
	raw := func(rs *listenResponse) func(*listenRequest) []byte {
		return func(*listenRequest) []byte { return rs.encode() }
	}
	tests := []struct {
		name    string
		respond func(*listenRequest) []byte
		want    error
	}{
		{"undefined result code", raw(&listenResponse{Code: ErrorCode(200), Message: "?"}), ErrProtocol},
		{"success with no network", raw(&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Address: "127.0.0.1:1"}), ErrProtocol},
		{"success with no address", raw(&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp"}), ErrProtocol},
		{"success with a malformed tcp address", raw(&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "not-an-address"}), ErrProtocol},
		{"success with a non-numeric port", raw(&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:http"}), ErrProtocol},
		{"success with a hostname instead of a literal", raw(&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "example.invalid:80"}), ErrProtocol},
		{"success with an empty unix path", raw(&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "unix", Address: ""}), ErrProtocol},
		{"address that is not valid UTF-8", raw(&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:1\xff\xfe"}), nil},
		{"message that is not valid UTF-8", raw(&listenResponse{Code: CodeDenied, Message: "\xff\xfe"}), nil},
		{"network that is not valid UTF-8", raw(&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tc\xffp", Address: "127.0.0.1:1"}), nil},
		{"oversized network", func(*listenRequest) []byte {
			b := []byte{byte(CodeOK), DefaultReceiveWindowMiB}
			b = appendString16(b, "")
			b = appendString16(b, strings.Repeat("t", maxNetworkLen+1))
			b = appendString16(b, "127.0.0.1:1")
			return b
		}, nil},
		{"oversized address", func(*listenRequest) []byte {
			b := []byte{byte(CodeOK), DefaultReceiveWindowMiB}
			b = appendString16(b, "")
			b = appendString16(b, "tcp")
			b = appendString16(b, strings.Repeat("1", maxAddrLen+1))
			return b
		}, nil},
		{"trailing bytes", func(*listenRequest) []byte {
			return append((&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:1"}).encode(), 0x00)
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			l, _, err := fakeBoxListen(t, ListenOptions{}, tc.respond)
			if err == nil {
				l.Close()
				t.Fatalf("Listen accepted a malformed response (Addr %v)", l.Addr())
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("Listen = %v, want a cause matching %v", err, tc.want)
			}
		})
	}
}

// TestConsumerAcceptsAWellFormedResponse pins the positive side of the same rules, so
// the validation above cannot be satisfied by rejecting everything.
func TestConsumerAcceptsAWellFormedResponse(t *testing.T) {
	// wantNetwork is what net.Addr.Network() reports, which for TCP is always "tcp" —
	// exactly as it is for a real *net.TCPAddr from net.Listen("tcp6", ...).
	for _, tc := range []struct{ network, address, want, wantNetwork string }{
		{"tcp", "127.0.0.1:4242", "127.0.0.1:4242", "tcp"},
		{"tcp6", "[::1]:4242", "[::1]:4242", "tcp"},
		{"tcp", ":4242", ":4242", "tcp"},
		{"unix", "/tmp/revln.sock", "/tmp/revln.sock", "unix"},
		{"weird", "whatever-it-likes", "whatever-it-likes", "weird"}, // a network we do not model
	} {
		t.Run(tc.network+" "+tc.address, func(t *testing.T) {
			l, peer, err := fakeBoxListen(t, ListenOptions{}, func(*listenRequest) []byte {
				return (&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: tc.network, Address: tc.address}).encode()
			})
			if err != nil {
				t.Fatalf("Listen rejected a well-formed response: %v", err)
			}
			defer peer.drain()
			if got := l.Addr().String(); got != tc.want {
				t.Fatalf("Addr() = %q, want %q", got, tc.want)
			}
			if got := l.Addr().Network(); got != tc.wantNetwork {
				t.Fatalf("Addr().Network() = %q, want %q", got, tc.wantNetwork)
			}
			l.Close()
		})
	}
}

// TestBoxRefusesToTruncateItsBoundIdentity: if the real bound address does not fit the
// wire bound, reporting a truncated one would name a DIFFERENT endpoint. The box must
// release the address and answer CodeInternal instead.
func TestBoxRefusesToTruncateItsBoundIdentity(t *testing.T) {
	closed := make(chan struct{})
	longAddr := strings.Repeat("x", maxAddrLen+1)
	policy := func(ctx context.Context, network, address string) (net.Listener, error) {
		return &fixedAddrListener{
			addr:   boundAddr{network: "weird", address: longAddr},
			closed: closed,
		}, nil
	}
	_, err := startRelayErr(t, relayOpts{Server: Server{Listen: policy}})
	if err == nil {
		t.Fatal("Listen succeeded against a box whose bound address does not fit the wire")
	}
	le, ok := errors.AsType[*ListenError](err)
	if !ok {
		t.Fatalf("Listen = %v, want a *ListenError", err)
	}
	if le.Code != CodeInternal {
		t.Fatalf("code = %v, want CodeInternal", le.Code)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the box did not release the listener it could not report")
	}
}

// fixedAddrListener reports an address a test chooses, so identity validation can be
// driven without a real socket that could never produce such an address.
type fixedAddrListener struct {
	addr     net.Addr
	closed   chan struct{}
	closeOne sync.Once
}

func (f *fixedAddrListener) Accept() (net.Conn, error) {
	<-f.closed
	return nil, net.ErrClosed
}

func (f *fixedAddrListener) Close() error {
	f.closeOne.Do(func() { close(f.closed) })
	return nil
}

func (f *fixedAddrListener) Addr() net.Addr { return f.addr }

// TestAcceptPeerAddressIsOmittedRatherThanTruncated: an Accept payload that will not fit
// is dropped, so the consumer reports an obviously synthetic RemoteAddr instead of a
// plausible-looking wrong one.
func TestAcceptPeerAddressIsOmittedRatherThanTruncated(t *testing.T) {
	if got := acceptPeerAddr(boundAddr{network: "tcp", address: strings.Repeat("x", maxAddrLen+1)}); got != "" {
		t.Fatalf("acceptPeerAddr returned %d bytes for an oversized address, want \"\"", len(got))
	}
	if got := acceptPeerAddr(boundAddr{network: "tcp", address: "127.0.0.1:1\xff"}); got != "" {
		t.Fatalf("acceptPeerAddr returned %q for an invalid-UTF-8 address, want \"\"", got)
	}
	if got := acceptPeerAddr(boundAddr{network: "tcp", address: "127.0.0.1:1"}); got != "127.0.0.1:1" {
		t.Fatalf("acceptPeerAddr mangled an ordinary address: %q", got)
	}
	if got := acceptPeerAddr(nil); got != "" {
		t.Fatalf("acceptPeerAddr(nil) = %q", got)
	}
}

// TestSafeTextTruncatesOnRuneBoundaries: diagnostic text can come from a host's policy
// error, and the wire is normatively UTF-8, so bounding it must not cut a rune in half.
func TestSafeTextTruncatesOnRuneBoundaries(t *testing.T) {
	long := strings.Repeat("é", maxMessageLen) // 2 bytes per rune
	got := safeText(long, maxMessageLen)
	if len(got) > maxMessageLen {
		t.Fatalf("safeText returned %d bytes, above %d", len(got), maxMessageLen)
	}
	if !utf8.ValidString(got) {
		t.Fatal("safeText produced invalid UTF-8")
	}
	if got := safeText("ok\xffbad", 64); !utf8.ValidString(got) {
		t.Fatalf("safeText passed invalid UTF-8 through: %q", got)
	}
}

// TestCheckFrameRejectsInvalidUTF8Text: every normatively textual payload is validated
// structurally, on both sides, before anything stores or logs it.
func TestCheckFrameRejectsInvalidUTF8Text(t *testing.T) {
	bad := []byte{'a', 0xff, 0xfe}
	for _, typ := range []byte{frameReset, frameListenerClosed, frameAccept} {
		id := uint32(1)
		if typ == frameListenerClosed {
			id = controlConnID
		}
		if err := checkFrame(typ, id, bad); err == nil {
			t.Fatalf("checkFrame accepted invalid UTF-8 in frame 0x%02x", typ)
		}
		if err := checkFrame(typ, id, []byte("fine")); err != nil {
			t.Fatalf("checkFrame rejected valid UTF-8 in frame 0x%02x: %v", typ, err)
		}
	}
}

// TestDecodeListenRequestIgnoresReservedFlagBits checks that reserved flag bits do not
// affect Once or the receive window.
func TestDecodeListenRequestIgnoresReservedFlagBits(t *testing.T) {
	payload := (&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0", Once: true}).encode()
	payload[4] |= 0xFE // bits 1–7 are reserved
	rq, err := decodeListenRequest(payload)
	if err != nil {
		t.Fatalf("decodeListenRequest rejected reserved flag bits: %v", err)
	}
	if !rq.Once {
		t.Fatal("the Once flag was lost")
	}
	if rq.Network != "tcp" || rq.Address != "127.0.0.1:0" || rq.ReceiveWindowMiB != DefaultReceiveWindowMiB {
		t.Fatalf("fields changed: %+v", rq)
	}
}

// TestDecodeListenRequestRejectsInvalidUTF8 is the receiving box's side of the same
// contract.
func TestDecodeListenRequestRejectsInvalidUTF8(t *testing.T) {
	for _, rq := range []*listenRequest{
		{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tc\xffp", Address: "127.0.0.1:0"},
		{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0\xff"},
	} {
		if _, err := decodeListenRequest(rq.encode()); err == nil {
			t.Fatalf("decodeListenRequest accepted invalid UTF-8 in %+v", rq)
		}
	}
}

// --- 7. BindLoopback network validation ----------------------------------------

// TestBindLoopbackRejectsNonTCPNetworks: BindLoopback binds loopback TCP. Falling
// through to TCP for "udp" or a typo would bind something the caller did not ask for.
func TestBindLoopbackRejectsNonTCPNetworks(t *testing.T) {
	for _, network := range []string{"udp", "udp4", "udp6", "unix", "unixgram", "ip", "", "tcpp", "TCP"} {
		ln, err := BindLoopback(network, "127.0.0.1:0")
		if err == nil {
			ln.Close()
			t.Fatalf("BindLoopback(%q) bound a listener", network)
		}
		el, ok := errors.AsType[*ErrListen](err)
		if !ok {
			t.Fatalf("BindLoopback(%q) = %v, want an *ErrListen", network, err)
		}
		if el.Code != CodeUnsupportedNetwork {
			t.Fatalf("BindLoopback(%q) code = %v, want CodeUnsupportedNetwork", network, el.Code)
		}
	}
	for _, network := range []string{"tcp", "tcp4", "tcp6"} {
		ln, err := BindLoopback(network, "127.0.0.1:0")
		if err != nil {
			t.Fatalf("BindLoopback(%q) = %v, want success", network, err)
		}
		ln.Close()
	}
}

// --- 8. deterministic error-taxonomy checks ------------------------------------

// TestBrokenPipeErrnoIsDeterministic drives the StopSending frame directly rather than
// relying on a real peer closing its read half, which is timing- and platform-dependent.
// The sentinel must both be returned and match the portable errno.
func TestBrokenPipeErrnoIsDeterministic(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{CloseLinger: -1}, okResponse)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer peer.drain()

	peer.mustSend(frameAccept, 1, []byte("127.0.0.1:1111"))
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer c.Close()

	peer.mustSend(frameStopSending, 1, nil)
	waitFor(t, 5*time.Second, "the peer's read-half close to take effect", func() bool {
		_, err := c.Write([]byte("x"))
		return errors.Is(err, ErrBrokenPipe)
	})
	_, werr := c.Write([]byte("x"))
	assertErrnoMatch(t, werr, "EPIPE", errnoBrokenPipe)
}

// TestResetErrnoIsDeterministic is the same for the reset sentinel.
func TestResetErrnoIsDeterministic(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{CloseLinger: -1}, okResponse)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer peer.drain()

	peer.mustSend(frameAccept, 1, []byte("127.0.0.1:1111"))
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer c.Close()

	peer.mustSend(frameReset, 1, []byte("peer went away"))
	waitFor(t, 5*time.Second, "the reset to take effect", func() bool {
		_, err := c.Read(make([]byte, 1))
		return errors.Is(err, ErrReset)
	})
	_, rerr := c.Read(make([]byte, 1))
	assertErrnoMatch(t, rerr, "ECONNRESET", errnoReset)
}

// --- 9. connection id allocation ------------------------------------------------

// TestNextConnectionIDWraps pins the exact wrap behavior the spec now describes:
// ids are CONCURRENTLY unique, the reserved control id is skipped, and a wrap is
// survivable rather than fatal.
func TestNextConnectionIDWraps(t *testing.T) {
	var next atomic.Uint32
	next.Store(^uint32(0)) // the very last id before the wrap
	if got := nextConnectionID(&next); got != 1 {
		t.Fatalf("the id after a 2^32 wrap = %d, want 1 (0 is reserved for control)", got)
	}
	if got := nextConnectionID(&next); got != 2 {
		t.Fatalf("the id after the wrap-and-skip = %d, want 2", got)
	}
	next.Store(0)
	if got := nextConnectionID(&next); got != 1 {
		t.Fatalf("the first id of a session = %d, want 1", got)
	}
}

// TestDuplicateAcceptForALiveConnIDIsFatal: reuse is legal only once a connection has
// settled. Reusing a LIVE id would make two connections indistinguishable on the wire.
func TestDuplicateAcceptForALiveConnIDIsFatal(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{CloseLinger: -1}, okResponse)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer peer.drain()

	peer.mustSend(frameAccept, 7, []byte("127.0.0.1:1111"))
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer c.Close()

	peer.mustSend(frameAccept, 7, []byte("127.0.0.1:2222"))
	if _, err := l.Accept(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("Accept after a duplicate live connID = %v, want ErrProtocol", err)
	}
}

// --- 10. the parsed-once address ------------------------------------------------

// TestListenerAddrIsStableAndParsedOnce: Addr is on the hot path of anything that logs
// or advertises the endpoint, so it must be a field read rather than a re-parse (and, in
// particular, must never be able to trigger a name lookup on a peer-supplied string).
func TestListenerAddrIsStableAndParsedOnce(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{}, func(*listenRequest) []byte {
		return (&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:4242"}).encode()
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer peer.drain()
	defer l.Close()

	first := l.Addr()
	if _, ok := first.(*net.TCPAddr); !ok {
		t.Fatalf("Addr() = %T, want *net.TCPAddr", first)
	}
	for range 4 {
		if l.Addr() != first {
			t.Fatal("Addr() returned a different value on a later call")
		}
	}

	peer.mustSend(frameAccept, 1, []byte("127.0.0.1:5555"))
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer c.Close()
	if c.LocalAddr() != first {
		t.Fatal("an accepted conn's LocalAddr is not the listener's bound address")
	}
	ra, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || ra.String() != "127.0.0.1:5555" {
		t.Fatalf("RemoteAddr() = %v (%T), want *net.TCPAddr 127.0.0.1:5555", c.RemoteAddr(), c.RemoteAddr())
	}
	if c.RemoteAddr() != c.RemoteAddr() {
		t.Fatal("RemoteAddr() re-parses on every call")
	}
}

// TestRemoteAddrFallsBackToASyntheticID: a box that supplies no peer address, or an
// unusable one, must not produce a plausible-looking wrong address.
func TestRemoteAddrFallsBackToASyntheticID(t *testing.T) {
	l, peer, err := fakeBoxListen(t, ListenOptions{}, okResponse)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer peer.drain()
	defer l.Close()

	peer.mustSend(frameAccept, 9, nil)
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer c.Close()
	if got := c.RemoteAddr().String(); got != "revln-conn-9" {
		t.Fatalf("RemoteAddr() = %q, want the synthetic \"revln-conn-9\"", got)
	}

	peer.mustSend(frameAccept, 10, []byte("not-an-address"))
	c2, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept #2: %v", err)
	}
	defer c2.Close()
	if got := c2.RemoteAddr().String(); got != "not-an-address" {
		t.Fatalf("RemoteAddr() = %q, want the box's string preserved verbatim", got)
	}
	if _, isTCP := c2.RemoteAddr().(*net.TCPAddr); isTCP {
		t.Fatal("an unparseable peer address must not be presented as a *net.TCPAddr")
	}
}
