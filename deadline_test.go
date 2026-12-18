// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// deadlineForms are the ways a carrier may report an expired deadline: the standard
// os.ErrDeadlineExceeded (nil here), and the two that github.com/coder/websocket's
// NetConn produces instead, for an I/O call blocked when the deadline fires and for one
// started after it.
var deadlineForms = []struct {
	name    string
	expired error
}{
	{"standard", nil},
	{"context canceled", errors.New("failed to get reader: context canceled")},
	{"context deadline exceeded", context.DeadlineExceeded},
}

// deadlineCarrier passes everything through, except that an expired deadline is reported
// as expired (when set) rather than os.ErrDeadlineExceeded. It counts expiries, so a test
// can prove that the path it means to exercise ran, and signals the first time the
// deadline is cleared, which Serve does once its handshake is complete.
type deadlineCarrier struct {
	net.Conn
	expired                   error
	readExpired, writeExpired atomic.Int32
	handshakeDone             chan struct{}
	handshakeOnce             sync.Once
}

func newDeadlineCarrier(c net.Conn, expired error) *deadlineCarrier {
	return &deadlineCarrier{Conn: c, expired: expired, handshakeDone: make(chan struct{})}
}

func (c *deadlineCarrier) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		c.readExpired.Add(1)
		err = cmpOr(c.expired, err)
	}
	return n, err
}

func (c *deadlineCarrier) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		c.writeExpired.Add(1)
		err = cmpOr(c.expired, err)
	}
	return n, err
}

func (c *deadlineCarrier) SetDeadline(t time.Time) error {
	err := c.Conn.SetDeadline(t)
	if t.IsZero() {
		c.handshakeOnce.Do(func() { close(c.handshakeDone) })
	}
	return err
}

func cmpOr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// keepOpen is a consumer carrier whose Close does nothing, so the box never sees the
// consumer hang up: its read loop can only end through Serve's own deadline.
type keepOpen struct{ net.Conn }

func (keepOpen) Close() error { return nil }

// TestServeCleanCloseWhateverTheDeadlineError: Serve stops its own read loop at teardown
// by expiring the carrier's read deadline. That stop must be recognised as its own
// whatever error the carrier reports, or every clean session over such a carrier would
// be reported as a failure.
func TestServeCleanCloseWhateverTheDeadlineError(t *testing.T) {
	for _, form := range deadlineForms {
		t.Run(form.name, func(t *testing.T) {
			consumer, boxEnd := tcpCarrier(t)
			t.Cleanup(func() { consumer.Close() })
			box := newDeadlineCarrier(boxEnd, form.expired)
			srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
			served := make(chan error, 1)
			go func() { served <- srv.Serve(t.Context(), box); boxEnd.Close() }()

			l, err := Listen(t.Context(), keepOpen{consumer}, "tcp", "127.0.0.1:0", ListenOptions{CloseLinger: -1})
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
				t.Fatalf("Serve after a clean close = %v, want nil", err)
			}
			if box.readExpired.Load() == 0 {
				t.Fatal("Serve's read loop did not end through its own deadline")
			}
		})
	}
}

// TestServeAbruptEndWhateverTheDeadlineError: recognising our own stop must not hide a
// carrier that ends, or is interfered with, while the session is still live.
func TestServeAbruptEndWhateverTheDeadlineError(t *testing.T) {
	for _, form := range deadlineForms {
		t.Run(form.name, func(t *testing.T) {
			t.Run("consumer vanishes", func(t *testing.T) {
				consumer, boxEnd := tcpCarrier(t)
				srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
				served := make(chan error, 1)
				go func() { served <- srv.Serve(t.Context(), newDeadlineCarrier(boxEnd, form.expired)); boxEnd.Close() }()
				if _, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{CloseLinger: -1}); err != nil {
					t.Fatalf("Listen: %v", err)
				}
				consumer.Close() // no CloseSession: the listener is still bound
				if err := serveResultWithin(t, served, 5*time.Second); !errors.Is(err, ErrSessionClosed) {
					t.Fatalf("Serve after the consumer vanished = %v, want ErrSessionClosed", err)
				}
			})
			t.Run("external deadline while live", func(t *testing.T) {
				consumer, boxEnd := tcpCarrier(t)
				defer consumer.Close()
				box := newDeadlineCarrier(boxEnd, form.expired)
				srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
				served := make(chan error, 1)
				go func() { served <- srv.Serve(t.Context(), box); boxEnd.Close() }()
				l, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{CloseLinger: -1})
				if err != nil {
					t.Fatalf("Listen: %v", err)
				}
				defer l.Close()
				<-box.handshakeDone                                        // otherwise Serve may yet clear the deadline set below
				if err := boxEnd.SetReadDeadline(time.Now()); err != nil { // not Serve's doing
					t.Fatal(err)
				}
				if err := serveResultWithin(t, served, 5*time.Second); err == nil {
					t.Fatal("Serve returned nil after an external deadline ended a live session")
				}
			})
		})
	}
}

// holdReadsAfter passes the first n bytes read through, then holds every further read
// until Serve expires the read deadline at teardown. A peer's hang-up therefore cannot
// reach Serve's read loop before that teardown has begun.
type holdReadsAfter struct {
	net.Conn
	n        int
	released chan struct{}
	once     sync.Once
}

func (c *holdReadsAfter) Read(p []byte) (int, error) {
	if c.n <= 0 {
		<-c.released
		return c.Conn.Read(p)
	}
	k, err := c.Conn.Read(p[:min(len(p), c.n)])
	c.n -= k
	return k, err
}

func (c *holdReadsAfter) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		c.once.Do(func() { close(c.released) })
	}
	return c.Conn.SetReadDeadline(t)
}

// TestServeListenerClosedFailureIsAnError: a consumer that asks the box to stop accepting
// and then hangs up, without the close-session exchange, has not ended the session
// cleanly. Here the box's failed attempt to announce the listener close is what starts
// the teardown, before its read loop has seen the hang-up.
func TestServeListenerClosedFailureIsAnError(t *testing.T) {
	consumerEnd, boxEnd := net.Pipe()
	peer := newRawPeer(t, consumerEnd)
	rq := &listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"}
	box := &holdReadsAfter{
		Conn:     boxEnd,
		n:        preambleLen + frameHdrLen + len(rq.encode()) + frameHdrLen, // through CloseListener
		released: make(chan struct{}),
	}
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(t.Context(), box); boxEnd.Close() }()
	if err := writePreamble(consumerEnd); err != nil {
		t.Fatal(err)
	}
	if err := readPreamble(peer.br); err != nil {
		t.Fatal(err)
	}
	peer.mustSend(frameListenRequest, controlConnID, rq.encode())
	if typ, _, _, err := peer.recv(); err != nil || typ != frameListenResponse {
		t.Fatalf("listen response: type %#x, %v", typ, err)
	}
	peer.mustSend(frameCloseListener, controlConnID, nil)
	consumerEnd.Close() // before reading ListenerClosed: its write fails on the pipe
	if err := serveResultWithin(t, served, 5*time.Second); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Serve after CloseListener and a hang-up = %v, want ErrSessionClosed", err)
	}
}

// TestServeTTLWithWedgedCarrierReportsTTL: when the TTL ends a session whose carrier has
// stopped draining, a relay goroutine blocked writing to the carrier is released by
// Serve's own write deadline. That failure is the teardown's doing; the session ended
// because the TTL expired, and Serve must say so whatever error the carrier reports.
func TestServeTTLWithWedgedCarrierReportsTTL(t *testing.T) {
	for _, form := range deadlineForms {
		t.Run(form.name, func(t *testing.T) {
			consumerEnd, boxEnd := net.Pipe() // unbuffered: an unread frame blocks its writer
			defer consumerEnd.Close()
			peer := newRawPeer(t, consumerEnd)
			box := newDeadlineCarrier(boxEnd, form.expired)
			srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: 500 * time.Millisecond}
			served := make(chan error, 1)
			go func() { served <- srv.Serve(t.Context(), box); boxEnd.Close() }()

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
			if box.writeExpired.Load() == 0 {
				t.Fatal("no carrier write was released by Serve's deadline")
			}
		})
	}
}

// failingWriter fails every write, as a carrier does once the peer has gone.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// TestControlCallbackAlwaysRuns: a queued frame's callback is how the session learns that
// SessionClosed went out, and Serve waits for it. It must run exactly once even when the
// frame is queued just as the writer stops taking frames, on shutdown or on a failed
// write, or that wait would never end.
func TestControlCallbackAlwaysRuns(t *testing.T) {
	for _, tc := range []struct {
		name string
		w    io.Writer
		race func(c *ctlWriter)
	}{
		{"stop", io.Discard, func(c *ctlWriter) { c.stop() }},
		{"write failure", failingWriter{}, func(c *ctlWriter) { c.send(frameReset, 1, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 2000 {
				c := newCtlWriter(newChanWriter(tc.w), func(error) {})
				var calls atomic.Int32
				ran := make(chan struct{})
				go tc.race(c)
				c.sendThen(frameSessionClosed, controlConnID, nil, func(error) {
					if calls.Add(1) == 1 {
						close(ran)
					}
				})
				select {
				case <-ran:
				case <-time.After(5 * time.Second):
					t.Fatal("a queued control frame's callback never ran")
				}
				c.stop()
				c.wait()
				if n := calls.Load(); n != 1 {
					t.Fatalf("callback ran %d times, want once", n)
				}
			}
		})
	}
}

// eofAfter passes the first n bytes read through and then reports EOF, as a carrier does
// once the peer has shut down its sending side. Writes pass through untouched.
type eofAfter struct {
	net.Conn
	n int
}

func (c *eofAfter) Read(p []byte) (int, error) {
	if c.n <= 0 {
		return 0, io.EOF
	}
	k, err := c.Conn.Read(p[:min(len(p), c.n)])
	c.n -= k
	return k, err
}

// TestServeDoesNotWaitForAnUnreadSessionClosed: a consumer that sends CloseSession, then
// shuts down its sending side and stops reading, leaves the box's acknowledgement
// unwritable. Serve must not wait for that write indefinitely: with no TTL and a live
// context, nothing else would end the session.
func TestServeDoesNotWaitForAnUnreadSessionClosed(t *testing.T) {
	consumerEnd, boxEnd := net.Pipe() // unbuffered: an unread frame blocks its writer
	defer consumerEnd.Close()
	peer := newRawPeer(t, consumerEnd)
	rq := &listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"}
	box := &eofAfter{Conn: boxEnd, n: preambleLen + frameHdrLen + len(rq.encode()) + frameHdrLen} // through CloseSession
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: -1}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(t.Context(), box); boxEnd.Close() }()
	if err := writePreamble(consumerEnd); err != nil {
		t.Fatal(err)
	}
	if err := readPreamble(peer.br); err != nil {
		t.Fatal(err)
	}
	peer.mustSend(frameListenRequest, controlConnID, rq.encode())
	if typ, _, _, err := peer.recv(); err != nil || typ != frameListenResponse {
		t.Fatalf("listen response: type %#x, %v", typ, err)
	}
	peer.mustSend(frameCloseSession, controlConnID, nil) // and then never read again
	err := serveResultWithin(t, served, 5*time.Second)
	if !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Serve = %v, want ErrSessionClosed: the consumer never took SessionClosed", err)
	}
}

// TestControlWriterReportsTheWriteFailure: once a control write fails, the session's
// recorded cause is that failure, and a frame refused afterwards is told the same cause
// rather than a generic shutdown.
func TestControlWriterReportsTheWriteFailure(t *testing.T) {
	failed := make(chan error, 1)
	c := newCtlWriter(newChanWriter(failingWriter{}), func(err error) { failed <- err })
	c.send(frameReset, 1, nil)
	c.wait()
	if err := <-failed; !errors.Is(err, io.ErrClosedPipe) || !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("reported cause = %v, want the carrier write failure", err)
	}
	refused := make(chan error, 1)
	c.sendThen(frameSessionClosed, controlConnID, nil, func(err error) { refused <- err })
	if err := <-refused; !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("refused frame told %v, want the carrier write failure", err)
	}
	c.stop()
}

// blockingWriter holds every write until released, as a carrier does when the peer has
// stopped reading.
type blockingWriter struct{ release chan struct{} }

func (w blockingWriter) Write(p []byte) (int, error) {
	<-w.release
	return 0, io.ErrClosedPipe
}

// TestControlOverflowIsTheCause: once the control queue overflows, a frame refused
// afterwards is told the overflow, not a generic shutdown, so a SessionClosed refused in
// that window cannot record a vaguer cause first.
func TestControlOverflowIsTheCause(t *testing.T) {
	w := blockingWriter{release: make(chan struct{})}
	failed := make(chan error, 1)
	c := newCtlWriter(newChanWriter(w), func(err error) { failed <- err })
	for range ctlQueueDepth + 2 { // one in the blocked write, a full queue, one too many
		c.send(frameReset, 1, nil)
	}
	if err := <-failed; !errors.Is(err, ErrControlOverflow) {
		t.Fatalf("reported cause = %v, want ErrControlOverflow", err)
	}
	refused := make(chan error, 1)
	c.sendThen(frameSessionClosed, controlConnID, nil, func(err error) { refused <- err })
	if err := <-refused; !errors.Is(err, ErrControlOverflow) {
		t.Fatalf("refused frame told %v, want ErrControlOverflow", err)
	}
	// The write that was blocked during the overflow now fails. The overflow remains the
	// cause, for the frames it drains and for any refused afterwards.
	close(w.release)
	c.wait()
	c.sendThen(frameSessionClosed, controlConnID, nil, func(err error) { refused <- err })
	if err := <-refused; !errors.Is(err, ErrControlOverflow) {
		t.Fatalf("frame refused after the blocked write failed told %v, want ErrControlOverflow", err)
	}
	c.stop()
}

// releaseAfter blocks its first write until released, then fails it; later writes fail
// at once.
type releaseAfter struct{ release chan struct{} }

func (w releaseAfter) Write([]byte) (int, error) {
	<-w.release
	return 0, io.ErrClosedPipe
}

// TestControlFailureCauseIsConsistent: a write failure and a queue overflow can race to
// end the session. Whichever is reported, every frame that was not itself written must
// be told the same failure: the one that overflowed, those drained, and those refused
// afterwards. Only the frame whose write failed is told its own write error.
func TestControlFailureCauseIsConsistent(t *testing.T) {
	for range 500 {
		w := releaseAfter{release: make(chan struct{})}
		failed := make(chan error, 1)
		c := newCtlWriter(newChanWriter(w), func(err error) { failed <- err })
		var mu sync.Mutex
		var told []error
		record := func(err error) { mu.Lock(); told = append(told, err); mu.Unlock() }
		flooded := make(chan struct{})
		go func() {
			defer close(flooded)
			for range ctlQueueDepth + 2 {
				c.sendThen(frameReset, 1, nil, record)
			}
		}()
		go close(w.release) // the blocked write fails at some point during the flood
		reported := <-failed
		<-flooded
		c.wait()
		c.sendThen(frameSessionClosed, controlConnID, nil, record)
		overflow := errors.Is(reported, ErrControlOverflow)
		mu.Lock()
		ownWrite := 0
		for _, err := range told {
			switch {
			case !overflow && errors.Is(err, ErrControlOverflow):
				t.Fatalf("session told %v, but a frame told %v", reported, err)
			case overflow && !errors.Is(err, ErrControlOverflow):
				ownWrite++ // only the frame whose own write failed may differ
				if ownWrite > 1 || !errors.Is(err, io.ErrClosedPipe) {
					t.Fatalf("session told %v, but a frame told %v", reported, err)
				}
			}
		}
		mu.Unlock()
		c.stop()
	}
}
