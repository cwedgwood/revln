// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"cmp"
	"errors"
	"fmt"
	"sync"
)

// A demultiplexing read loop must NEVER write to the carrier it is reading. The carrier
// is a single bidirectional stream shared by both peers: if a read loop blocks inside a
// carrier write because the peer's receive path is full, it stops draining — and the
// peer, blocked in the mirror-image write, never drains either. That is a genuine
// deadlock over any carrier whose buffering is smaller than the frames in flight (an
// unbuffered net.Pipe reaches it immediately; a saturated TCP carrier reaches it under
// load).
//
// ctlWriter is the fix. Control frames a read loop decides to emit — a Reset refusing an
// inbound connection, ListenerClosed, CloseSession, SessionClosed — are handed to a
// bounded queue drained by one dedicated goroutine. Enqueue never blocks and never does
// I/O, so the read loop keeps draining unconditionally.
//
// Frame serialization is unchanged: the queue's goroutine writes through the SAME
// chanWriter as the per-connection senders, so the global "one frame at a time" property
// still holds and control frames stay ordered with respect to each other.
type ctlWriter struct {
	cw *chanWriter
	q  chan ctlFrame

	// fail reports the first terminal condition (a carrier write error, or a queue
	// overflow). It is called at most once, from the writer goroutine.
	fail func(error)

	mu       sync.Mutex
	shutdown bool // stop accepting work; a late write error is our own teardown
	failed   bool
	drained  bool  // the writer has stopped taking frames; nothing more may be queued
	cause    error // why the writer stopped taking frames, once something has; set once

	closeOnce sync.Once
	done      chan struct{}
	exited    chan struct{}
}

// ctlFrame is one queued control frame plus an optional completion callback, which runs
// on the writer goroutine AFTER the frame has been written (or failed). The callback is
// how an ordered "announce, then act" sequence — SessionClosed, then cancel the
// session — stays ordered without a read loop ever blocking on the carrier.
type ctlFrame struct {
	typ     byte
	connID  uint32
	payload []byte
	then    func(error)
}

// ctlQueueDepth bounds the queued control frames. It is deliberately generous: the only
// control frame a peer can provoke repeatedly is the Reset that refuses an inbound
// connection, and reaching this depth means the peer is flooding Accepts while not
// reading the carrier at all. That is a dead session, so overflow is terminal rather
// than blocking (which would reintroduce the deadlock) or silent (which would leak the
// refused connection on the peer).
const ctlQueueDepth = 1024

// ErrControlOverflow is the terminal cause when a peer provokes more queued control
// frames than the bounded queue holds while not draining the carrier — it is flooding
// refusable connections and refusing to read the answers. It always accompanies
// [ErrSessionClosed], and it is reported rather than blocking (which would deadlock the
// demultiplexer) or dropped (which would leak the refused connection on the peer).
var ErrControlOverflow = errors.New("revln: control write queue overflowed: peer is not reading the carrier")

// newCtlWriter starts the control writer. fail is invoked at most once with the first
// terminal cause; it must be safe to call from an arbitrary goroutine and must be
// idempotent-friendly (both sides route it to their session teardown).
func newCtlWriter(cw *chanWriter, fail func(error)) *ctlWriter {
	c := &ctlWriter{
		cw:     cw,
		q:      make(chan ctlFrame, ctlQueueDepth),
		fail:   fail,
		done:   make(chan struct{}),
		exited: make(chan struct{}),
	}
	go c.run()
	return c
}

func (c *ctlWriter) run() {
	defer close(c.exited)
	for {
		select {
		case f := <-c.q:
			err := c.cw.writeFrame(f.typ, f.connID, f.payload)
			if f.then != nil {
				f.then(err)
			}
			if err != nil {
				// Record the cause before anything else learns the writer has stopped, so
				// the session's first recorded failure is this one, and a frame refused
				// from now on is told why.
				c.mu.Lock()
				if c.cause == nil { // an earlier overflow stays the cause
					c.cause = err
				}
				cause := c.cause
				c.mu.Unlock()
				c.report(sessionCarrierWriteError(err))
				c.failPending(cause)
				return
			}
		case <-c.done:
			c.failPending(errSessionShuttingDown)
			return
		}
	}
}

// failPending completes callbacks for frames the writer will never reach. Callers use
// these callbacks for ordered lifecycle actions; silently abandoning one can strand a
// shutdown waiter forever. It first closes the queue to new frames, under the lock that
// sendThen enqueues under, so no frame can arrive after the drain and be left behind.
func (c *ctlWriter) failPending(err error) {
	c.mu.Lock()
	c.drained = true
	c.mu.Unlock()
	for {
		select {
		case f := <-c.q:
			if f.then != nil {
				f.then(err)
			}
		default:
			return
		}
	}
}

// send queues one control frame. It NEVER blocks and NEVER writes to the carrier, so it
// is safe to call from a demultiplexing read loop. A full queue is terminal.
func (c *ctlWriter) send(typ byte, connID uint32, payload []byte) {
	c.sendThen(typ, connID, payload, nil)
}

// sendThen is send with a completion callback run on the writer goroutine once the frame
// has been written (err == nil) or has failed. If the frame cannot be queued at all the
// callback still runs, with the overflow error, so a caller's follow-up action is never
// silently skipped.
func (c *ctlWriter) sendThen(typ byte, connID uint32, payload []byte, then func(error)) {
	c.mu.Lock()
	if c.shutdown || c.drained {
		refused := cmp.Or(c.cause, errSessionShuttingDown)
		c.mu.Unlock()
		if then != nil {
			then(refused)
		}
		return
	}
	select {
	case c.q <- ctlFrame{typ: typ, connID: connID, payload: payload, then: then}:
		c.mu.Unlock()
	default:
		c.mu.Unlock()
		if then != nil {
			then(ErrControlOverflow)
		}
		c.report(sessionOverflowError())
	}
}

// report delivers the first terminal cause exactly once, and never after shutdown (where
// a failing write is our own teardown closing the carrier, not a session failure).
func (c *ctlWriter) report(err error) {
	c.mu.Lock()
	if c.failed || c.shutdown {
		c.mu.Unlock()
		return
	}
	c.failed = true
	c.shutdown = true
	if c.cause == nil {
		c.cause = err // so a frame refused from now on is told why
	}
	c.mu.Unlock()
	c.fail(err)
}

// stop shuts the writer down. It does not wait for queued frames: teardown must not
// depend on a peer that may have stopped reading. Idempotent, and safe to call from the
// teardown path that also closes (or deadline-expires) the carrier — the writer
// goroutine is unblocked by that, which is why a carrier with functional deadlines is a
// hard requirement.
func (c *ctlWriter) stop() {
	c.mu.Lock()
	c.shutdown = true
	c.mu.Unlock()
	c.closeOnce.Do(func() { close(c.done) })
}

// wait blocks until the writer goroutine has exited. Only teardown paths that have
// already unblocked the carrier (closed it, or expired its write deadline) may call it.
func (c *ctlWriter) wait() { <-c.exited }

var errSessionShuttingDown = errors.New("revln: session is shutting down")

func sessionCarrierWriteError(err error) error {
	return fmt.Errorf("%w: carrier write: %w", ErrSessionClosed, err)
}

func sessionOverflowError() error {
	return fmt.Errorf("%w: %w", ErrSessionClosed, ErrControlOverflow)
}
