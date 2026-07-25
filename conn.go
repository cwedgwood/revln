// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"cmp"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// conn is one virtual TCP connection on the consumer side. It reproduces a real
// net.Conn's observable behavior over the multiplexed carrier:
//
//   - Independent half-close: a peer FIN (remoteEOF) ends Read but NOT Write; a local
//     CloseWrite ends Write but NOT Read.
//   - Full Close: FIN (write half) + StopSending (read half). See Close.
//   - Abortive close/RST: ResetClose, or Close with unread inbound data, sends Reset;
//     thereafter Read/Write return ErrReset.
//   - Broken pipe: after the peer closes its read side (StopSending/Reset), Write
//     returns ErrBrokenPipe (EPIPE).
//   - Per-conn flow control: Write is bounded by the peer's advertised send window, and
//     Read replenishes it with WindowUpdate — so a slow reader on one conn cannot
//     head-of-line-block the others (the demux loop never blocks in feed).
//
// Outbound bytes go into a bounded queue drained by a dedicated sender goroutine, so
// Write never touches the wire directly.
type conn struct {
	l     *Listener
	id    uint32
	raddr net.Addr // box-side peer address (from the Accept frame), for RemoteAddr
	mu    sync.Mutex
	cnd   *sync.Cond

	// read side (peer -> us)
	buf         []byte
	remoteEOF   bool // peer sent Fin: Read drains buf then io.EOF
	rclosed     bool // local read side closed (Close): Read returns net.ErrClosed
	pendingCred int  // bytes Read but not yet granted back to the peer as WindowUpdate
	rDeadline   time.Time
	rTimer      *time.Timer

	// write side (us -> peer)
	obuf       []byte
	oinflight  int  // bytes taken from obuf and currently inside a carrier write
	wclosed    bool // local CloseWrite/Close: Write returns net.ErrClosed
	sendStop   bool // full Close: the sender must emit StopSending (read-half close) before Fin
	peerNoRead bool // peer sent StopSending: our Write returns ErrBrokenPipe, obuf is moot
	sendWindow int  // bytes the peer can currently accept (flow control); starts at maxConnBuf
	senderDone bool // the sender goroutine has exited
	delivered  bool // box sent frameAck: our outbound bytes + FIN reached the box-side peer
	wDeadline  time.Time
	wTimer     *time.Timer

	// lifecycle
	reset       bool  // Reset seen (peer RST, or our abortive close in flight): Read/Write -> ErrReset
	resetToEmit bool  // our sender must emit a Reset frame (abortive close), then exit
	aborted     bool  // session teardown: both directions fail with abortErr
	abortErr    error // why the session died; net.ErrClosed for a clean local teardown

	// Close bookkeeping. closeCalled/closeErr make repeated Close cheap and idempotent;
	// closeReturned lets a CONCURRENT second Close wait for the first to finalize its
	// result rather than racing a not-yet-set closeErr.
	closeCalled   bool
	closeReturned bool
	closeErr      error
}

func newConn(l *Listener, id uint32, raddr string) *conn {
	// The peer address is parsed ONCE, here, so RemoteAddr is a field read rather than a
	// re-parse on every call — and so an untrusted peer string can never provoke a name
	// lookup. A box that supplied nothing usable gets a synthetic, clearly-labelled
	// address instead.
	var addr net.Addr = peerAddr{network: l.network, address: "revln-conn-" + strconv.FormatUint(uint64(id), 10)}
	if raddr != "" {
		if a, err := parseBoundAddr(l.network, raddr); err == nil {
			addr = a
		} else {
			addr = peerAddr{network: l.network, address: raddr}
		}
	}
	c := &conn{l: l, id: id, raddr: addr, sendWindow: maxConnBuf}
	c.cnd = sync.NewCond(&c.mu)
	return c
}

// feed appends inbound bytes for this connID. It NEVER blocks: flow control grants at
// most maxConnBuf of credit, so a CONFORMING peer keeps c.buf within maxConnBuf. A peer
// that violates its window is caught by a hard cap of 2*maxConnBuf (one window of slack
// to absorb in-flight credit races) -> local reset, so a buggy or hostile box cannot
// make us allocate without limit.
func (c *conn) feed(b []byte) {
	if len(b) == 0 {
		return
	}
	c.mu.Lock()
	if c.remoteEOF || c.rclosed || c.aborted || c.reset {
		c.mu.Unlock() // closed/reset read side, or peer sending after its own FIN — drop
		return
	}
	if len(c.buf)+len(b) > maxConnBuf*2 {
		// Flow-control violation: the peer sent more than its window. Abort this conn
		// rather than grow memory unbounded.
		c.mu.Unlock()
		c.localReset()
		return
	}
	c.buf = append(c.buf, b...)
	c.cnd.Broadcast()
	c.mu.Unlock()
}

// remoteFin records the peer's write-half close (Fin): Read drains c.buf then io.EOF.
func (c *conn) remoteFin() {
	c.mu.Lock()
	c.remoteEOF = true
	if c.rTimer != nil { // read side won't block on the deadline again -> release the timer root
		c.rTimer.Stop()
		c.rTimer = nil
	}
	c.cnd.Broadcast()
	c.mu.Unlock()
	c.reap()
}

// remoteStopSending records the peer closing its READ half (StopSending): our writes can
// no longer be delivered, so pending/future Write returns ErrBrokenPipe and the outbound
// queue is dropped.
func (c *conn) remoteStopSending() {
	c.mu.Lock()
	c.peerNoRead = true
	c.obuf = nil
	if c.wTimer != nil {
		c.wTimer.Stop()
		c.wTimer = nil
	}
	c.cnd.Broadcast() // wake Write (-> ErrBrokenPipe) and the sender (drop obuf; Fin if wclosed)
	c.mu.Unlock()
	c.reap()
}

// remoteReset records the peer's abortive close (Reset/RST): the WRITE side dies now
// (drop obuf, Write -> ErrReset), but bytes the peer sent BEFORE the ordered Reset are
// still in c.buf and remain readable — real TCP hands back already-queued receive data
// and only then reports ECONNRESET. Read drains c.buf, then returns ErrReset.
func (c *conn) remoteReset() {
	c.mu.Lock()
	c.reset = true
	c.obuf = nil // our unsent data can't be delivered on a reset
	if c.rTimer != nil {
		c.rTimer.Stop()
		c.rTimer = nil
	}
	if c.wTimer != nil {
		c.wTimer.Stop()
		c.wTimer = nil
	}
	c.cnd.Broadcast()
	c.mu.Unlock()
	c.reap()
}

// localReset triggers an abortive close from our side (flow-control violation, a
// backlog conn dropped by Listener.Close): mark reset, drop buffers, and have the sender
// emit a Reset frame.
func (c *conn) localReset() {
	c.mu.Lock()
	if c.reset {
		c.mu.Unlock()
		return
	}
	c.reset = true
	c.resetToEmit = true
	c.buf = nil
	c.obuf = nil
	c.cnd.Broadcast()
	c.mu.Unlock()
	c.reap()
}

// windowUpdate grows our send window by credit bytes and wakes the sender. A conforming
// peer never grants beyond maxConnBuf; clamp the wire value FIRST (before the int
// conversion, so a malformed >MaxInt32 credit can't overflow to a negative window on
// 32-bit builds), then clamp the running total.
func (c *conn) windowUpdate(credit uint32) {
	if credit > maxConnBuf {
		credit = maxConnBuf
	}
	c.mu.Lock()
	c.sendWindow += int(credit)
	if c.sendWindow > maxConnBuf {
		c.sendWindow = maxConnBuf
	}
	c.cnd.Broadcast()
	c.mu.Unlock()
}

// markDelivered records the box's end-to-end delivery ACK for our write side and wakes
// any Close lingering for it. It also reaps: the ACK is the write-side-settled signal
// reap waits for, and it can arrive AFTER the sender already exited.
func (c *conn) markDelivered() {
	c.mu.Lock()
	c.delivered = true
	c.cnd.Broadcast()
	c.mu.Unlock()
	c.reap()
}

// reap removes the conn from the Listener once BOTH directions are finished: the read
// side is done AND the write side is SETTLED. "Settled" means the sender has exited AND
// the box gave an explicit write-terminal signal:
//   - delivered  (Ack: our write half + FIN reached the box-side peer), or
//   - peerNoRead (StopSending: the peer closed its read side — undeliverable), or
//   - reset      (Reset: the box-side socket RST or its CloseWrite failed), or
//   - aborted    (session teardown / carrier death).
//
// The box sends exactly ONE of Ack/StopSending/Reset for every Fin the consumer sends,
// so this never leaks AND never reaps early: keeping the conn registered until the box's
// terminal arrives means a delivery ACK is still routable even if the peer's FIN reached
// us first — which is what fixes the CloseWrite -> read-EOF -> Close spurious-timeout
// race.
//
// Exception for a PROMPT listener (CloseLinger < 0): its Close never waits for the ACK,
// so no one needs the box terminal to route — reap as soon as the sender exits. A late
// terminal after this reap is harmlessly dropped.
func (c *conn) reap() {
	c.mu.Lock()
	readDone := c.remoteEOF || c.rclosed || c.aborted || c.reset
	writeSettled := c.senderDone && (c.delivered || c.aborted || c.reset || c.peerNoRead || c.l.closeLinger < 0)
	done := readDone && writeSettled
	c.mu.Unlock()
	if done {
		c.l.connDone(c)
	}
}

// abort tears both directions down because the SESSION ended (carrier failure, TTL,
// protocol violation, or a locally-driven teardown once the listener drained). cause is
// what Read/Write report; nil means a clean local teardown (net.ErrClosed). It stops the
// deadline timers and drops the buffers so a torn-down conn is not retained until a
// far-future consumer deadline.
//
// The Stop calls are load-bearing, not belt-and-braces: Go 1.23 made an unreferenced
// time.Timer collectable without Stop, but a time.AfterFunc timer must still run its
// function, so the runtime keeps it — and everything its closure captures, i.e. this
// conn — alive until it fires. Idempotent.
func (c *conn) abort(cause error) {
	if cause == nil {
		cause = net.ErrClosed // a clean, locally-driven teardown
	}
	c.mu.Lock()
	if c.aborted {
		c.mu.Unlock()
		return
	}
	c.aborted = true
	c.abortErr = cause
	if c.rTimer != nil {
		c.rTimer.Stop()
		c.rTimer = nil
	}
	if c.wTimer != nil {
		c.wTimer.Stop()
		c.wTimer = nil
	}
	c.buf = nil
	c.obuf = nil
	c.cnd.Broadcast()
	c.mu.Unlock()
}

func (c *conn) rDeadlinePassed() bool {
	return !c.rDeadline.IsZero() && !time.Now().Before(c.rDeadline)
}

func (c *conn) wDeadlinePassed() bool {
	return !c.wDeadline.IsZero() && !time.Now().Before(c.wDeadline)
}

// localReadErrLocked returns the error for conditions on OUR OWN side of the read
// half — a local Close, or a session abort — or nil. It deliberately does NOT report
// peer conditions (FIN, reset): on a kernel socket those leave the descriptor perfectly
// valid, and only the next Read reports them. Caller holds c.mu.
func (c *conn) localReadErrLocked() error {
	switch {
	case c.rclosed:
		// Our own close is authoritative for OUR reads -> net.ErrClosed, even if the peer
		// also reset us.
		return net.ErrClosed
	case c.aborted:
		return c.abortErr
	default:
		return nil
	}
}

// localWriteErrLocked is the write-half mirror of localReadErrLocked: our own CloseWrite
// or Close, or a session abort — never a peer condition. Caller holds c.mu.
func (c *conn) localWriteErrLocked() error {
	switch {
	case c.wclosed:
		return net.ErrClosed
	case c.aborted:
		return c.abortErr
	default:
		return nil
	}
}

// Read implements net.Conn.
//
// Zero-length reads return (0, nil) immediately on an OPEN connection, without
// consulting peer state; only a locally closed connection returns an error. This is
// consistent across revln platforms. Unix TCP behaves the same; Windows TCP may block
// an empty Read, which is an intentional cross-platform consistency difference.
func (c *conn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(p) == 0 {
		err := c.localReadErrLocked()
		c.mu.Unlock()
		return 0, err
	}
	for {
		switch {
		case c.rclosed || c.aborted:
			err := c.localReadErrLocked()
			c.mu.Unlock()
			return 0, err
		case len(c.buf) > 0:
			// Deliver buffered bytes before any terminal — including bytes the peer sent
			// before an ordered Reset (real TCP hands back queued receive data first).
			n := copy(p, c.buf)
			c.buf = c.buf[n:]
			if len(c.buf) == 0 {
				c.buf = nil
			}
			// Account the freed receive-buffer space; the sender goroutine emits the
			// coalesced WindowUpdate (so Read itself never does carrier I/O and can't block
			// on a wedged carrier / miss its read deadline).
			c.pendingCred += n
			c.cnd.Broadcast() // wake the sender to flush credit
			c.mu.Unlock()
			return n, nil
		case c.reset:
			c.mu.Unlock()
			return 0, ErrReset // peer reset us, buffered data drained
		case c.remoteEOF:
			c.mu.Unlock()
			return 0, io.EOF
		case c.rDeadlinePassed():
			c.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		default:
			c.cnd.Wait()
		}
	}
}

// Write enqueues bytes into the bounded outbound queue for the sender goroutine. A peer
// FIN does NOT stop writes (half-close); a local CloseWrite/Close, a peer StopSending
// (-> ErrBrokenPipe), a reset (-> ErrReset), or a session teardown does. A write
// deadline bounds the enqueue and is non-fatal.
//
// The queue is capped at maxConnBuf INCLUDING the chunk currently inside a carrier
// write, so the outbound memory this connection can hold is exactly one window and not
// two: if the peer's window is closed and the queue fills, Write blocks — TCP-like
// backpressure.
func (c *conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.writeErrLocked(); err != nil { // authoritative even for a zero-length write
		return 0, err
	}
	written := 0
	for len(p) > 0 {
		for c.queuedLocked() >= maxConnBuf && c.writeErrLocked() == nil && !c.wDeadlinePassed() {
			c.cnd.Wait()
		}
		if err := c.writeErrLocked(); err != nil {
			return written, err
		}
		if c.wDeadlinePassed() {
			return written, os.ErrDeadlineExceeded
		}
		space := maxConnBuf - c.queuedLocked()
		take := min(len(p), space)
		c.obuf = append(c.obuf, p[:take]...)
		written += take
		p = p[take:]
		c.cnd.Broadcast() // wake the sender
	}
	return written, nil
}

// queuedLocked is the outbound bytes this connection is accountable for: queued plus
// handed to a carrier write that has not returned. Caller holds c.mu.
func (c *conn) queuedLocked() int { return len(c.obuf) + c.oinflight }

// writeErrLocked returns the terminal error for the write side, or nil if writes may
// still proceed. Order matters: a LOCAL close is authoritative for our own writes
// (net.ErrClosed) even if the peer also reset us; a session abort reports the SESSION
// cause (so a carrier failure is never misreported as a local close); only when WE have
// not closed do peer-side terminals surface — reset (ErrReset) then broken-pipe
// (ErrBrokenPipe). Caller holds c.mu.
func (c *conn) writeErrLocked() error {
	switch {
	case c.wclosed:
		return net.ErrClosed
	case c.aborted:
		return c.abortErr
	case c.reset:
		return ErrReset
	case c.peerNoRead:
		return ErrBrokenPipe
	default:
		return nil
	}
}

// sender is the SOLE per-connection frame emitter. It stays alive until BOTH directions
// are terminal, so control frames triggered after a CloseWrite (a later Close's
// StopSending, or a ResetClose's Reset) are still emitted. It emits, in one goroutine
// (so nothing else touches the shared carrier for this conn): Data (write side, within
// the peer's window), Fin (write-half close), StopSending (read-half close), Reset
// (abortive), and WindowUpdate (read-side credit). Because Read only accumulates credit
// and broadcasts, Read never does carrier I/O and so never blocks on a wedged carrier.
//
// Any carrier write error is SESSION-fatal — a partially written frame leaves the
// framing untrustworthy — and the real cause is preserved via Listener.fail so the
// application sees the transport error rather than a bogus local net.ErrClosed.
//
// Bounded edge (deliberate): a prompt/background flush (CloseLinger<0, or a Close whose
// linger already elapsed) may leave the sender parked at a closed peer window with unsent
// data, or blocked INSIDE a carrier write if the carrier is wedged (the box stopped
// reading). Neither can be force-woken to exit, so such a conn's sender persists until
// Listener.Close / session TTL — like TCP holding data at a zero window until its own
// timeout. Accepted, and TTL-bounded.
func (c *conn) sender() {
	defer func() {
		c.mu.Lock()
		c.senderDone = true
		c.mu.Unlock()
		c.reap()
	}()
	finEmitted := false
	stopEmitted := false
	for {
		c.mu.Lock()
		for {
			if c.aborted {
				c.mu.Unlock()
				return
			}
			if c.resetToEmit {
				c.resetToEmit = false
				c.obuf = nil
				c.mu.Unlock()
				if err := c.l.cw.writeFrame(frameReset, c.id, nil); err != nil {
					c.carrierFailed(err)
				}
				return // abortive close: nothing more to emit
			}
			if c.reset {
				c.mu.Unlock()
				return // peer already reset us — nothing to emit
			}
			// Read-half close (full Close): emit StopSending once. Independent of Fin, and
			// crucially can be triggered AFTER a CloseWrite already emitted Fin.
			if c.sendStop && !stopEmitted {
				stopEmitted = true
				c.mu.Unlock()
				if err := c.l.cw.writeFrame(frameStopSending, c.id, nil); err != nil {
					c.carrierFailed(err)
					return
				}
				break // relock and re-evaluate
			}
			if c.peerNoRead {
				c.obuf = nil // peer won't read -> nothing to deliver
			}
			// Write side: send queued data within the peer's flow-control window.
			if len(c.obuf) > 0 && c.sendWindow > 0 {
				n := min(len(c.obuf), c.sendWindow)
				chunk := c.obuf[:n:n]
				c.obuf = c.obuf[n:]
				if len(c.obuf) == 0 {
					c.obuf = nil
				}
				c.sendWindow -= n
				// Stay accountable for the chunk while it is inside the carrier write, so
				// Write cannot enqueue a second window behind it.
				c.oinflight += n
				c.cnd.Broadcast() // freed queue space -> wake a blocked Write
				c.mu.Unlock()
				_, err := c.l.cw.writeData(c.id, chunk)
				c.mu.Lock()
				c.oinflight -= n
				c.cnd.Broadcast()
				c.mu.Unlock()
				if err != nil {
					c.carrierFailed(err)
					return
				}
				break
			}
			// Write-half close: emit Fin once, after the queue is drained.
			if c.wclosed && len(c.obuf) == 0 && !finEmitted {
				finEmitted = true
				c.mu.Unlock()
				if err := c.l.cw.writeFrame(frameFin, c.id, nil); err != nil {
					c.carrierFailed(err)
					return
				}
				break
			}
			// Read-side flow control: replenish the peer's send window. Coalesce: grant
			// once we've freed >= half a window, or whenever the receive buffer drains empty
			// (so a stalled peer sender always gets its credit back and we never deadlock).
			if c.pendingCred > 0 && (c.pendingCred*2 >= maxConnBuf || len(c.buf) == 0) {
				credit := c.pendingCred
				c.pendingCred = 0
				c.mu.Unlock()
				if err := c.l.cw.writeWindowUpdate(c.id, uint32(credit)); err != nil {
					c.carrierFailed(err)
					return
				}
				break
			}
			// Exit only when the write side is fully signaled (Fin emitted, or never opened
			// for close) AND the read side is done AND any required StopSending has gone
			// out — otherwise stay alive to flush future WindowUpdates for the read side or
			// a late Close's control frame.
			if c.wclosed && finEmitted && len(c.obuf) == 0 &&
				(!c.sendStop || stopEmitted) &&
				(c.remoteEOF || c.rclosed) {
				c.mu.Unlock()
				return
			}
			// Nothing to do yet: wait for data (Write), window (WindowUpdate), a read to
			// credit, or a close/reset — all of which broadcast.
			c.cnd.Wait()
		}
	}
}

// carrierFailed reports a failed frame write as the SESSION cause, so every conn's
// Read/Write surfaces the real transport error instead of a misleading local
// net.ErrClosed.
func (c *conn) carrierFailed(err error) {
	c.l.fail(fmt.Errorf("%w: carrier write: %w", ErrSessionClosed, err))
}

// CloseWrite closes only the write direction (half-close, SHUT_WR): the sender flushes
// the queue, emits Fin, and further Write calls fail with net.ErrClosed; Read continues
// until the peer FINs.
func (c *conn) CloseWrite() error {
	c.mu.Lock()
	if !c.wclosed {
		c.wclosed = true
		if c.wTimer != nil {
			c.wTimer.Stop()
			c.wTimer = nil
		}
		c.cnd.Broadcast()
	}
	c.mu.Unlock()
	return nil
}

// ResetClose closes the connection abortively (like SetLinger(0)+Close on a TCP socket):
// it sends a Reset (RST), discards buffered data both ways, and returns immediately
// without waiting for delivery. The peer's next Read/Write observes ErrReset. Use it to
// signal an error/abort rather than a graceful shutdown. ResetClose after a graceful
// Close ESCALATES it: if a Close is still lingering for delivery, ResetClose forces the
// abort now (unblocking that Close) rather than being a no-op.
func (c *conn) ResetClose() error {
	c.mu.Lock()
	if c.closeCalled {
		if !c.reset && !c.aborted {
			c.abortiveLocked() // escalate a still-graceful/lingering Close to an abort
		}
		c.mu.Unlock()
		c.reap()
		return nil
	}
	c.closeCalled = true
	c.abortiveLocked()
	c.closeErr = nil
	c.closeReturned = true
	c.cnd.Broadcast() // release any concurrent Close waiting on the result
	c.mu.Unlock()
	c.reap()
	return nil
}

// abortiveLocked marks both directions closed and schedules a Reset frame. Caller holds
// c.mu.
func (c *conn) abortiveLocked() {
	c.rclosed = true
	c.wclosed = true
	if !c.reset {
		c.reset = true
		c.resetToEmit = true
	}
	c.buf = nil
	c.obuf = nil
	if c.rTimer != nil {
		c.rTimer.Stop()
		c.rTimer = nil
	}
	if c.wTimer != nil {
		c.wTimer.Stop()
		c.wTimer = nil
	}
	c.cnd.Broadcast() // wake the sender to emit Reset
}

// Close closes both directions (SHUT_WR + SHUT_RD), like net.Conn.Close.
//
// Graceful case: the sender flushes queued bytes and emits Fin, and a StopSending is
// sent so the box stops relaying inbound and fully closes its socket once its write half
// is done. Read/Write return net.ErrClosed thereafter. Close waits — BOUNDED by
// ListenOptions.CloseLinger — for the box to confirm delivery of our write side (Ack),
// which is what fixes the Write-then-Close data-loss race; it never blocks indefinitely,
// and returns ErrFlushTimeout if the bound elapses. CloseLinger < 0 restores prompt
// (no-wait) behavior.
//
// Abortive case: if there is UNREAD inbound data at Close time, TCP sends an RST rather
// than a clean FIN — so Close sends a Reset, discards buffers, and returns promptly (the
// peer sees ErrReset). Use ResetClose to force this unconditionally.
//
// Limitation: the graceful delivery confirmation is BOUNDED BEST-EFFORT, not the true
// guarantee a local TCP close gives. A real close() is non-blocking yet the kernel
// completes delivery in the BACKGROUND, surviving process exit; there is no equivalent
// background agent here, so if the ACK does not arrive within CloseLinger (a stalled
// box-side peer, or the carrier dying mid-flush) the bytes CAN still be lost and Close
// reports ErrFlushTimeout. The ACK means "handed to the box's kernel", not "the
// application read it".
func (c *conn) Close() error {
	c.mu.Lock()
	if c.closeCalled {
		// Idempotent. A SEQUENTIAL second Close (e.g. explicit Close + a defer) finds the
		// result already finalized and returns it cheaply; a CONCURRENT second Close waits
		// for the first to finish so it can't return a not-yet-set (nil) result and falsely
		// report delivery.
		for !c.closeReturned {
			c.cnd.Wait()
		}
		err := c.closeErr
		c.mu.Unlock()
		c.reap()
		return err
	}
	c.closeCalled = true

	// TCP sends an RST if you close() with unread receive data; a reset already in flight
	// is likewise abortive.
	if len(c.buf) > 0 || c.reset {
		c.abortiveLocked()
		c.closeErr = nil
		c.closeReturned = true
		c.cnd.Broadcast()
		c.mu.Unlock()
		c.reap()
		return nil
	}

	c.rclosed = true
	c.wclosed = true
	c.sendStop = true // the sender emits StopSending (read-half close) before Fin
	if c.rTimer != nil {
		c.rTimer.Stop()
		c.rTimer = nil
	}
	if c.wTimer != nil {
		c.wTimer.Stop()
		c.wTimer = nil
	}

	// cmp.Or keeps a NEGATIVE linger intact (it is non-zero): only an unset 0 becomes the
	// default. A negative value means prompt, no-wait close.
	linger := cmp.Or(c.l.closeLinger, DefaultCloseLinger)
	// Don't wait for an ACK the box will never send: if the peer already closed its read
	// side (peerNoRead), the box writer exited without acking — a graceful close is prompt
	// there, like TCP close after EPIPE.
	willWait := linger > 0 && !c.delivered && !c.aborted && !c.reset && !c.peerNoRead
	c.cnd.Broadcast() // wake the sender: flush the queue, emit StopSending + Fin

	timedOut := false
	if willWait {
		// Compute the deadline FIRST, then arm the timer to it, so the timer wakeup and the
		// loop's deadline check use the same instant (no missed-wakeup window). The conn
		// stays routable for the ACK because reap requires an explicit box write-terminal.
		deadline := time.Now().Add(linger)
		timer := time.AfterFunc(time.Until(deadline), func() { c.mu.Lock(); c.cnd.Broadcast(); c.mu.Unlock() })
		// peerNoRead may arrive mid-linger (box writer failed) -> wake and return promptly.
		for !c.delivered && !c.aborted && !c.reset && !c.peerNoRead && time.Now().Before(deadline) {
			c.cnd.Wait()
		}
		timer.Stop()
		timedOut = !c.delivered && !c.aborted && !c.reset && !c.peerNoRead
		if timedOut {
			// The bound elapsed with no ACK — likely a stalled box writer with our sender
			// parked at a closed window. Abort so the sender (and the box, via the Reset)
			// unblock and the conn/goroutines are actually reaped rather than lingering to
			// TTL. This makes "Close closes anyway" true.
			c.abortiveLocked()
		}
	}
	var err error
	if linger > 0 && !c.peerNoRead { // <0 prompt, or peerNoRead prompt -> nil
		switch {
		case c.delivered:
			err = nil
		case timedOut:
			err = ErrFlushTimeout // the bound elapsed before the box confirmed delivery
		case c.aborted:
			err = c.abortErr // the session died under us — report the real cause
		default:
			err = net.ErrClosed // a reset raced us
		}
	}
	c.closeErr = err
	c.closeReturned = true
	c.cnd.Broadcast() // release any concurrent second Close waiting on the result
	c.mu.Unlock()
	c.reap()
	return err
}

// LocalAddr reports the address the BOX bound on our behalf — the address a peer
// connects to in order to reach this conn.
func (c *conn) LocalAddr() net.Addr { return c.l.Addr() }

// RemoteAddr reports the box-side peer of this connection — the address that connected
// to the box's bound listener (e.g. a client's 127.0.0.1:<ephemeral-port>), propagated
// in the Accept frame and parsed once when the connection was created. Falls back to a
// synthetic id if the box did not supply one.
func (c *conn) RemoteAddr() net.Addr { return c.raddr }

// SetReadDeadline sets the deadline for future Read calls, per net.Conn.
//
// Like a kernel socket, it fails ONLY for conditions on this end: net.ErrClosed once
// this conn (or its read half) is closed, or the session cause once the session died.
// A PEER condition — a FIN or a reset — leaves the conn perfectly settable, exactly as a
// real descriptor stays valid; the next Read is what reports io.EOF or ErrReset.
func (c *conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.localReadErrLocked(); err != nil {
		return err
	}
	c.rDeadline = t
	if c.rTimer != nil {
		c.rTimer.Stop()
		c.rTimer = nil
	}
	// Arm a timer only when a Read could actually block. After a peer FIN or reset, Read
	// returns immediately, so a timer would only pin a reap-eligible conn (and everything
	// its closure captures) on the runtime timer heap until it fires.
	if !t.IsZero() && !c.remoteEOF && !c.reset {
		if d := time.Until(t); d <= 0 {
			c.cnd.Broadcast()
		} else {
			c.rTimer = time.AfterFunc(d, func() { c.mu.Lock(); c.cnd.Broadcast(); c.mu.Unlock() })
		}
	}
	return nil
}

// SetWriteDeadline bounds subsequent (and pending) enqueues in Write, per net.Conn.
// Because writes go through the outbound queue, a deadline never corrupts the shared
// carrier — an expired deadline just fails the Write with os.ErrDeadlineExceeded.
//
// Like SetReadDeadline, it fails ONLY for conditions on this end: net.ErrClosed once
// this conn (or its write half) is closed, or the session cause once the session died.
// A peer reset or a peer read-half close leaves the conn settable; the next Write is
// what reports ErrReset or ErrBrokenPipe.
func (c *conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.localWriteErrLocked(); err != nil {
		return err
	}
	c.wDeadline = t
	if c.wTimer != nil {
		c.wTimer.Stop()
		c.wTimer = nil
	}
	// Arm a timer only when a Write could actually block: after a peer StopSending or a
	// reset, Write fails immediately, so a timer would only pin a dead conn.
	if !t.IsZero() && !c.peerNoRead && !c.reset {
		if d := time.Until(t); d <= 0 {
			c.cnd.Broadcast()
		} else {
			c.wTimer = time.AfterFunc(d, func() { c.mu.Lock(); c.cnd.Broadcast(); c.mu.Unlock() })
		}
	}
	return nil
}

// SetDeadline sets both directions, per net.Conn. It applies both and returns the first
// error — net.ErrClosed if a direction is already closed locally, or the session cause
// if the session died.
func (c *conn) SetDeadline(t time.Time) error {
	rerr := c.SetReadDeadline(t)
	werr := c.SetWriteDeadline(t)
	if rerr != nil {
		return rerr
	}
	return werr
}
