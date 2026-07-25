// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// boxConn is one accepted connection on the box: the real socket plus the per-direction
// state to relay it faithfully to and from the consumer. It mirrors the consumer-side
// conn: the two directions close independently, flow control is per-conn (so one
// slow/stalled conn does not head-of-line-block the others), and the TCP lifecycle is
// reproduced:
//
//   - consumer Fin         -> drain buf to the socket, CloseWrite it, then Ack.
//   - consumer StopSending -> stop pumping socket->consumer (CloseRead the socket).
//   - consumer Reset       -> RST the socket (SetLinger 0 + Close).
//   - peer FIN (pump read EOF)              -> Fin to the consumer.
//   - peer RST / read error                 -> Reset to the consumer.
//   - socket Write error (peer closed read) -> StopSending to the consumer (EPIPE).
//   - WindowUpdate <-> credit both ways bound in-flight bytes without blocking the demux.
//
// The socket is fully closed only once BOTH the pump and the writer have finished (or on
// abrupt teardown / reset).
type boxConn struct {
	id    uint32
	c     net.Conn
	cw    *chanWriter     // shared carrier to the consumer
	ctl   *ctlWriter      // control frames that may be raised from the read loop
	fatal func(err error) // tear the whole session down on a shared-carrier write failure
	mu    sync.Mutex
	cnd   *sync.Cond

	// receive side (consumer -> box -> socket)
	buf         []byte
	inflight    int    // bytes taken from buf and currently inside a socket write
	chunk       []byte // fixed staging buffer for the in-flight bytes
	recvFin     bool   // consumer sent Fin: drain buf, then CloseWrite the socket + Ack
	recvStop    bool   // consumer sent StopSending: stop the pump (CloseRead the socket)
	writerDead  bool   // the writer exited on a socket write error: drop further inbound
	pendingCred int    // bytes written to the socket, to credit back to the consumer
	reset       bool   // consumer Reset or local abort: RST the socket, stop everything
	closed      bool   // abrupt teardown: stop now

	// send side (socket -> box -> consumer)
	sendWindow int // the consumer's advertised receive window; starts at maxConnBuf
}

// boxWriteChunk bounds how many bytes leave the accounted receive buffer for a single
// socket write. It matters for MEMORY, not throughput: while a write is blocked (a peer
// that has stopped reading), those bytes are still retained, so they must stay inside
// the per-connection cap rather than making room for another full window behind them.
const boxWriteChunk = 64 << 10

func newBoxConn(id uint32, c net.Conn, cw *chanWriter, ctl *ctlWriter, fatal func(error)) *boxConn {
	b := &boxConn{id: id, c: c, cw: cw, ctl: ctl, fatal: fatal, sendWindow: maxConnBuf}
	b.cnd = sync.NewCond(&b.mu)
	return b
}

// carrierFailed reports a failed frame write: the shared carrier is untrustworthy, so
// the whole session must end and the real cause must be preserved.
func (b *boxConn) carrierFailed(err error) {
	b.fatal(fmt.Errorf("revln: carrier write on conn %d: %w", b.id, err))
}

// put queues inbound (consumer->box) bytes for the writer. It NEVER blocks: flow control
// grants at most maxConnBuf, so a CONFORMING consumer keeps the retained bytes within
// maxConnBuf; a violation is caught by a hard cap of 2*maxConnBuf (one window of slack
// for in-flight credit races) -> abort, rather than growing memory without bound.
//
// The cap counts EVERY byte this connection is still holding: the queue plus whatever
// the writer has taken out of it for a socket write that has not returned. Counting only
// the queue would let a blocked socket write hide up to a chunk of retained data and
// admit that much again.
func (b *boxConn) put(p []byte) {
	if len(p) == 0 {
		return
	}
	b.mu.Lock()
	if b.closed || b.recvFin || b.reset || b.writerDead {
		b.mu.Unlock() // closed / already FIN'd / reset / no writer to drain -> drop
		return
	}
	if b.retainedLocked()+len(p) > maxConnBuf*2 {
		b.mu.Unlock()
		b.abort() // flow-control violation -> abort rather than allocate without bound
		return
	}
	b.buf = append(b.buf, p...)
	b.cnd.Broadcast()
	b.mu.Unlock()
}

// retainedLocked is the inbound bytes this connection is accountable for: queued plus
// handed to a socket write that has not returned. Caller holds b.mu.
func (b *boxConn) retainedLocked() int { return len(b.buf) + b.inflight }

// writer drains queued (consumer->box) bytes to the socket in order, crediting the
// consumer's send window back as it goes, one goroutine per connection. On a consumer
// Fin it flushes then CloseWrites the socket and Acks delivery; on a socket write error
// it tells the consumer its write side is broken (StopSending). Abrupt close/reset stops
// immediately.
//
// Bytes are moved out of the queue in bounded chunks and stay ACCOUNTED while the socket
// write is in progress, so the connection's retained memory is capped even when the
// box-side peer stops reading mid-write.
func (b *boxConn) writer() {
	for {
		b.mu.Lock()
		for len(b.buf) == 0 && !b.closed && !b.recvFin && !b.reset {
			b.cnd.Wait()
		}
		if b.closed || b.reset {
			b.mu.Unlock()
			return // socket fully closed by the final exit / reset path
		}
		if len(b.buf) > 0 {
			if b.chunk == nil {
				b.chunk = make([]byte, boxWriteChunk)
			}
			n := copy(b.chunk, b.buf)
			b.buf = b.buf[n:]
			if len(b.buf) == 0 {
				b.buf = nil
			}
			b.inflight = n // still ours until the socket write returns
			chunk := b.chunk[:n]
			b.mu.Unlock()
			written, err := b.c.Write(chunk)
			b.mu.Lock()
			b.inflight = 0
			b.cnd.Broadcast()
			b.mu.Unlock()
			// Credit back exactly what reached the socket. A short write always comes with
			// an error (io.Writer's contract), and the connection is about to die anyway,
			// but crediting the accepted prefix keeps the window arithmetic honest.
			if written > 0 {
				b.creditBack(written)
			}
			if err != nil {
				b.onDialWriteErr() // peer won't read -> StopSending to the consumer
				return
			}
			continue
		}
		// buf drained and recvFin: half-close the socket's write side, then Ack.
		b.mu.Unlock()
		// Only claim delivery (Ack) if the FIN actually went out — a failed or absent
		// CloseWrite means the socket is broken (peer RST), so the bytes are NOT reliably
		// delivered. In that case send a Reset instead: the consumer must receive SOME
		// write-terminal signal for every Fin it sends (Ack, StopSending, or Reset) so it
		// can settle/reap the conn rather than lingering for an Ack that never comes.
		ackable := true
		if cw, ok := b.c.(interface{ CloseWrite() error }); ok {
			if err := cw.CloseWrite(); err != nil {
				ackable = false // CloseWrite failed -> peer RST; bytes not reliably delivered
			}
		} else {
			// The accepted conn has no CloseWrite (not a TCP-like conn): we cannot
			// half-close it, so we cannot honestly claim end-to-end delivery. Do NOT Ack —
			// send a Reset instead. Server documents that a listen policy must yield
			// TCP-capable conns; this is the safe fallback if one does not.
			ackable = false
		}
		var termErr error
		if ackable {
			// End-to-end delivery ACK: every buffered byte was Write()n to the socket and
			// the write half is FIN'd, so the box's kernel owns delivery to the peer and
			// completes it regardless of what the consumer does next. This is what closes
			// the Write-then-Close data-loss race.
			termErr = b.cw.writeFrame(frameAck, b.id, nil)
		} else {
			termErr = b.cw.writeFrame(frameReset, b.id, nil) // CloseWrite failed -> not delivered
		}
		if termErr != nil {
			b.carrierFailed(termErr)
		}
		return
	}
}

// pump copies the socket's output to the consumer as Data frames, honoring the
// consumer's flow-control window so a slow consumer reader backpressures THIS conn (via
// the socket's receive buffer) instead of blocking the shared carrier. On the peer's
// write-half EOF it sends Fin; on a read error (RST) it sends Reset. On the graceful EOF
// path it does NOT close the socket — the writer may still be delivering; the socket is
// fully closed only when both pump and writer finish. On the RST path it DOES tear the
// conn down so the writer, which can no longer deliver anything, is released at once.
func (b *boxConn) pump() {
	buf := make([]byte, 32*1024)
	for {
		b.mu.Lock()
		for b.sendWindow == 0 && !b.closed && !b.reset && !b.recvStop {
			b.cnd.Wait()
		}
		if b.closed || b.reset || b.recvStop {
			b.mu.Unlock()
			return // consumer won't read (StopSending) or we're torn down -> stop pumping
		}
		window := b.sendWindow
		b.mu.Unlock()

		n, err := b.c.Read(buf[:min(len(buf), window)])
		if n > 0 {
			b.mu.Lock()
			b.sendWindow -= n
			b.mu.Unlock()
			if _, werr := b.cw.writeData(b.id, buf[:n]); werr != nil {
				b.carrierFailed(werr)
				return
			}
		}
		if err != nil {
			b.mu.Lock()
			stopped := b.closed || b.reset || b.recvStop
			b.mu.Unlock()
			if stopped {
				return // our own teardown/CloseRead unblocked the Read — no frame
			}
			if err == io.EOF {
				if e := b.cw.writeFrame(frameFin, b.id, nil); e != nil {
					b.carrierFailed(e)
				}
			} else {
				// A non-EOF read error is the peer resetting (or a socket error): propagate
				// it as a reset so the consumer's Read returns ErrReset. Also tear THIS
				// conn's write half down locally: the peer socket is gone, so any queued
				// consumer->box bytes are undeliverable (like a TCP RST flushing both
				// queues). Mark reset + drop buf + closeConn so a writer parked in
				// cnd.Wait() exits NOW. Without this it would never be woken — once the
				// consumer is also reset it (correctly) emits no return frame, so nothing
				// else sets recvFin/reset — and its goroutine + socket + map entry would
				// leak until the session TTL.
				b.mu.Lock()
				b.reset = true
				b.buf = nil
				b.mu.Unlock()
				b.closeConn() // sets b.closed + broadcasts -> releases the parked writer
				if e := b.cw.writeFrame(frameReset, b.id, nil); e != nil {
					b.carrierFailed(e)
				}
			}
			return
		}
	}
}

// creditBack advertises freed receive-buffer space to the consumer as a WindowUpdate,
// coalesced: grant once we've drained >= half a window, or whenever buf empties (so a
// stalled consumer sender always gets its credit back and we never deadlock).
func (b *boxConn) creditBack(n int) {
	b.mu.Lock()
	b.pendingCred += n
	credit := 0
	if b.pendingCred*2 >= maxConnBuf || len(b.buf) == 0 {
		credit = b.pendingCred
		b.pendingCred = 0
	}
	b.mu.Unlock()
	if credit > 0 {
		if err := b.cw.writeWindowUpdate(b.id, uint32(credit)); err != nil {
			b.carrierFailed(err)
		}
	}
}

// onDialWriteErr handles a failed Write to the socket: the peer closed its read side, so
// the consumer's writes can no longer be delivered. Tell the consumer with StopSending
// (its Write -> ErrBrokenPipe). The buffer is dropped; the pump/reset path handles a full
// RST separately.
func (b *boxConn) onDialWriteErr() {
	b.mu.Lock()
	b.buf = nil
	b.writerDead = true // the writer is exiting -> put must drop further inbound
	quiet := b.closed || b.reset
	b.mu.Unlock()
	if quiet {
		return
	}
	if err := b.cw.writeFrame(frameStopSending, b.id, nil); err != nil {
		b.carrierFailed(err)
	}
}

// recvFinSignal records the consumer's write-half close: the writer flushes buffered
// bytes and then CloseWrites the socket.
func (b *boxConn) recvFinSignal() {
	b.mu.Lock()
	b.recvFin = true
	b.cnd.Broadcast()
	b.mu.Unlock()
}

// recvStopSending records the consumer closing its read half: stop pumping and CloseRead
// the socket so the peer's further writes hit a closed read side (and the socket fully
// closes once the write half is also done).
func (b *boxConn) recvStopSending() {
	b.mu.Lock()
	if b.recvStop || b.closed || b.reset {
		b.mu.Unlock()
		return
	}
	b.recvStop = true
	b.cnd.Broadcast() // wake a window-blocked pump
	b.mu.Unlock()
	if cr, ok := b.c.(interface{ CloseRead() error }); ok {
		_ = cr.CloseRead() // unblock a pump parked in Read
	}
	// On Windows, CloseRead does not reliably cancel a Read already pending in Winsock.
	// Expire the read deadline as well; the pump is permanently stopping, so there is no
	// later read whose deadline needs preserving.
	_ = b.c.SetReadDeadline(time.Now())
}

// recvReset records the consumer's abortive close: RST the socket and stop.
func (b *boxConn) recvReset() {
	b.mu.Lock()
	if b.reset {
		b.mu.Unlock()
		return
	}
	b.reset = true
	b.buf = nil
	b.mu.Unlock()
	b.linger0()
	b.closeConn()
}

// abort is a local abortive close (flow-control violation): reset the socket and notify
// the consumer. The Reset is QUEUED, not written inline, because abort is reached from
// the box's frame read loop (a violating Data frame) and a synchronous carrier write
// there can deadlock against a consumer blocked writing to us.
func (b *boxConn) abort() {
	b.mu.Lock()
	if b.reset {
		b.mu.Unlock()
		return
	}
	b.reset = true
	b.buf = nil
	b.mu.Unlock()
	b.linger0()
	b.closeConn()
	b.ctl.send(frameReset, b.id, nil)
}

// linger0 asks the socket to send an RST rather than a graceful FIN on Close, matching
// what an abortive close does on a real socket. Best effort: a conn that is not a
// *net.TCPConn simply closes normally.
func (b *boxConn) linger0() {
	if tc, ok := b.c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
}

// windowUpdate grows the consumer's advertised send window and wakes the pump. Clamp the
// wire credit FIRST (before the int conversion, so a malformed >MaxInt32 value can't
// overflow to a negative window on 32-bit builds), then clamp the running total.
func (b *boxConn) windowUpdate(credit uint32) {
	if credit > maxConnBuf {
		credit = maxConnBuf
	}
	b.mu.Lock()
	b.sendWindow += int(credit)
	if b.sendWindow > maxConnBuf {
		b.sendWindow = maxConnBuf
	}
	b.cnd.Broadcast()
	b.mu.Unlock()
}

// closeConn closes abruptly (teardown / final exit): the socket is closed now and the
// pump/writer stop. Idempotent.
func (b *boxConn) closeConn() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.cnd.Broadcast()
	b.mu.Unlock()
	b.c.Close()
}
