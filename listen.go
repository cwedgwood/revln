// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ListenOptions configures a remote listen request. The zero value is valid and safe:
// no TTL, multi-connection, the default bounded close linger, and the default backlog.
type ListenOptions struct {
	// TTL asks the box to tear the whole session down after this duration (0 = the box's
	// own default). It is sent rounded down to whole seconds, and the box clamps it to
	// its own maximum. TTL expiry is a SESSION failure: every relayed connection is
	// aborted with ErrSessionClosed. It is not a graceful listener close — use
	// Listener.Close for that.
	TTL time.Duration

	// Once asks the box to stop accepting (and release the bound address) as soon as the
	// first inbound connection has been accepted. The already-accepted connection keeps
	// working; Accept subsequently returns ErrRemoteClosed.
	Once bool

	// CloseLinger bounds how long an accepted conn's Close blocks waiting for the box to
	// confirm end-to-end delivery of that connection's outbound bytes + FIN, which is what
	// closes the Write-then-Close data-loss race. It is ALWAYS bounded — Close never
	// blocks indefinitely:
	//
	//	0   -> DefaultCloseLinger (5s)  [the safe default: fixes the loss out of the box]
	//	> 0 -> that bound
	//	< 0 -> prompt: do not wait at all (Close returns immediately)
	//
	// On timeout Close closes anyway and returns ErrFlushTimeout.
	//
	// COST of the default: a graceful Close normally blocks for one carrier round-trip
	// waiting for the box's Ack, where a kernel close() would return at once. That is the
	// price of not losing the last bytes. Set a negative value if your application does
	// not care whether they arrived.
	CloseLinger time.Duration

	// Backlog bounds the number of accepted-but-not-yet-Accept()ed connections held in
	// the listener, analogous to a TCP listen backlog. 0 selects DefaultBacklog. Beyond
	// it, a new inbound connection is refused with a Reset (like a full accept queue)
	// rather than growing memory. Must not be negative.
	Backlog int

	// HandshakeTimeout bounds the native handshake (preamble exchange + listen request +
	// response) when ctx has no earlier deadline. 0 selects DefaultHandshakeTimeout.
	// Must not be negative.
	HandshakeTimeout time.Duration

	// DrainTimeout bounds how long the session stays alive after Listener.Close while
	// already-accepted connections finish. 0 (the default) means wait indefinitely,
	// which is what http.Server.Shutdown wants — Shutdown applies its own bound. Set it
	// to force a hard stop for applications that may abandon accepted conns. Must not be
	// negative.
	DrainTimeout time.Duration

	// ReceiveWindowMiB is the per-connection receive window this consumer advertises:
	// how much each accepted connection lets the box send before waiting for credit.
	// 0 selects DefaultReceiveWindowMiB; explicit values must be in 1..16.
	ReceiveWindowMiB int
}

// Defaults applied to a zero ListenOptions field.
const (
	// DefaultCloseLinger is the bounded flush window applied when CloseLinger is 0. It is
	// deliberately finite: "block forever until delivered" is a footgun (a stalled
	// box-side peer would hang the caller), so the wait is capped and ErrFlushTimeout is
	// surfaced instead.
	DefaultCloseLinger = 5 * time.Second
	// DefaultHandshakeTimeout bounds the native handshake against a black-hole peer.
	DefaultHandshakeTimeout = 30 * time.Second
	// DefaultBacklog is the accept queue depth applied when Backlog is 0.
	DefaultBacklog = 128
	// maxBacklog is the hard ceiling on ListenOptions.Backlog: each queued conn can
	// buffer up to one window, so the backlog also bounds memory.
	maxBacklog = 4096
)

func (o *ListenOptions) validate() error {
	if o.TTL < 0 {
		return fmt.Errorf("revln: ListenOptions.TTL must not be negative (got %s)", o.TTL)
	}
	if o.Backlog < 0 || o.Backlog > maxBacklog {
		return fmt.Errorf("revln: ListenOptions.Backlog must be in 0..%d (got %d)", maxBacklog, o.Backlog)
	}
	if o.HandshakeTimeout < 0 {
		return fmt.Errorf("revln: ListenOptions.HandshakeTimeout must not be negative (got %s)", o.HandshakeTimeout)
	}
	if o.DrainTimeout < 0 {
		return fmt.Errorf("revln: ListenOptions.DrainTimeout must not be negative (got %s)", o.DrainTimeout)
	}
	return validateReceiveWindowMiB(o.ReceiveWindowMiB)
}

func (o *ListenOptions) backlog() int { return cmp.Or(o.Backlog, DefaultBacklog) }

// HalfCloser is implemented by the connections returned from a Listener's Accept (in
// addition to net.Conn). CloseWrite closes only the write direction — a TCP half-close
// (SHUT_WR), exactly like *net.TCPConn.CloseWrite: the peer's Read returns io.EOF after
// it drains buffered bytes, but the peer may keep writing and this side may keep reading
// until the peer closes its own write half.
//
//	if hc, ok := c.(revln.HalfCloser); ok {
//		hc.CloseWrite()
//	}
type HalfCloser interface {
	net.Conn
	// CloseWrite closes only the write direction. Queued bytes are flushed first, then
	// the peer's Read drains them and returns io.EOF. Subsequent Write calls on this
	// conn fail with net.ErrClosed; Read keeps working until the peer closes its own
	// write half. It is idempotent and never blocks for delivery.
	CloseWrite() error
}

// ResetCloser is implemented by the connections returned from a Listener's Accept (in
// addition to net.Conn). ResetClose closes the connection abortively — it sends an RST,
// like SetLinger(0)+Close on a *net.TCPConn: buffered data both ways is discarded and
// the peer's next Read/Write observes ErrReset. Use it to signal an error/abort rather
// than a graceful shutdown; a plain Close is the graceful path.
//
//	if rc, ok := c.(revln.ResetCloser); ok {
//		rc.ResetClose()
//	}
type ResetCloser interface {
	net.Conn
	// ResetClose closes the connection abortively and returns immediately: buffered data
	// in both directions is discarded and the peer's next Read/Write observes ErrReset.
	// It is idempotent, and it ESCALATES a graceful Close that is still lingering for
	// delivery rather than being a no-op.
	ResetClose() error
}

// Compile-time proof that we fully satisfy the stdlib interfaces plus the two documented
// extensions: *Listener is a real net.Listener, and *conn is a real net.Conn that also
// implements HalfCloser and ResetCloser.
var (
	_ net.Listener = (*Listener)(nil)
	_ net.Conn     = (*conn)(nil)
	_ HalfCloser   = (*conn)(nil)
	_ ResetCloser  = (*conn)(nil)
)

// Listen is the CONSUMER side: it performs the native revln handshake over an
// already-established carrier and asks the box at the other end to listen on
// network/address on ITS side.
//
// It returns a [*Listener] — a real [net.Listener] whose Accept yields ordinary
// [net.Conn] values — so the result goes straight to http.Serve, grpc.Server.Serve,
// tls.NewListener, or any other Accept loop, none of which need to know revln exists.
//
//	ln, err := revln.Listen(ctx, carrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
//	if err != nil {
//		return err
//	}
//	defer ln.Close()
//	return http.Serve(ln, mux)
//
// CARRIER: must already be connected, ordered, reliable and 8-bit clean — a TCP conn, a
// *tls.Conn, an in-memory [net.Pipe], a hijacked HTTP connection (see
// [github.com/cwedgwood/revln/http]), or any other [net.Conn] adapter over such a stream.
// It MUST implement FUNCTIONAL deadlines: Listen installs a handshake deadline and
// returns an error if the carrier rejects it, because cancellation and teardown rely on
// deadlines to unblock blocked I/O. Listen TAKES OWNERSHIP: it closes the carrier if it
// returns an error, and the returned Listener closes it when the session ends. Do not
// close it yourself.
//
// SECURITY: authentication and confidentiality are CARRIER responsibilities; revln adds
// neither. If the carrier is not already authenticated and encrypted, anyone who can
// reach the box can drive it.
//
// ADDRESS: interpreted by the BOX, not locally, following [net.Listen]'s conventions for
// the given network — including a zero port for an ephemeral one. [Listener.Addr]
// reports what the box ACTUALLY bound, so "127.0.0.1:0" works and yields the real port.
// Whether the box honors the request at all is up to its [ListenFunc] policy.
//
// CONTEXT: ctx governs ONLY the handshake. Once Listen returns successfully the session
// is detached from ctx and lives until [Listener.Close], a TTL expiry, or a transport
// failure.
//
// ERRORS: errors.Is(err, [ErrAddrInUse]) is the one retryable case (pick another address);
// errors.Is(err, [ErrDenied]) means the box's policy refuses it; both are also available
// as a typed *[ListenError] with an [ErrorCode]. [ErrNotRevln] and *[VersionError] mean
// the carrier is connected to the wrong thing or the wrong version. [ErrNoDeadlines]
// means the carrier does not implement deadlines. See the package documentation's
// "Error handling" section.
func Listen(ctx context.Context, carrier net.Conn, network, address string, opts ListenOptions) (*Listener, error) {
	if carrier == nil {
		return nil, errors.New("revln: Listen requires a non-nil carrier")
	}
	if ctx == nil {
		carrier.Close()
		return nil, errors.New("revln: Listen requires a non-nil context")
	}
	if err := opts.validate(); err != nil {
		carrier.Close()
		return nil, err
	}
	if network == "" {
		carrier.Close()
		return nil, errors.New("revln: Listen requires a network")
	}
	if len(network) > maxNetworkLen {
		carrier.Close()
		return nil, fmt.Errorf("revln: network %q exceeds %d bytes", network, maxNetworkLen)
	}
	if !utf8.ValidString(network) {
		carrier.Close()
		return nil, errors.New("revln: network is not valid UTF-8")
	}
	if len(address) > maxAddrLen {
		carrier.Close()
		return nil, fmt.Errorf("revln: address %q exceeds %d bytes", address, maxAddrLen)
	}
	if !utf8.ValidString(address) {
		carrier.Close()
		return nil, errors.New("revln: address is not valid UTF-8")
	}

	hsTimeout := cmp.Or(opts.HandshakeTimeout, DefaultHandshakeTimeout)
	deadline := time.Now().Add(hsTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	// The carrier contract is checked HERE, before anything is exchanged, because every
	// later unblock-and-tear-down path depends on it. A carrier that rejects a deadline
	// would otherwise hang a cancelled handshake or a session teardown forever.
	if err := carrier.SetDeadline(deadline); err != nil {
		carrier.Close()
		return nil, carrierDeadlineError("consumer", err)
	}
	// Make ctx cancellation abort a stuck handshake even against a black-hole peer that
	// accepts the carrier but never replies. stop() is called explicitly below BEFORE the
	// deadline is cleared and the session is published, so the callback can never fire on
	// a live session.
	stop := context.AfterFunc(ctx, func() { _ = carrier.SetDeadline(time.Now()) })
	defer stop()

	br := bufio.NewReader(carrier)
	rs, err := clientHandshake(br, carrier, network, address, opts)

	// Detach ctx before clearing the deadline / publishing. stop() returns false iff the
	// AfterFunc already fired (ctx was cancelled during the handshake), in which case it
	// may have set a deadline on the carrier — do NOT publish a doomed session.
	if !stop() {
		carrier.Close()
		if ce := ctx.Err(); ce != nil {
			return nil, fmt.Errorf("revln: handshake canceled: %w", ce)
		}
		return nil, errors.New("revln: handshake aborted")
	}
	if err != nil {
		carrier.Close()
		return nil, err
	}
	// The session is long-lived, so the handshake deadline goes away. The deadline
	// CONTRACT was already verified at entry: a failure here means the carrier died
	// during the handshake, so report that rather than a contract violation.
	if err := carrier.SetDeadline(time.Time{}); err != nil {
		carrier.Close()
		return nil, fmt.Errorf("%w: clear carrier handshake deadline: %w", ErrSessionClosed, err)
	}

	l := &Listener{
		carrier:     carrier,
		cw:          newChanWriter(carrier),
		br:          br,
		network:     rs.Network,
		address:     rs.Address,
		addr:        rs.addr,
		windows:     sessionWindows(receiveWindowMiB(opts.ReceiveWindowMiB), rs.ReceiveWindowMiB),
		conns:       map[uint32]*conn{},
		accepted:    map[uint32]*conn{},
		backlogMax:  opts.backlog(),
		closeLinger: opts.CloseLinger,
		drain:       opts.DrainTimeout,
	}
	l.acceptCnd = sync.NewCond(&l.mu)
	l.ctl = newCtlWriter(l.cw, l.fail)
	go l.readLoop()
	return l, nil
}

// clientHandshake runs the native exchange: send preamble + ListenRequest, read the
// peer's preamble + ListenResponse. It returns the successful response (which carries
// the ACTUAL bound network/address, already validated and resolved) or a typed error.
//
// The opening is written while the peer's preamble is read, so a box that answers a
// version mismatch without reading our request is still heard over a carrier with no
// buffering, such as net.Pipe.
func clientHandshake(br *bufio.Reader, w net.Conn, network, address string, opts ListenOptions) (*listenResponse, error) {
	rq := &listenRequest{
		Network: network, Address: address, Once: opts.Once,
		ReceiveWindowMiB: receiveWindowMiB(opts.ReceiveWindowMiB),
	}
	if secs := int64(opts.TTL / time.Second); secs > 0 {
		rq.TTLSeconds = uint32(min(secs, int64(^uint32(0))))
	}
	sent := make(chan error, 1)
	go func() {
		err := writePreamble(w)
		if err != nil {
			err = fmt.Errorf("revln: send preamble: %w", err)
		} else if err = newChanWriter(w).writeFrame(frameListenRequest, controlConnID, rq.encode()); err != nil {
			err = fmt.Errorf("revln: send listen request: %w", err)
		}
		sent <- err
		if err != nil {
			_ = w.SetReadDeadline(time.Now()) // wake the preamble read: nothing will follow
		}
	}()
	if err := readPreamble(br); err != nil {
		// A decoded verdict (wrong version, not revln) is the most useful error: a
		// mismatched box may never read the request still being written. Otherwise
		// prefer a write failure that ended the read over the read timeout it caused.
		var werr error
		select {
		case werr = <-sent:
		default:
			_ = w.SetDeadline(time.Now())
			<-sent
		}
		if _, verdict := errors.AsType[*VersionError](err); werr != nil && !verdict && !errors.Is(err, ErrNotRevln) {
			return nil, werr
		}
		return nil, fmt.Errorf("revln: read peer preamble: %w", err)
	}
	if err := <-sent; err != nil {
		return nil, err
	}
	typ, id, payload, err := readFrame(br)
	if err != nil {
		return nil, fmt.Errorf("revln: read listen response: %w", err)
	}
	if err := checkFrame(typ, id, payload); err != nil {
		return nil, err
	}
	if typ != frameListenResponse {
		return nil, fmt.Errorf("revln: expected ListenResponse, got frame 0x%02x: %w", typ, ErrProtocol)
	}
	rs, err := decodeListenResponse(payload)
	if err != nil {
		return nil, err
	}
	// An out-of-range code is not a refusal we can classify — it is a peer speaking
	// something this version does not define. Treat it as a protocol violation rather
	// than inventing a meaning for it.
	if !rs.Code.known() {
		return nil, fmt.Errorf("revln: ListenResponse carries undefined result code %d: %w", uint8(rs.Code), ErrProtocol)
	}
	if rs.Code != CodeOK {
		return nil, &ListenError{Code: rs.Code, Network: network, Address: address, Message: rs.Message}
	}
	// A successful response is an IDENTITY claim: it tells the application where its
	// service is reachable. Every part of it must be present and well-formed, with no
	// fallback to what we requested — silently substituting the requested network or a
	// generic address would report an endpoint that may not exist.
	if rs.Network == "" {
		return nil, fmt.Errorf("revln: box reported success without a bound network: %w", ErrProtocol)
	}
	if rs.Address == "" {
		return nil, fmt.Errorf("revln: box reported success without a bound address: %w", ErrProtocol)
	}
	addr, err := parseBoundAddr(rs.Network, rs.Address)
	if err != nil {
		return nil, fmt.Errorf("revln: box reported bound address %s %q: %w: %w", rs.Network, rs.Address, err, ErrProtocol)
	}
	// Resolved ONCE, here, and stored: Listener.Addr and every accepted conn's LocalAddr
	// then return it without re-parsing (and without any chance of a name lookup).
	rs.addr = addr
	return rs, nil
}

// carrierDeadlineError reports a carrier that does not implement the deadline contract.
func carrierDeadlineError(side string, err error) error {
	return fmt.Errorf("revln: %s carrier does not support deadlines (SetDeadline: %v): %w", side, err, ErrNoDeadlines)
}

// --- Listener ---------------------------------------------------------------

// Listener is the consumer side of a revln session: a real net.Listener whose Accept
// yields the connections the peer accepted on the remote address. Its methods are safe
// for concurrent use.
//
// Lifecycle (deliberately net.Listener-faithful):
//
//   - Close stops the REMOTE listener, releases the bound address, drops the unaccepted
//     backlog, and unblocks Accept with net.ErrClosed. It does NOT disturb connections
//     that were already returned by Accept: the carrier stays up until those finish, and
//     only then is the session torn down. This is what lets http.Server.Shutdown drain.
//   - A TTL expiry, a protocol violation, or a carrier failure is a SESSION failure: all
//     connections are aborted and their Read/Write report a cause wrapping
//     ErrSessionClosed. That is distinguishable from the local-close case.
type Listener struct {
	carrier net.Conn
	cw      *chanWriter // serializes frame writes to the carrier
	ctl     *ctlWriter  // control frames the read loop must not write inline
	br      *bufio.Reader
	windows creditWindows

	network string   // ACTUAL bound network, from the box's ListenResponse
	address string   // ACTUAL bound address, from the box's ListenResponse
	addr    net.Addr // the same, parsed once at handshake time

	mu         sync.Mutex
	acceptCnd  *sync.Cond       // signaled when acceptQ gains an entry or the listener stops accepting
	acceptQ    []*conn          // backlog of accepted-but-not-yet-Accept()ed conns
	conns      map[uint32]*conn // every live conn (backlog + handed out)
	accepted   map[uint32]*conn // conns handed to Accept and not yet finished
	closed     bool             // the consumer called Close
	remoteErr  error            // set when the box said it stopped accepting (ErrRemoteClosed)
	terminated bool             // the session is over: carrier closed, conns aborted
	cause      error            // first terminal session cause; nil for a clean local end

	backlogMax        int
	closeLinger       time.Duration
	drain             time.Duration
	drainTimer        *time.Timer
	sessionClosing    bool
	sessionCloseTimer *time.Timer
}

// Addr returns the address the BOX actually bound, as reported in its handshake
// response — not an address on this machine. A requested port of 0 comes back resolved
// to the real ephemeral port, so
//
//	ln, _ := revln.Listen(ctx, carrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
//	ln.Addr().String() // -> "127.0.0.1:54321", reachable ON THE BOX
//
// works exactly as it would for a local [net.Listen]. This is the address to put in a
// remote endpoint configuration or hand to a client running on the box. TCP addresses
// are returned as *[net.TCPAddr], Unix addresses as *[net.UnixAddr], and other networks
// as a generic [net.Addr] preserving the box's Network and String values.
//
// The value is parsed once during the handshake and returned unchanged thereafter, so
// Addr is cheap and never performs a name lookup.
func (l *Listener) Addr() net.Addr { return l.addr }

// Accept returns the next inbound connection from the backlog, blocking until one is
// available or the listener stops. It implements [net.Listener].
//
// OWNERSHIP: the returned conn belongs to the CALLER and must be Closed, exactly like a
// conn from a kernel listener. Abandoning one holds the session open until
// [ListenOptions.DrainTimeout] or the box's TTL elapses.
//
// The conn is an ordinary [net.Conn] whose Read/Write report the socket-like error
// taxonomy in the package documentation. It additionally implements [HalfCloser] and
// [ResetCloser]; type-assert for them exactly as you would for *net.TCPConn.CloseWrite:
//
//	if hc, ok := c.(revln.HalfCloser); ok {
//		hc.CloseWrite() // send our FIN; keep reading
//	}
//
// RemoteAddr reports the real peer on the box (e.g. a client's 127.0.0.1:<port>), so
// access logs and rate limiters work; LocalAddr reports the address the box bound.
//
// Errors, all of which end the Accept loop:
//
//   - net.ErrClosed — YOU called [Listener.Close].
//   - [ErrRemoteClosed] — the BOX stopped accepting (its Once connection was taken, or
//     its host closed the listener). It also matches net.ErrClosed, so a plain check for
//     net.ErrClosed terminates the loop correctly either way.
//   - a cause wrapping [ErrSessionClosed] — the session died: carrier failure, TTL
//     expiry, or a peer protocol violation. Deliberately distinct from a local close.
func (l *Listener) Accept() (net.Conn, error) {
	l.mu.Lock()
	for len(l.acceptQ) == 0 && !l.closed && !l.terminated && l.remoteErr == nil {
		l.acceptCnd.Wait()
	}
	if len(l.acceptQ) > 0 {
		c := l.acceptQ[0]
		l.acceptQ[0] = nil
		l.acceptQ = l.acceptQ[1:]
		if c != nil {
			l.accepted[c.id] = c
		}
		l.mu.Unlock()
		if c == nil {
			// Unreachable: acceptQ only ever holds non-nil *conn. The guard makes that
			// invariant explicit so nil-flow static analysis can prove Accept never returns
			// a nil conn with a nil error.
			return nil, net.ErrClosed
		}
		return c, nil
	}
	err := l.cause
	closed := l.closed
	remote := l.remoteErr
	l.mu.Unlock()
	switch {
	case closed:
		return nil, net.ErrClosed // the consumer's own Close is authoritative
	case err != nil:
		return nil, err
	case remote != nil:
		return nil, remote
	default:
		return nil, net.ErrClosed
	}
}

// Close stops the listener the way closing a net.Listener does: the remote address is
// released, the unaccepted backlog is discarded (those peers see a reset, like a real
// listener closing with a non-empty accept queue), and a blocked Accept returns
// net.ErrClosed.
//
// Connections already returned by Accept are NOT touched — they keep reading and
// writing until the application closes them. The carrier and the remote session stay up
// exactly that long, then shut down automatically. Close itself never blocks.
//
// Close is idempotent: subsequent calls return nil. This deliberately differs from
// *net.TCPListener.Close, whose second call reports net.ErrClosed, and makes the common
// `defer ln.Close()` after http.Server.Shutdown harmless.
//
// ListenOptions.DrainTimeout, if set, bounds that drain: when it elapses the session is
// terminated and any still-open accepted conns are aborted.
func (l *Listener) Close() error {
	l.mu.Lock()
	if l.closed || l.terminated {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	backlog := l.acceptQ
	l.acceptQ = nil
	pending := len(l.accepted)
	l.acceptCnd.Broadcast()
	if pending > 0 && l.drain > 0 {
		l.drainTimer = time.AfterFunc(l.drain, func() {
			l.terminate(fmt.Errorf("%w: drain timeout after listener close", ErrSessionClosed))
		})
	}
	l.mu.Unlock()

	if pending == 0 {
		for _, c := range backlog {
			c.localReset() // never handed out: refuse it like a closing accept queue
		}
		// No CloseListener frame is needed: CloseSession implies releasing the listener
		// (PROTOCOL.md §6), so one control frame ends the session instead of two.
		l.requestSessionClose()
		return nil
	}
	// Connections are still in the application's hands. Ask the box to stop accepting and
	// release the bound address, but keep the session up for them. Queued, not written
	// inline: Close must never block on the carrier. Best effort — if the carrier is
	// already broken, readLoop terminates the session anyway.
	l.ctl.send(frameCloseListener, controlConnID, nil)
	for _, c := range backlog {
		c.localReset()
	}
	return nil
}

// requestSessionClose performs the clean session-closing handshake once the listener is
// closed and every handed-out connection has settled. Waiting for SessionClosed keeps a
// prompt connection Close from turning the carrier's final bytes into a TCP RST at the
// box. The frame is queued rather than written inline, so this is safe to call from the
// demultiplexing read loop and from a connection goroutine alike, and it retains
// net.Listener's prompt Close behavior.
func (l *Listener) requestSessionClose() {
	l.mu.Lock()
	if l.terminated || l.sessionClosing {
		l.mu.Unlock()
		return
	}
	l.sessionClosing = true
	l.sessionCloseTimer = time.AfterFunc(DefaultCloseLinger, func() {
		l.terminate(nil) // bounded best effort if the peer never acknowledges
	})
	l.mu.Unlock()

	l.ctl.send(frameCloseSession, controlConnID, nil)
}

// terminate ends the whole session: the carrier is closed and every live conn is
// aborted. cause == nil means a clean, locally-driven end (conns report net.ErrClosed);
// a non-nil cause is a session failure (conns report that cause). Idempotent.
func (l *Listener) terminate(cause error) {
	l.mu.Lock()
	if l.terminated {
		l.mu.Unlock()
		return
	}
	l.terminated = true
	if l.cause == nil {
		l.cause = cause
	}
	effective := l.cause
	conns := slices.Collect(maps.Values(l.conns))
	l.conns = map[uint32]*conn{}
	l.accepted = map[uint32]*conn{}
	l.acceptQ = nil
	if l.drainTimer != nil {
		l.drainTimer.Stop()
		l.drainTimer = nil
	}
	if l.sessionCloseTimer != nil {
		l.sessionCloseTimer.Stop()
		l.sessionCloseTimer = nil
	}
	l.acceptCnd.Broadcast()
	l.mu.Unlock()

	// Stop the control writer first, then close the carrier: closing unblocks a control
	// write that is parked inside the carrier, and the stop flag keeps that failure from
	// being reported as a session cause on top of the one we already have.
	l.ctl.stop()
	l.carrier.Close()
	for _, c := range conns {
		c.abort(effective)
	}
}

// fail records a terminal session cause (carrier failure, protocol violation, TTL) and
// tears the session down. Unlike Close it is NOT a graceful listener close: accepted
// conns are aborted and surface the cause.
func (l *Listener) fail(cause error) {
	if cause == nil {
		cause = ErrSessionClosed
	}
	l.terminate(cause)
}

func (l *Listener) readLoop() {
	var cause error
	defer func() {
		if cause != nil {
			l.fail(cause)
			return
		}
		l.terminate(nil)
	}()
	for {
		typ, id, payload, err := readFrame(l.br)
		if err != nil {
			l.mu.Lock()
			quiet := l.terminated
			l.mu.Unlock()
			if !quiet {
				// The box or the transport ended the session (EOF on TTL/teardown, or a
				// network error) — surface it so Accept and the live conns can distinguish
				// this from our own Close.
				cause = fmt.Errorf("%w: carrier read: %w", ErrSessionClosed, err)
			}
			return
		}
		if err := checkFrame(typ, id, payload); err != nil {
			cause = sessionProtocolError("%v", err)
			return
		}
		switch typ {
		case frameAccept:
			if !l.onAccept(id, payload, &cause) {
				return
			}
		case frameData:
			if c := l.get(id); c != nil {
				c.feed(payload)
			}
		case frameFin:
			if c := l.get(id); c != nil {
				c.remoteFin()
			}
		case frameStopSending:
			if c := l.get(id); c != nil {
				c.remoteStopSending()
			}
		case frameReset:
			if c := l.get(id); c != nil {
				c.remoteReset()
			}
		case frameWindowUpdate:
			credit, ok := parseWindowUpdate(payload)
			if !ok {
				cause = sessionProtocolError("malformed WindowUpdate")
				return
			}
			if c := l.get(id); c != nil {
				c.windowUpdate(credit)
			}
		case frameAck:
			// End-to-end delivery confirmation for the write side: the box drained every
			// outbound byte to its peer and FIN'd it. Unblocks a Close lingering for
			// delivery.
			if c := l.get(id); c != nil {
				c.markDelivered()
			}
		case frameListenerClosed:
			l.onRemoteClosed(capReason(payload))
		case frameSessionClosed:
			l.mu.Lock()
			expected := l.sessionClosing
			l.mu.Unlock()
			if !expected {
				cause = sessionProtocolError("unsolicited SessionClosed")
			}
			return
		case frameListenRequest, frameCloseListener, frameCloseSession:
			// Consumer->box only: a conforming box never sends these.
			cause = sessionProtocolError("box sent consumer-only frame 0x%02x", typ)
			return
		case frameListenResponse:
			cause = sessionProtocolError("duplicate ListenResponse")
			return
		default:
			cause = sessionProtocolError("unhandled frame 0x%02x", typ)
			return
		}
	}
}

// onAccept registers a newly relayed connection. It returns false (setting *cause) when
// the session must end.
//
// It never writes to the carrier: a refusal is queued on the control writer, because
// this runs on the demultiplexing read loop and a synchronous write there can deadlock
// against a peer that is itself blocked writing to us.
func (l *Listener) onAccept(id uint32, payload []byte, cause *error) bool {
	l.mu.Lock()
	// Refuse, do not enqueue, once this listener is no longer accepting — whether because
	// WE closed it, because the SESSION ended, or because the BOX already announced
	// ListenerClosed. The last case matters against a hostile or reordering peer: an
	// Accept after ListenerClosed must never reach the application, which has been told
	// no further connections are coming.
	if l.terminated || l.closed || l.remoteErr != nil {
		l.mu.Unlock()
		l.ctl.send(frameReset, id, nil)
		return true
	}
	if _, dup := l.conns[id]; dup {
		l.mu.Unlock()
		*cause = sessionProtocolError("duplicate Accept for live connID %d", id)
		return false
	}
	if len(l.acceptQ) >= l.backlogMax {
		// Backlog full: refuse like a full listen queue — RST the new conn rather than
		// block the demux or grow memory. (Never register it.)
		l.mu.Unlock()
		l.ctl.send(frameReset, id, nil)
		return true
	}
	raddr := capAddr(payload)
	c := newConn(l, id, raddr)
	l.conns[id] = c
	l.acceptQ = append(l.acceptQ, c)
	l.acceptCnd.Signal()
	l.mu.Unlock()
	go c.sender()
	return true
}

func (l *Listener) onRemoteClosed(reason string) {
	l.mu.Lock()
	if l.remoteErr == nil {
		l.remoteErr = &remoteClosedError{reason: reason}
	}
	drained := !l.terminated && len(l.conns) == 0
	l.acceptCnd.Broadcast()
	l.mu.Unlock()
	if drained {
		l.requestSessionClose()
	}
}

func (l *Listener) get(id uint32) *conn {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.conns[id]
}

// connDone is called when a conn has fully settled both directions. It removes the conn
// and, if the consumer already closed the listener and this was the last accepted conn,
// tears the (now idle) session down.
func (l *Listener) connDone(c *conn) {
	l.mu.Lock()
	if l.conns[c.id] == c { // don't drop a wrapped-connID successor
		delete(l.conns, c.id)
	}
	if l.accepted[c.id] == c {
		delete(l.accepted, c.id)
	}
	drained := !l.terminated &&
		((l.closed && len(l.accepted) == 0) || (l.remoteErr != nil && len(l.conns) == 0))
	l.mu.Unlock()
	if drained {
		l.requestSessionClose()
	}
}

func sessionProtocolError(format string, args ...any) error {
	detail := fmt.Sprintf(format, args...)
	return fmt.Errorf("%w: %w: %s", ErrSessionClosed, ErrProtocol, detail)
}

// maxAddrLen also bounds the box-supplied peer address carried in an ACCEPT frame
// before it is stored for RemoteAddr; capAddr converts at most that many bytes so a
// hostile box's oversized payload can never pin its large backing array behind the
// short stored string. Length and UTF-8 validity are already enforced by checkFrame.
func capAddr(b []byte) string {
	if len(b) > maxAddrLen {
		b = b[:maxAddrLen]
	}
	return string(b)
}

// boundAddr is an address on a network this package does not model structurally.
// Network() is the bound network so the value behaves like the net.Addr of a local
// listener on that network.
type boundAddr struct{ network, address string }

func (a boundAddr) Network() string { return a.network }
func (a boundAddr) String() string  { return a.address }

// parseBoundAddr turns a peer-reported network/address pair into a net.Addr WITHOUT
// performing any name resolution. That matters twice over: the string came from an
// untrusted peer (a hostname would otherwise make us do a DNS lookup on its behalf), and
// a real listener's Addr().String() is always already literal, so requiring a literal is
// not a restriction on a conforming box.
//
// For the networks this package models — TCP and Unix — a syntactically invalid address
// is an ERROR rather than a silent downgrade to an opaque value: the address is the one
// thing the consumer's application relies on to reach its own service, so a malformed
// one must fail the handshake instead of being published. Any other network is accepted
// opaquely, preserving the box's own Network/String.
func parseBoundAddr(network, address string) (net.Addr, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		return parseTCPAddr(network, address)
	case "unix", "unixgram", "unixpacket":
		if address == "" {
			return nil, errors.New("empty unix address")
		}
		return &net.UnixAddr{Name: address, Net: network}, nil
	default:
		return boundAddr{network: network, address: address}, nil
	}
}

// parseTCPAddr parses host:port with a LITERAL host (IP, optionally with a zone, or
// empty for the unspecified address). It never resolves names.
func parseTCPAddr(network, address string) (*net.TCPAddr, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("not host:port: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("port %q is not 0..65535", portStr)
	}
	a := &net.TCPAddr{Port: port}
	if host == "" {
		return a, nil // the unspecified address, exactly as net.TCPAddr models it
	}
	if zone := strings.LastIndexByte(host, '%'); zone >= 0 {
		a.Zone = host[zone+1:]
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("host %q is not a literal IP address", host)
	}
	a.IP = ip
	return a, nil
}

// peerAddr is the real box-side remote address of a relayed connection: the address
// that connected to the box's bound listener.
type peerAddr struct{ network, address string }

func (a peerAddr) Network() string { return a.network }
func (a peerAddr) String() string  { return a.address }
