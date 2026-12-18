// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// ListenFunc is a host-supplied listen policy: the ONLY way [Server] ever binds
// anything. It receives the network and address the remote consumer asked for and
// returns either a [net.Listener] the session will relay, or an error explaining the
// refusal.
//
// It is deliberately net-only — no HTTP, no auth, no application knowledge. The host
// decides what is permissible (which networks, which interfaces, which port range) and
// revln relays whatever the returned listener accepts. Use [LoopbackPolicy] for the
// common "loopback ports only" case, or write your own:
//
//	base := revln.LoopbackPolicy(8000, 8100)
//	policy := func(ctx context.Context, network, address string) (net.Listener, error) {
//		log.Printf("listen requested: %s %s", network, address)
//		return base(ctx, network, address)
//	}
//
// OWNERSHIP: the returned listener is owned by [Server.Serve] for the session's lifetime
// and is always closed before Serve returns. Do not close it yourself, and do not reuse
// one across sessions.
//
// CONTEXT: ctx is the session's context. It is cancelled when the session ends, but a
// policy is normally expected to bind promptly and return.
//
// A policy MUST FAIL CLOSED: return an error rather than binding something broader than
// was asked for. Never widen an empty host to 0.0.0.0. Classify the failure with an
// *[ErrListen] to choose exactly which [ErrorCode] the consumer sees; otherwise revln
// infers [CodeAddrInUse] from syscall.EADDRINUSE and falls back to [CodeBindFailed].
//
// The listener must yield TCP-capable conns (Accept returning *net.TCPConn, or a conn
// implementing CloseRead/CloseWrite). A conn without CloseWrite cannot be honestly
// delivery-ACKed and is reset instead of acknowledged.
type ListenFunc func(ctx context.Context, network, address string) (net.Listener, error)

// ErrListen lets a ListenFunc choose the exact ErrorCode and message the consumer sees.
// Returning a plain error is fine too — it is classified automatically. ErrListen is
// the box-side policy error; [ListenError] is the corresponding consumer-side wire
// result returned by [Listen]. They are separate because ErrListen may unwrap a private
// local cause that must not be sent to the remote consumer.
type ErrListen struct {
	// Code is the ErrorCode the consumer will see. Use CodeDenied for a policy refusal,
	// CodeUnsupportedNetwork for a network you do not implement, CodeAddrInUse only when
	// the address really is taken (the consumer treats it as retryable). A zero (CodeOK)
	// or undefined Code is reported as CodeInternal.
	Code ErrorCode
	// Message is the diagnostic text the consumer receives verbatim, bounded to 512
	// bytes on the wire. Say WHY, concretely: "port 30000 outside allowed range
	// 20000-20010" beats "denied". If empty, Err's text is used, then Code's.
	Message string
	// Err is the underlying cause, if any. It is unwrapped by errors.Is/As on the BOX
	// side; it is not sent to the consumer, so it may carry detail you would not expose.
	Err error
}

// Error implements error. It prefers Message, then Err, then Code, so an ErrListen is
// never blank in a box-side log.
func (e *ErrListen) Error() string {
	msg := e.Message
	if msg == "" && e.Err != nil {
		msg = e.Err.Error()
	}
	if msg == "" {
		msg = e.Code.String()
	}
	return "revln: " + msg
}

// Unwrap exposes the underlying cause to errors.Is and errors.As on the box side.
func (e *ErrListen) Unwrap() error { return e.Err }

// Server is the box side of revln: it performs the remote listen a consumer requests
// over an already-established carrier, and relays every accepted connection back.
//
// It knows NOTHING about HTTP, authentication, or the application payload. Whoever hands
// it a carrier is responsible for having authenticated and (where needed) encrypted that
// carrier first — see [github.com/cwedgwood/revln/http] for a standard HTTP/1.1 Upgrade carrier
// with ordinary middleware auth.
//
// The zero Server is NOT usable: Listen must be set. A nil Listen fails closed — every
// request is refused with CodeDenied and nothing is ever bound.
type Server struct {
	// Listen is the host's listen policy. REQUIRED: a nil Listen refuses every request.
	Listen ListenFunc

	// DefaultTTL is the session lifetime applied when the consumer requests no TTL.
	// 0 means "fall back to MaxTTL"; if that is also 0, DefaultMaxTTL applies.
	DefaultTTL time.Duration

	// MaxTTL is the hard cap on session lifetime. 0 selects DefaultMaxTTL. A negative
	// value means unlimited and must be set deliberately — an unbounded session that
	// outlives its consumer is a resource leak.
	MaxTTL time.Duration

	// MaxConns bounds the concurrently relayed connections in one session. 0 selects
	// DefaultMaxConns; a negative value means unlimited (deliberate opt-out).
	MaxConns int

	// HandshakeTimeout bounds the native handshake (preamble + listen request) against a
	// stalled consumer. 0 selects DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration

	// ReceiveWindowMiB is the per-connection receive window this box advertises: how
	// much each relayed connection lets the consumer send before waiting for credit.
	// 0 selects DefaultReceiveWindowMiB; explicit values must be in 1..16.
	ReceiveWindowMiB int

	// Logf is an optional logger; nil discards. Messages already begin with "revln:".
	Logf func(string, ...any)
}

// Validate reports configuration errors that would make a session unsafe or
// ambiguous. It does not require Listen to be non-nil because a nil policy has defined
// fail-closed wire behavior; adapters such as [github.com/cwedgwood/revln/http] may
// reject it at construction.
func (s *Server) Validate() error {
	if s.DefaultTTL < 0 {
		return fmt.Errorf("revln: Server.DefaultTTL must not be negative (got %s)", s.DefaultTTL)
	}
	if s.HandshakeTimeout < 0 {
		return fmt.Errorf("revln: Server.HandshakeTimeout must not be negative (got %s)", s.HandshakeTimeout)
	}
	return validateReceiveWindowMiB(s.ReceiveWindowMiB)
}

// Safe defaults applied to a zero Server field.
const (
	// DefaultMaxConns caps concurrently relayed connections when MaxConns is 0, so a
	// zero-config host is not an unbounded goroutine/socket sink.
	DefaultMaxConns = 256
	// DefaultMaxTTL caps session lifetime when MaxTTL is 0. A finite default matters:
	// a session whose consumer vanished otherwise holds a bound port forever.
	DefaultMaxTTL = 30 * time.Minute
)

// maxTTLSeconds bounds a consumer-supplied TTL BEFORE it is multiplied to a Duration, so
// a huge value cannot overflow int64 nanoseconds and wrap to a non-positive duration
// (which would silently disable the timer and defeat MaxTTL).
const maxTTLSeconds int64 = 1 << 32

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func (s *Server) maxConns() int {
	switch {
	case s.MaxConns == 0:
		return DefaultMaxConns
	case s.MaxConns < 0:
		return 0 // unlimited
	default:
		return s.MaxConns
	}
}

// ttlFor resolves the session lifetime from the request and the server's bounds.
// A zero result means unlimited, which only happens when MaxTTL is explicitly negative.
func (s *Server) ttlFor(requested uint32) time.Duration {
	maxTTL := s.MaxTTL
	switch {
	case maxTTL == 0:
		maxTTL = DefaultMaxTTL
	case maxTTL < 0:
		maxTTL = 0 // unlimited, deliberately
	}
	requestedTTL := time.Duration(0)
	if requested > 0 {
		requestedTTL = time.Duration(min(int64(requested), maxTTLSeconds)) * time.Second
	}
	// First non-zero wins: what the consumer asked for, else the host's default, else the
	// hard cap. A zero result means unlimited, which only maxTTL < 0 can produce.
	ttl := cmp.Or(requestedTTL, s.DefaultTTL, maxTTL)
	if maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}
	return ttl
}

// Serve is the BOX side: it runs one complete session over an already-established
// carrier — the native handshake, the requested remote listen (delegated to [Server
// .Listen]), and then the relay of every accepted connection — until the consumer closes
// the carrier, the TTL expires, ctx is cancelled, or the peer commits a protocol
// violation.
//
// One call handles one session, and it blocks for that session's whole lifetime. Run it
// per accepted carrier:
//
//	for {
//		carrier, err := myTransport.Accept() // however your deployment gets carriers
//		if err != nil {
//			return err
//		}
//		go func() {
//			defer carrier.Close() // Serve does NOT close it
//			if err := srv.Serve(ctx, carrier); err != nil {
//				log.Printf("revln session: %v", err)
//			}
//		}()
//	}
//
// OWNERSHIP: Serve does NOT close the carrier — whoever established it owns it — though
// it does set deadlines on it to bound the handshake and to unblock its own goroutines
// during teardown. It restores a zero (no) deadline before returning. It ALWAYS closes
// the listener [Server.Listen] returned, and every relayed connection, before returning.
//
// CARRIER: the carrier must implement FUNCTIONAL deadlines, because teardown relies on
// expiring them to release goroutines blocked in a carrier read or write. Serve installs
// a handshake deadline first and returns an error wrapping [ErrNoDeadlines] if the
// carrier rejects it, without closing the carrier and without starting a session.
//
// SECURITY: Serve authenticates nothing. Handing it a carrier is the decision that the
// peer may drive this box, within whatever [Server.Listen] permits. A nil Listen policy
// FAILS CLOSED: the request is refused with [CodeDenied] and nothing is ever bound.
//
// ERRORS: nil means a clean end — the consumer sent CloseSession, every relayed
// connection settled, and the carrier accepted the box's SessionClosed. Serve does not
// wait for the consumer to read it or to close the carrier. Anything else is an error,
// including a carrier that simply vanished while the session was still live, and a
// refused listen request (in which case the consumer has already received the typed
// refusal, so this return value is for the box's own logs).
func (s *Server) Serve(ctx context.Context, carrier net.Conn) error {
	if carrier == nil {
		return errors.New("revln: Serve requires a non-nil carrier")
	}
	if ctx == nil {
		return errors.New("revln: Serve requires a non-nil context")
	}
	if err := s.Validate(); err != nil {
		return err
	}
	// Serve does not own carrier. Teardown temporarily expires its deadlines to unblock
	// our goroutines; restore the caller-owned connection before returning.
	defer carrier.SetDeadline(time.Time{})

	hsTimeout := cmp.Or(s.HandshakeTimeout, DefaultHandshakeTimeout)
	// The carrier contract is checked HERE, before any session state exists, so an
	// unsupported deadline is a prompt setup error rather than a teardown that could
	// never complete. The carrier is left open — Serve does not own it.
	if err := carrier.SetDeadline(time.Now().Add(hsTimeout)); err != nil {
		return carrierDeadlineError("box", err)
	}
	cancelled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = carrier.SetDeadline(time.Now())
		close(cancelled)
	})

	ln, rq, err := s.handshake(ctx, carrier)
	if !stop() {
		// The callback has started; let it finish so its expired deadline cannot land
		// after the deferred restore and leak into the caller's carrier.
		<-cancelled
		if ln != nil {
			ln.Close()
		}
		if ce := ctx.Err(); ce != nil {
			return fmt.Errorf("revln: handshake canceled: %w", ce)
		}
		return errors.New("revln: handshake aborted")
	}
	if err != nil {
		return err
	}
	// Best effort from here on. The deadline CONTRACT was verified at entry, so a failure
	// now means the carrier died during the handshake — the read loop is authoritative
	// about what actually happened, and misreporting it as an unsupported deadline would
	// be worse than the truth.
	_ = carrier.SetDeadline(time.Time{})

	ttl := s.ttlFor(rq.TTLSeconds)
	s.logf("revln: listening %s %s ttl=%s once=%v", ln.Addr().Network(), ln.Addr(), ttl, rq.Once)
	return s.session(ctx, carrier, ln, rq, ttl)
}

// handshake validates the peer preamble, reads the ListenRequest, applies the host's
// policy, and answers with a ListenResponse. On success it returns the bound listener.
// On failure it has already told the consumer why (best effort).
//
// The exchange is lockstep (PROTOCOL.md §2): the box preamble follows the consumer's and
// the consumer sends its request only after reading it, so no step needs to read and
// write at once and a carrier with no buffering (net.Pipe) cannot stall it.
func (s *Server) handshake(ctx context.Context, carrier net.Conn) (net.Listener, *listenRequest, error) {
	if err := readPreamble(carrier); err != nil {
		// A version mismatch is worth telling the peer about; a non-revln peer is not.
		if _, ok := errors.AsType[*VersionError](err); ok {
			announceVersion(carrier)
		}
		return nil, nil, fmt.Errorf("revln: read peer preamble: %w", err)
	}
	if err := writePreamble(carrier); err != nil {
		return nil, nil, fmt.Errorf("revln: send preamble: %w", err)
	}

	cw := newChanWriter(carrier)
	reject := func(code ErrorCode, network, address, msg string) {
		rs := &listenResponse{Code: code, Message: safeText(msg, maxMessageLen)}
		_ = cw.writeFrame(frameListenResponse, controlConnID, rs.encode())
	}

	typ, id, payload, err := readFrame(carrier)
	if err != nil {
		return nil, nil, fmt.Errorf("revln: read listen request: %w", err)
	}
	if err := checkFrame(typ, id, payload); err != nil {
		return nil, nil, err
	}
	if typ != frameListenRequest {
		return nil, nil, fmt.Errorf("revln: expected ListenRequest, got frame 0x%02x: %w", typ, ErrProtocol)
	}
	rq, err := decodeListenRequest(payload)
	if err != nil {
		reject(CodeInternal, "", "", err.Error())
		return nil, nil, err
	}
	if rq.Network == "" {
		reject(CodeUnsupportedNetwork, rq.Network, rq.Address, "empty network")
		return nil, nil, fmt.Errorf("revln: listen request has an empty network: %w", ErrProtocol)
	}

	policy := s.Listen
	if policy == nil {
		// FAIL CLOSED. A Server without a policy must never bind anything.
		reject(CodeDenied, rq.Network, rq.Address, "box has no listen policy configured")
		return nil, nil, errors.New("revln: Server.Listen is nil — refusing to bind (fail closed)")
	}

	ln, lerr := policy(ctx, rq.Network, rq.Address)
	if lerr != nil {
		code, msg := classifyListenError(lerr)
		reject(code, rq.Network, rq.Address, msg)
		s.logf("revln: listen %s %s refused: %v", rq.Network, rq.Address, lerr)
		return nil, nil, fmt.Errorf("revln: listen %s %s: %w", rq.Network, rq.Address, lerr)
	}
	if ln == nil {
		reject(CodeInternal, rq.Network, rq.Address, "listen policy returned no listener")
		return nil, nil, errors.New("revln: listen policy returned a nil listener and a nil error")
	}
	addr := ln.Addr()
	if addr == nil {
		ln.Close()
		reject(CodeInternal, rq.Network, rq.Address, "bound listener has no address")
		return nil, nil, errors.New("revln: bound listener returned a nil Addr")
	}
	// The bound network and address are an IDENTITY claim: they tell the consumer's
	// application where its service can actually be reached. Truncating either to fit the
	// wire bound would report a DIFFERENT endpoint — silently wrong in exactly the case
	// that matters. Refuse instead, and release the address we just bound.
	boundNet, boundAddr := addr.Network(), addr.String()
	if err := checkBoundIdentity(boundNet, boundAddr); err != nil {
		ln.Close()
		reject(CodeInternal, rq.Network, rq.Address, err.Error())
		return nil, nil, fmt.Errorf("revln: bound listener address is not representable: %w", err)
	}
	rs := &listenResponse{
		Code:             CodeOK,
		ReceiveWindowMiB: receiveWindowMiB(s.ReceiveWindowMiB),
		Network:          boundNet,
		Address:          boundAddr,
	}
	if err := cw.writeFrame(frameListenResponse, controlConnID, rs.encode()); err != nil {
		ln.Close()
		return nil, nil, fmt.Errorf("revln: send listen response: %w", err)
	}
	return ln, rq, nil
}

// announceVersion sends this box's preamble to a consumer of another version, so it can
// report both versions, and then gives up on the session. A consumer of an earlier
// version may pipeline a request this version cannot parse, and read the preamble only
// once it has finished writing. Input is therefore discarded, without parsing, until the
// consumer closes the carrier or a bound is reached; returning earlier could let the
// carrier's owner close it under a write the consumer has not finished. The handshake
// deadline bounds the wait.
func announceVersion(carrier net.Conn) {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		_, _ = io.CopyN(io.Discard, carrier, frameHdrLen+maxFrame)
	}()
	_ = writePreamble(carrier)
	<-drained
}

// classifyListenError maps a policy/bind failure onto a wire ErrorCode. An explicit
// *ErrListen wins; otherwise an address-in-use errno is recognised (it is the one
// condition the consumer can usefully retry) and everything else is CodeBindFailed.
func classifyListenError(err error) (ErrorCode, string) {
	if el, ok := errors.AsType[*ErrListen](err); ok {
		msg := el.Message
		if msg == "" && el.Err != nil {
			msg = el.Err.Error()
		}
		code := el.Code
		if code == CodeOK || !code.known() {
			// A refusal cannot report success, and the consumer rejects undefined codes.
			code = CodeInternal
		}
		return code, msg
	}
	if errors.Is(err, ErrAddrInUse) {
		return CodeAddrInUse, err.Error()
	}
	for _, errno := range errnoAddrInUse {
		if errors.Is(err, errno) {
			return CodeAddrInUse, err.Error()
		}
	}
	return CodeBindFailed, err.Error()
}

// checkBoundIdentity validates the network/address a policy's listener reports before it
// is claimed on the wire. Both are normatively bounded UTF-8, and neither may be empty:
// a consumer must be able to publish the result as a real endpoint.
func checkBoundIdentity(network, address string) error {
	switch {
	case network == "":
		return errors.New("bound network is empty")
	case address == "":
		return errors.New("bound address is empty")
	case len(network) > maxNetworkLen:
		return fmt.Errorf("bound network %q exceeds %d bytes", network, maxNetworkLen)
	case len(address) > maxAddrLen:
		return fmt.Errorf("bound address %q exceeds %d bytes", address, maxAddrLen)
	case !utf8.ValidString(network):
		return errors.New("bound network is not valid UTF-8")
	case !utf8.ValidString(address):
		return errors.New("bound address is not valid UTF-8")
	}
	return nil
}

// safeText bounds and sanitizes diagnostic text this box sends to the consumer. The text
// can originate in a host-supplied policy error, so it is truncated on a rune boundary:
// cutting mid-rune would put invalid UTF-8 on a wire that normatively carries UTF-8.
func safeText(s string, max int) string {
	if len(s) > max {
		s = s[:max]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	if !utf8.ValidString(s) {
		return strings.ToValidUTF8(s, "")
	}
	return s
}

// session runs the relay: one accept loop over the bound listener, one frame read loop
// over the carrier, and two goroutines per relayed connection.
//
// Teardown is authoritative: on cancellation it marks the session closing (so a
// connection accepted in the race window is closed rather than leaked), closes every
// connection and the listener, and sets deadlines on the carrier so ANY goroutine
// blocked writing a frame (e.g. a pump whose consumer stopped reading) is unblocked —
// otherwise wg.Wait could hang forever and the TTL would not be authoritative.
//
// Flow control / head-of-line blocking: each connection has its own credit-based window,
// so the shared read loop NEVER blocks feeding a slow connection. A connection whose
// consumer stalls backpressures only ITSELF — its window closes and its own writes/pump
// block — without head-of-line-blocking the other connections on the shared carrier.
func (s *Server) session(parent context.Context, carrier net.Conn, ln net.Listener, rq *listenRequest, ttl time.Duration) error {
	windows := sessionWindows(receiveWindowMiB(s.ReceiveWindowMiB), rq.ReceiveWindowMiB)
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	var (
		fatal    atomic.Pointer[error] // first terminal cause, if any
		ttlFired atomic.Bool
	)
	setFatal := func(err error) {
		if err != nil {
			fatal.CompareAndSwap(nil, new(err))
		}
	}
	// tearingDown is set once teardown has begun. From then on Serve expires the carrier's
	// deadlines to release its own goroutines, so a carrier read or write that fails is
	// that teardown's doing, not a cause of the session ending. It is judged by timing
	// rather than by error type because carriers do not all report an expired deadline
	// as os.ErrDeadlineExceeded.
	var tearingDown atomic.Bool
	// carrierWriteFailed ends the session for a failed carrier write or a control queue
	// overflow, recording it as the cause unless teardown had already begun.
	carrierWriteFailed := func(err error) {
		if !tearingDown.Load() {
			setFatal(err)
		}
		cancel()
	}
	if ttl > 0 {
		t := time.AfterFunc(ttl, func() {
			s.logf("revln: TTL %s expired — tearing the session down", ttl)
			ttlFired.Store(true)
			cancel()
		})
		defer t.Stop()
	}

	cw := newChanWriter(carrier)
	maxConns := s.maxConns()

	var (
		cmu                   sync.Mutex
		conns                 = map[uint32]*boxConn{}
		closing               bool
		lnClosed              bool
		nextID                atomic.Uint32
		oneShot               atomic.Bool
		wg                    sync.WaitGroup
		closeLnOn             sync.Once
		closeSessionOn        sync.Once
		sessionCloseRequested bool
		sessionCloseStarted   atomic.Bool
		sessionCloseResult    = make(chan error, 1)
	)
	// ctl is the box's control-frame writer. The frame read loop below decides to emit
	// ListenerClosed, SessionClosed and per-connection Resets, and it MUST NOT write any
	// of them inline: a synchronous write from a demultiplexing read loop deadlocks
	// against a peer that is itself blocked writing to us. Everything goes through the
	// queue instead, and the queue's goroutine shares cw with the per-connection senders
	// so frames stay globally serialized.
	ctl := newCtlWriter(cw, carrierWriteFailed)
	defer ctl.stop()

	// closeListener releases the bound address without ending the session: the consumer
	// asked for it (frameCloseListener), or Once took its single connection. Already
	// relayed connections keep running — that is what lets an application drain.
	closeListener := func(reason string) {
		closeLnOn.Do(func() {
			cmu.Lock()
			lnClosed = true
			cmu.Unlock()
			ln.Close()
			ctl.sendThen(frameListenerClosed, controlConnID, []byte(safeText(reason, maxResetReason)), func(err error) {
				if err != nil {
					// The control writer records the failure and ends the session. It is
					// never a clean end: a consumer that completes the close exchange reads
					// ListenerClosed before SessionClosed, and closes only after that.
					s.logf("revln: could not announce listener close: %v", err)
				}
			})
		})
	}

	// reg registers a connection. It returns false if the session is tearing down, the
	// listener has already been released (so the consumer has been told no further
	// connections are coming), the id (after a 2^32 wrap) still collides with a live
	// connection, OR the MaxConns ceiling is reached (backpressure against a connection
	// flood).
	reg := func(bc *boxConn) bool {
		cmu.Lock()
		defer cmu.Unlock()
		if closing || lnClosed {
			return false
		}
		if maxConns > 0 && len(conns) >= maxConns {
			return false
		}
		if _, dup := conns[bc.id]; dup {
			return false
		}
		conns[bc.id] = bc
		return true
	}
	get := func(id uint32) *boxConn {
		cmu.Lock()
		defer cmu.Unlock()
		return conns[id]
	}
	finish := func(id uint32, bc *boxConn) (remaining int, listenerClosed, closeRequested bool) {
		cmu.Lock()
		defer cmu.Unlock()
		if conns[id] == bc { // don't delete a wrapped-id successor
			delete(conns, id)
		}
		return len(conns), lnClosed, sessionCloseRequested
	}
	// finishSession completes the clean shutdown exchange. It runs only once the consumer
	// asked (CloseSession) AND every relayed connection has settled, so reaching it is
	// exactly the condition that makes a subsequent carrier EOF a CLEAN end rather than a
	// vanished peer. The session is cancelled from the writer's completion callback, so
	// SessionClosed is on the wire before teardown expires the carrier's deadlines.
	finishSession := func() {
		closeSessionOn.Do(func() {
			closeListener("session closing")
			sessionCloseStarted.Store(true)
			ctl.sendThen(frameSessionClosed, controlConnID, nil, func(err error) {
				if err != nil && !tearingDown.Load() {
					setFatal(fmt.Errorf("%w: acknowledge session close: %w", ErrSessionClosed, err))
				}
				// Publish the write result before cancellation. On an unbuffered carrier,
				// the consumer can read SessionClosed and close quickly enough for our
				// read loop to observe EOF before this writer goroutine is scheduled
				// again. The read loop waits for this exact result rather than guessing
				// from scheduling order.
				sessionCloseResult <- err
				cancel()
			})
		})
	}

	// A connection has two goroutines (pump + writer). done reaches 0 when both have
	// exited; the last one fully closes the socket and removes the conn — so the socket
	// outlives a half-close (one direction done) but never leaks.
	type connState struct{ done atomic.Int32 }
	finishOne := func(bc *boxConn, st *connState) {
		if st.done.Add(-1) == 0 {
			bc.closeConn() // full close (idempotent) once BOTH directions are done
			remaining, listenerClosed, closeRequested := finish(bc.id, bc)
			if closeRequested && remaining == 0 {
				finishSession()
			} else if listenerClosed && remaining == 0 {
				s.logf("revln: session idle after listener close, awaiting consumer close")
			}
		}
	}

	// recoverConn contains a panic in a per-conn goroutine so a bug cannot crash the host
	// process. It cancels the session to bound the blast radius.
	recoverConn := func(id uint32) {
		if r := recover(); r != nil {
			s.logf("revln: recovered panic in conn %d goroutine: %v — cancelling session", id, r)
			setFatal(fmt.Errorf("revln: panic in conn %d: %v", id, r))
			cancel()
		}
	}
	recoverGo := func(what string) {
		if r := recover(); r != nil {
			s.logf("revln: recovered panic in %s: %v — cancelling session", what, r)
			setFatal(fmt.Errorf("revln: panic in %s: %v", what, r))
			cancel()
		}
	}

	go func() { <-ctx.Done(); ln.Close() }()

	wg.Go(func() {
		defer recoverGo("accept loop")
		for {
			c, err := ln.Accept()
			if err != nil {
				cmu.Lock()
				stopping := closing || lnClosed
				cmu.Unlock()
				if !stopping && ctx.Err() == nil {
					setFatal(fmt.Errorf("revln: accept on bound listener: %w", err))
					cancel()
				}
				return
			}
			// Once: take exactly ONE accepted connection.
			if rq.Once && oneShot.Swap(true) {
				c.Close()
				return
			}
			id := nextConnectionID(&nextID)
			bc := newBoxConn(id, c, cw, ctl, windows, carrierWriteFailed)
			if !reg(bc) {
				// Tearing down, the listener already released, a wrap-collision, or the
				// MaxConns ceiling: drop this connection (its peer sees a closed connection)
				// rather than relay it. Not a session-fatal condition.
				c.Close()
				if rq.Once {
					oneShot.Store(false) // we didn't actually take our one-shot conn
				}
				continue
			}
			s.logf("revln: accept conn %d from %s", id, c.RemoteAddr())
			// The Accept payload carries the box-side peer address so the consumer's
			// conn.RemoteAddr reports the real remote instead of a synthetic id.
			if werr := cw.writeFrame(frameAccept, id, []byte(acceptPeerAddr(c.RemoteAddr()))); werr != nil {
				carrierWriteFailed(fmt.Errorf("revln: carrier write: %w", werr))
				bc.closeConn()
				finish(id, bc)
				return
			}
			st := &connState{}
			st.done.Store(2)
			wg.Go(func() { defer finishOne(bc, st); defer recoverConn(id); bc.writer() })
			wg.Go(func() { defer finishOne(bc, st); defer recoverConn(id); bc.pump() })
			if rq.Once {
				// Our one connection is live; stop accepting and release the bound address
				// now. The session stays up until the consumer ends it.
				closeListener("once: single connection accepted")
				return
			}
		}
	})

	// Read loop: consumer -> box frames. It NEVER writes to the carrier: everything it
	// decides to emit goes through ctl. Tracked by wg and unblocked on teardown via the
	// carrier's read deadline, so a caller that does not immediately close the carrier
	// cannot leak it.
	var (
		readErr  atomic.Pointer[error]
		cleanEOF atomic.Bool
	)
	wg.Go(func() {
		defer recoverGo("read loop")
		defer cancel()
		for {
			typ, id, payload, err := readFrame(carrier)
			if err != nil {
				// EOF is clean ONLY after the close-session protocol completed: the consumer
				// asked with CloseSession, every relayed connection settled, and we answered
				// SessionClosed. An EOF at any other moment means the carrier vanished while
				// the listener or a connection was still live — a session failure, not an
				// orderly end, and reporting it as success would hide a crashed consumer.
				// Serve never closes the carrier, so an EOF is always the peer's doing and is
				// classified first. Any other error once our own teardown has begun is that
				// teardown releasing this read, whatever form the carrier gives it.
				switch {
				case errors.Is(err, io.EOF):
					if sessionCloseStarted.Load() {
						// The peer has stopped sending, and may also have stopped reading
						// (a half-close), leaving SessionClosed unwritable; nothing else
						// would end the session. Expire the write deadline so that write
						// completes or fails now. A frame the carrier has already taken is
						// unaffected, so a nil result still means SessionClosed went out.
						_ = carrier.SetWriteDeadline(time.Now())
						if closeErr := <-sessionCloseResult; closeErr == nil {
							cleanEOF.Store(true)
						}
					} else {
						abrupt := fmt.Errorf("%w: carrier EOF before a clean CloseSession: %w", ErrSessionClosed, err)
						readErr.CompareAndSwap(nil, &abrupt)
					}
				case tearingDown.Load():
				case errors.Is(err, net.ErrClosed), errors.Is(err, os.ErrDeadlineExceeded):
					// Serve does not own the carrier, so an external Close or deadline while
					// the session is live is an abrupt session failure and must remain
					// visible. Once the session is ending anyway, the existing cause stands.
					if ctx.Err() == nil {
						abrupt := fmt.Errorf("%w: carrier read: %w", ErrSessionClosed, err)
						readErr.CompareAndSwap(nil, &abrupt)
					}
				default:
					readErr.CompareAndSwap(nil, new(err))
				}
				return
			}
			if err := checkFrame(typ, id, payload); err != nil {
				setFatal(fmt.Errorf("%w: %w", ErrProtocol, err))
				return
			}
			switch typ {
			case frameData:
				if bc := get(id); bc != nil {
					bc.put(payload)
				}
			case frameFin:
				if bc := get(id); bc != nil {
					bc.recvFinSignal()
				}
			case frameStopSending:
				if bc := get(id); bc != nil {
					bc.recvStopSending()
				}
			case frameReset:
				if bc := get(id); bc != nil {
					bc.recvReset()
				}
			case frameWindowUpdate:
				credit, ok := parseWindowUpdate(payload)
				if !ok {
					setFatal(fmt.Errorf("%w: malformed WindowUpdate", ErrProtocol))
					return
				}
				if bc := get(id); bc != nil {
					bc.windowUpdate(credit)
				}
			case frameCloseListener:
				closeListener("closed by consumer")
			case frameCloseSession:
				// CloseSession implies releasing the listener (PROTOCOL.md §6): the consumer
				// is entitled to send it without a preceding CloseListener, and does exactly
				// that when it had no handed-out connections to drain.
				// Mark the listener closed BEFORE counting connections. An Accept may have
				// returned just before ln.Close; reg observes lnClosed and refuses that
				// race-window conn, so a zero count below cannot become stale.
				closeListener("session closing")
				cmu.Lock()
				sessionCloseRequested = true
				remaining := len(conns)
				cmu.Unlock()
				if remaining == 0 {
					finishSession()
				}
			default:
				// A box->consumer-only type (Accept/Ack/ListenResponse/ListenerClosed) or a
				// second ListenRequest: a conforming consumer never sends these.
				setFatal(fmt.Errorf("%w: consumer sent box-only frame 0x%02x", ErrProtocol, typ))
				return
			}
		}
	})

	<-ctx.Done()
	tearingDown.Store(true)
	cmu.Lock()
	closing = true
	for _, bc := range conns {
		bc.closeConn()
	}
	cmu.Unlock()
	ln.Close()
	// Stop the control writer, then expire the carrier's deadlines. The deadlines are what
	// release ANY goroutine blocked in a carrier write or read — the control writer
	// included — so wg.Wait and the control writer's own exit are both guaranteed to
	// complete. This is precisely why a functional deadline is a carrier requirement.
	ctl.stop()
	_ = carrier.SetWriteDeadline(time.Now()) // unblock any goroutine blocked writing a frame
	_ = carrier.SetReadDeadline(time.Now())  // unblock the read loop (the carrier is not closed here)
	wg.Wait()
	ctl.wait()

	// Classify the end. Order matters: a real failure beats a cancellation, and the
	// read loop's own cancel (which always fires on exit) must never be mistaken for the
	// CALLER cancelling the session — only parent.Err() means that.
	if p := fatal.Load(); p != nil {
		return *p
	}
	if ttlFired.Load() {
		return fmt.Errorf("revln: session TTL %s expired", ttl)
	}
	if p := readErr.Load(); p != nil {
		return fmt.Errorf("revln: carrier read: %w", *p)
	}
	if cleanEOF.Load() {
		return nil // the consumer closed the session
	}
	if err := parent.Err(); err != nil {
		return fmt.Errorf("revln: session canceled: %w", err)
	}
	return nil
}

// nextConnectionID allocates a data connection id, skipping 0 because the native
// protocol reserves it for session control. A wrapped id may still collide with a live
// connection; reg detects and refuses that separate case.
func nextConnectionID(next *atomic.Uint32) uint32 {
	id := next.Add(1)
	if id == controlConnID {
		id = next.Add(1)
	}
	return id
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

// acceptPeerAddr renders the box-side peer address for an Accept frame. Unlike the bound
// address it is a DIAGNOSTIC (it feeds the consumer's RemoteAddr for logs and rate
// limiting), so an address that does not fit the wire bound or is not valid UTF-8 is
// omitted rather than truncated into a different, plausible-looking address. The
// consumer then reports a clearly synthetic address instead of a wrong one.
func acceptPeerAddr(a net.Addr) string {
	s := addrString(a)
	if len(s) > maxAddrLen || !utf8.ValidString(s) {
		return ""
	}
	return s
}
