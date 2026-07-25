// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"errors"
	"fmt"
	"net"
)

// Error taxonomy for the relayed net.Conn surface. These mirror the errors a real TCP
// net.Conn surfaces so a consumer can branch the same way it would on a kernel socket:
//
//	io.EOF                    clean peer FIN on the read side (not defined here)
//	ErrReset                  peer/relay RST — "connection reset by peer" (ECONNRESET)
//	ErrBrokenPipe             writing after the peer closed its read side (EPIPE)
//	net.ErrClosed             this end already closed the conn locally (not defined here)
//	os.ErrDeadlineExceeded    a read/write deadline elapsed (a timeout net.Error)
//	ErrFlushTimeout           Close's bounded delivery wait elapsed
//
// ErrReset and ErrBrokenPipe implement net.Error (Timeout()==false, Temporary()==false)
// so code that type-switches on net.Error behaves as it would against a real socket, and
// they also match the corresponding syscall errno (see errno_*.go) on every platform
// where the standard library defines one.

// connError is a small net.Error implementation for the reset/broken-pipe sentinels.
// The sentinels are pointer values so errors.Is matches by identity; errnos adds the
// portable syscall errno each one stands in for.
type connError struct {
	msg     string
	timeout bool
	errnos  []error
}

type addrInUseError struct{ err error }

func (e *addrInUseError) Error() string { return e.err.Error() }
func (e *addrInUseError) Unwrap() error { return e.err }
func (e *addrInUseError) Is(target error) bool {
	if target == ErrAddrInUse {
		return true
	}
	for _, errno := range errnoAddrInUse {
		if errors.Is(errno, target) {
			return true
		}
	}
	return false
}

func normalizeAddrInUse(err error) error {
	for _, errno := range errnoAddrInUse {
		if errors.Is(err, errno) {
			return &addrInUseError{err: err}
		}
	}
	return err
}

func (e *connError) Error() string   { return e.msg }
func (e *connError) Timeout() bool   { return e.timeout }
func (e *connError) Temporary() bool { return false }

// Is makes the sentinel match the kernel errno it emulates, so code written against
// real sockets (errors.Is(err, syscall.ECONNRESET)) keeps working over a relayed conn.
// On platforms whose syscall package does not define these errnos (plan 9), errnos is
// empty and only identity matching applies.
func (e *connError) Is(target error) bool {
	for _, errno := range e.errnos {
		if errors.Is(errno, target) {
			return true
		}
	}
	return false
}

var (
	// ErrReset is returned by Read/Write when the connection was reset (an abortive
	// close / RST from the peer or the relay). Analogous to ECONNRESET, and matched by
	// errors.Is(err, syscall.ECONNRESET). On a PEER reset, bytes the peer sent before the
	// (ordered) RST are still delivered by Read first, then ErrReset — friendlier than a
	// kernel socket, which discards the receive buffer on RST. A LOCAL abortive close
	// (ResetClose / Close-with-unread) discards our buffers.
	ErrReset error = &connError{msg: "revln: connection reset by peer", errnos: errnoReset}

	// ErrBrokenPipe is returned by Write after the peer GRACEFULLY closed its read half
	// (a StopSending). Analogous to EPIPE, and matched by errors.Is(err, syscall.EPIPE):
	// the bytes cannot be delivered because the far side will not read them. (An abortive
	// peer close/RST surfaces as ErrReset instead — Write prioritizes reset over
	// broken-pipe.)
	ErrBrokenPipe error = &connError{msg: "revln: write to a peer that closed its read side (broken pipe)", errnos: errnoBrokenPipe}

	// ErrProtocol is the terminal cause surfaced by Accept and by an aborted conn when a
	// session was torn down because the peer sent a malformed or out-of-spec frame
	// (unknown type, a control frame on a data connID, a control frame carrying a
	// payload, or a bad WindowUpdate). It signals a peer bug or a version/implementation
	// mismatch, not a normal close.
	ErrProtocol error = &connError{msg: "revln: protocol violation from peer"}
)

// ErrFlushTimeout is returned by a relayed conn's Close when the bounded flush window
// (ListenOptions.CloseLinger) elapsed before the box confirmed delivery of that
// connection's outbound bytes + FIN to its local peer — e.g. a stalled or vanished
// peer. The connection is still fully closed; the error only reports that end-to-end
// delivery could NOT be confirmed within the bound. Callers that don't care may ignore
// it, exactly as with the prompt (CloseLinger < 0) behavior.
var ErrFlushTimeout = errors.New("revln: close flush not confirmed within linger")

// ErrRemoteClosed is returned by Listener.Accept once the REMOTE listener stopped
// accepting on its own — the box released the bound address because the session's Once
// connection was taken, or the host's policy closed it. It is distinct from the
// consumer's own Listener.Close (which yields net.ErrClosed), but it also satisfies
// errors.Is(err, net.ErrClosed) so an ordinary `for { Accept() }` loop that checks for
// net.ErrClosed terminates cleanly either way.
var ErrRemoteClosed error = &remoteClosedError{}

type remoteClosedError struct{ reason string }

func (e *remoteClosedError) Error() string {
	if e.reason == "" {
		return "revln: remote listener stopped accepting"
	}
	return "revln: remote listener stopped accepting: " + e.reason
}

func (e *remoteClosedError) Is(target error) bool {
	return target == net.ErrClosed || target == ErrRemoteClosed
}

// ErrSessionClosed is the cause reported by a relayed conn's Read/Write when the whole
// session died underneath it — the carrier failed, the box's TTL expired, or the peer
// committed a protocol violation. It is deliberately distinct from net.ErrClosed (which
// means "this end closed this conn") so an application can tell a local close from a
// transport failure. The specific reason is wrapped: use errors.Unwrap or errors.Is.
var ErrSessionClosed = errors.New("revln: session terminated")

// ErrNoDeadlines is returned by [Listen] and [Server.Serve] when the carrier does not
// implement the [net.Conn] deadline contract — SetDeadline returned an error.
//
// Functional deadlines are a HARD requirement, not a nicety: handshake cancellation and
// session teardown both rely on expiring a deadline to release goroutines blocked in a
// carrier read or write. A carrier that silently ignores or rejects deadlines would turn
// a cancelled context or an expired TTL into a permanent hang, so the condition is
// detected during setup, before any session state exists.
//
// [Listen] owns its carrier and closes it in this case; [Server.Serve] does not own its
// carrier and leaves it open (restoring a zero deadline if it can) for the caller to
// deal with.
var ErrNoDeadlines = errors.New("revln: carrier does not support deadlines")

// ErrorCode is the machine-readable result of a remote listen request. It travels in
// the ListenResponse control frame and is surfaced to the consumer inside a
// *ListenError.
type ErrorCode uint8

// Remote listen result codes. CodeOK means the box bound the address; every other value
// means it did not, and the session ends.
const (
	CodeOK                 ErrorCode = 0 // the address was bound; the response carries the actual bound address
	CodeAddrInUse          ErrorCode = 1 // the requested address is already in use on the box (retryable with another address)
	CodeDenied             ErrorCode = 2 // the box's listen policy refused the request (range, network, host, or no policy configured)
	CodeBindFailed         ErrorCode = 3 // bind failed for another reason (permission, resource exhaustion)
	CodeUnsupportedNetwork ErrorCode = 4 // the box does not support the requested network
	CodeInternal           ErrorCode = 5 // the box hit an internal error
)

// known reports whether the code is one this version of the protocol defines. A
// consumer rejects an unknown code as a protocol violation rather than guessing at its
// meaning: an undefined result is not a refusal it can classify.
func (c ErrorCode) known() bool {
	switch c {
	case CodeOK, CodeAddrInUse, CodeDenied, CodeBindFailed, CodeUnsupportedNetwork, CodeInternal:
		return true
	default:
		return false
	}
}

// String returns a short human-readable description of the code, e.g. "address in use".
// It is what a *ListenError falls back to when the box supplied no message.
func (c ErrorCode) String() string {
	switch c {
	case CodeOK:
		return "ok"
	case CodeAddrInUse:
		return "address in use"
	case CodeDenied:
		return "denied by policy"
	case CodeBindFailed:
		return "bind failed"
	case CodeUnsupportedNetwork:
		return "unsupported network"
	case CodeInternal:
		return "internal error"
	default:
		return fmt.Sprintf("unknown code %d", uint8(c))
	}
}

// ErrAddrInUse is the retry signal: the box could not bind because the requested
// address is already in use there. It is the one condition a consumer normally branches
// on (pick another address and re-Listen). A *ListenError with CodeAddrInUse matches it,
// and also matches syscall.EADDRINUSE where the standard library defines that errno.
var ErrAddrInUse = errors.New("revln: remote address already in use on the box")

// ErrDenied means the box's listen policy refused the request outright — the address or
// network is outside what the host permits, or the host configured no policy at all
// (which fails closed). Retrying with the same address will not help.
var ErrDenied = errors.New("revln: remote listen denied by box policy")

// ListenError is the typed failure returned by Listen when the box refused or could not
// perform the requested listen. Code is machine-readable; Message is the box's
// diagnostic text.
//
// errors.Is(err, ErrAddrInUse) and errors.Is(err, ErrDenied) work as expected, as does
// errors.Is(err, syscall.EADDRINUSE) on platforms that define it.
type ListenError struct {
	// Code is the machine-readable result. Branch on it, or on the ErrAddrInUse /
	// ErrDenied sentinels via errors.Is.
	Code ErrorCode
	// Network is the network the consumer requested, as sent ("tcp", "tcp4", ...).
	Network string
	// Address is the address the consumer requested, as sent. It is NOT a bound address:
	// on failure nothing was bound.
	Address string
	// Message is the box's own diagnostic text, e.g. "port 30000 outside allowed range
	// 20000-20010". It may be empty, in which case Error falls back to Code.
	Message string
}

// Error implements error, naming the requested network and address and the box's reason.
func (e *ListenError) Error() string {
	msg := e.Message
	if msg == "" {
		msg = e.Code.String()
	}
	return fmt.Sprintf("revln: remote listen %s %s: %s", e.Network, e.Address, msg)
}

// Is makes errors.Is match the sentinel that corresponds to this error's Code —
// ErrAddrInUse (and syscall.EADDRINUSE where defined) for CodeAddrInUse, ErrDenied for
// CodeDenied and CodeUnsupportedNetwork — so callers can branch without a type
// assertion.
func (e *ListenError) Is(target error) bool {
	switch e.Code {
	case CodeAddrInUse:
		if target == ErrAddrInUse {
			return true
		}
		for _, errno := range errnoAddrInUse {
			if errors.Is(errno, target) {
				return true
			}
		}
	case CodeDenied, CodeUnsupportedNetwork:
		return target == ErrDenied
	}
	return false
}
