// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

// Package revln is remote net.Listen: it lets a program that can only make OUTBOUND
// connections nonetheless ACCEPT inbound ones, on a remote host, presented as an
// ordinary [net.Listener] whose Accept yields ordinary [net.Conn] values.
//
// It is the mirror image of a reverse dialer. A reverse dialer dials back over an
// outbound channel; revln LISTENS back.
//
// # The two sides
//
// A session always has exactly two sides, joined by ONE carrier — any already-connected
// [net.Conn] that is ordered, reliable, 8-bit clean, and supports functional deadlines
// (see "Carriers").
//
//   - The CONSUMER is the side that can only dial out. It calls [Listen] with its end of
//     the carrier and the network/address it wants bound on the far side, and gets a
//     [Listener].
//   - The BOX is the side that can bind. It calls [Server.Serve] with the other end of
//     the carrier. It binds only what its host-supplied [ListenFunc] policy permits, and
//     relays every connection accepted there back to the consumer.
//
// Neither side needs to know anything about the other beyond the carrier.
//
// # Quick start
//
// Both sides, complete. In production they are on different machines and the carrier is
// whatever transport you already trust; here [net.Pipe] stands in, which also
// demonstrates that the carrier really can be any net.Conn.
//
//	consumerCarrier, boxCarrier := net.Pipe()
//
//	// ---- box side: bind on request, relay what arrives -----------------------
//	box := &revln.Server{
//		Listen: revln.LoopbackPolicy(0, 0), // loopback only; REQUIRED, fails closed
//		MaxTTL: 10 * time.Minute,
//	}
//	go func() {
//		defer boxCarrier.Close() // Serve does NOT own the box carrier
//		if err := box.Serve(ctx, boxCarrier); err != nil {
//			log.Printf("revln box session: %v", err)
//		}
//	}()
//
//	// ---- consumer side: get a net.Listener for a port on the BOX -------------
//	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
//	if err != nil {
//		return err // see "Error handling" below
//	}
//	defer ln.Close()
//
//	log.Printf("a client on the box should connect to %s", ln.Addr())
//
//	for {
//		c, err := ln.Accept() // c is an ordinary net.Conn
//		if err != nil {
//			return err
//		}
//		go handle(c) // handle must Close c
//	}
//
// As with [net.Listen], port 0 asks the box operating system to select an available
// port. [Listener.Addr] reports the resolved address; no connection uses literal port
// zero.
//
// See the runnable examples for working versions of this, of serving net/http over the
// result, and of each error branch.
//
// # Everything above the listener just works
//
// [Listen] returns a real [net.Listener], so ordinary code consumes it unchanged and
// needs no revln knowledge at all:
//
//	srv := &http.Server{Handler: mux}
//	go srv.Serve(ln)     // ordinary net/http
//	...
//	srv.Shutdown(ctx)    // drains correctly; see "Ownership and lifetimes"
//
// The same applies to tls.NewListener, gRPC, or any other Accept loop.
//
// This extends to HTTP UPGRADE protocols. http.ResponseWriter.Hijack works over a
// relayed connection, because what it hands back is an ordinary net.Conn, so WebSocket
// (RFC 6455), HTTP/1.1 CONNECT tunnels and any other post-upgrade byte protocol run over
// a revln listener with NO cooperation from this package — there is no WebSocket support
// here, and none is needed:
//
//	func wsHandler(w http.ResponseWriter, r *http.Request) {
//		conn, brw, err := w.(http.Hijacker).Hijack() // conn is a net.Conn
//		if err != nil {
//			return
//		}
//		defer conn.Close()
//		conn.SetDeadline(time.Time{}) // the upgraded protocol owns the deadlines now
//		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\n...\r\n\r\n")
//		brw.Flush()
//		// ... speak frames on conn, reading via brw.Reader ...
//	}
//
// Two rules apply exactly as they do against a kernel socket: read buffered bytes
// through the bufio.ReadWriter that Hijack returns (net/http may already have read past
// the request), and clear the deadlines net/http set for header parsing. The runnable
// Example_httpHijack shows both. The hijacked connection is the same relayed connection,
// so it still implements [HalfCloser] and [ResetCloser].
//
// # Ownership and lifetimes
//
// Who owns and closes what is deliberately explicit:
//
//   - The CARRIER passed to [Listen] is owned by the returned [Listener]. Listen closes
//     it if it returns an error, and the Listener closes it when the session ends. Do not
//     close it yourself.
//   - The CARRIER passed to [Server.Serve] is NOT owned by Serve; the caller that
//     established it closes it. Serve only sets deadlines on it to unblock its own
//     goroutines during teardown.
//   - The [net.Listener] a [ListenFunc] returns is owned by [Server.Serve] for the
//     session's lifetime and is always closed before Serve returns.
//   - Each [net.Conn] from [Listener.Accept] is owned by the CALLER and must be Closed,
//     exactly like a conn from a kernel listener. Abandoning one keeps the session alive
//     (see [ListenOptions.DrainTimeout] and [Server.MaxTTL], which bound that).
//   - [Listener.Close] is a net.Listener close, not a session kill: it stops the remote
//     listener and releases the bound address, but leaves already-accepted conns working.
//     The session ends by itself once they finish. That is precisely what lets
//     http.Server.Shutdown drain.
//
// # Error handling
//
// Setup errors from [Listen], in the order worth branching on:
//
//   - errors.Is(err, [ErrAddrInUse]) — the box could not bind because the address is
//     taken there. The one retryable case: pick another address and call Listen again.
//     It also matches syscall.EADDRINUSE.
//   - errors.Is(err, [ErrDenied]) — the box's policy refused the request. Retrying the
//     same address will not help.
//   - a *[ListenError] — the typed form of both of the above, carrying a machine-readable
//     [ErrorCode] and the box's diagnostic Message.
//   - errors.Is(err, [ErrNotRevln]) — the carrier is connected to something that does not
//     speak this protocol at all.
//   - a *[VersionError] — the peer speaks a different native protocol version.
//
// Errors from [Listener.Accept]:
//
//   - errors.Is(err, net.ErrClosed) — YOU closed the listener. Stop the loop.
//   - errors.Is(err, [ErrRemoteClosed]) — the BOX stopped accepting (its Once connection
//     was taken, or its host closed the listener). This also matches net.ErrClosed, so a
//     plain check for net.ErrClosed correctly terminates the loop either way.
//   - errors.Is(err, [ErrSessionClosed]) — the session died: carrier failure, TTL expiry,
//     or a peer protocol violation. Deliberately distinct from a local close. A peer that
//     floods control frames while refusing to read the carrier also lands here, with a
//     cause matching [ErrControlOverflow].
//
// Errors from an accepted conn's Read/Write mirror a kernel socket:
//
//	io.EOF                    the peer closed its write half
//	ErrReset                  reset by the peer (matches syscall.ECONNRESET)
//	ErrBrokenPipe             the peer closed its read half (matches syscall.EPIPE)
//	net.ErrClosed             YOU closed this conn
//	os.ErrDeadlineExceeded    a deadline elapsed (a timeout net.Error)
//	ErrSessionClosed          the whole session died under this conn
//	ErrFlushTimeout           Close's bounded delivery wait elapsed
//
// Setup can also fail with errors.Is(err, [ErrNoDeadlines]) — the carrier does not
// implement the deadline contract described under "Carriers".
//
// # Carriers
//
// Establishing — and authenticating, and encrypting — the carrier is deliberately NOT
// this package's job. Hand it a *net.TCPConn, a *tls.Conn, a hijacked HTTP connection,
// or an in-memory [net.Pipe]: whatever your deployment already trusts.
//
// One requirement is HARD: the carrier must implement FUNCTIONAL DEADLINES. Both sides
// release goroutines blocked in a carrier read or write by expiring a deadline — that is
// how a cancelled handshake, an expired TTL and an ordinary teardown all complete — so a
// carrier that ignores or rejects SetDeadline would hang instead. Both [Listen] and
// [Server.Serve] install a deadline during setup and fail fast with [ErrNoDeadlines] if
// the carrier refuses, rather than discovering it during teardown. Listen owns its
// carrier and closes it in that case; Serve does not own its carrier and leaves it open,
// restoring a zero deadline. A byte-stream type without deadline support (a bare
// ssh.Channel, say) needs a net.Conn adapter that really implements them.
//
// Listen and Serve write to the carrier in whole units: each Write carries the preamble
// or one or more complete frames, and none is larger than 32,777 bytes. A carrier that
// maps each Write to a message of its own, such as a WebSocket adapter, keeps frames
// whole by not splitting Writes. Correctness does not depend on it: the carrier is read
// as a byte stream.
//
// An expired deadline should fail blocked I/O with an error matching
// os.ErrDeadlineExceeded, as [net.Conn] specifies. Teardown does not depend on it: revln
// recognises the failures its own teardown causes by when they happen, not by their
// error. A handshake timeout, however, is reported with the carrier's own error.
//
// The subpackage [github.com/cwedgwood/revln/http] provides one ready-made carrier: a
// standard HTTP/1.1 "101 Switching Protocols" upgrade, so the box side mounts as an
// ordinary http.Handler behind ordinary HTTP middleware auth. It is built entirely on
// this package's exported API, and is therefore also the worked example for writing your
// own carrier adapter.
//
// # Fidelity
//
// Each relayed connection behaves like an independent TCP net.Conn on BOTH ends: ordered
// and 8-bit clean; independent half-close in each direction ([HalfCloser.CloseWrite]);
// abortive close / RST ([ResetCloser.ResetClose]); the socket error taxonomy above,
// matched by errors.Is against the real syscall errnos; per-conn credit-based flow
// control so one stalled connection never head-of-line-blocks the others; and a bounded
// delivery-ACK flush on Close (see [ListenOptions.CloseLinger]) that closes the classic
// Write-then-Close data-loss race.
//
// Extras beyond net.Conn are reached by type-asserting the accepted conn to [HalfCloser]
// or [ResetCloser], exactly as *net.TCPConn exposes CloseWrite.
//
// Where revln is NOT a drop-in for a kernel socket — close-time delivery being bounded
// best-effort, the carrier being a shared failure domain, and the memory bounds — is
// documented in README.md under "Differences from a kernel net.Conn / net.Listener".
// Read it before relying on close-time delivery guarantees.
//
// # Security
//
// revln provides NO authentication and NO transport encryption of its own; both are
// carrier responsibilities. A [Server] with a nil Listen policy FAILS CLOSED and binds
// nothing. [LoopbackPolicy] is the safe default policy: loopback only, never 0.0.0.0,
// within an explicit port range. See SECURITY.md for the threat model.
//
// # Wire protocol
//
// See PROTOCOL.md for the normative v4 specification: the self-identifying preamble, the
// reserved control connection, the listen request/response, the frame mux, flow control,
// and the extension policy. You do not need any of it to use this package.
//
// # Go version
//
// Requires Go 1.26 or newer. CI validates Go 1.26.4 and the current stable release.
package revln
