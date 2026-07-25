// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

// Package http carries a [github.com/cwedgwood/revln] session over a standard
// HTTP/1.1 "101 Switching Protocols" upgrade.
//
// It is ONE carrier adapter, not the product. It imports the root revln package and uses
// only that package's exported API — it has no access to, and no knowledge of, the
// native frame format. The root package does not import this one. If HTTP is not how you
// want to reach your box, write another adapter the same way; this package is the worked
// example.
//
// # What each side does
//
//   - The BOX mounts [NewHandler]'s result as an ordinary http.Handler, behind whatever
//     authentication middleware it already uses. On a conforming upgrade request the
//     handler hijacks the connection and hands it to [revln.Server.Serve].
//   - The CONSUMER calls [Listen] with the endpoint URL. It dials, performs the upgrade,
//     and runs [revln.Listen] over the upgraded connection, returning a
//     [*revln.Listener] — a real [net.Listener].
//
// # Quick start
//
// The examples alias this package to avoid colliding with the standard library:
//
//	import revhttp "github.com/cwedgwood/revln/http"
//
// Box:
//
//	h, err := revhttp.NewHandler(
//		&revln.Server{
//			Listen: revln.LoopbackPolicy(1024, 65535), // REQUIRED; fails closed
//			MaxTTL: 10 * time.Minute,
//		},
//		revhttp.HandlerOptions{Context: shutdownCtx},
//	)
//	if err != nil {
//		return err
//	}
//	mux.Handle(revhttp.DefaultPath, requireAuth(h)) // auth is YOUR middleware
//
// Consumer:
//
//	ln, err := revhttp.Listen(ctx, "https://box.example:8443/revln", "tcp", "127.0.0.1:0",
//		revhttp.ListenOptions{
//			Header: http.Header{"Authorization": {"Bearer " + token}},
//		})
//	if err != nil {
//		return err
//	}
//	defer ln.Close()
//
//	// ln is an ordinary net.Listener. Serve HTTP over it, or gRPC, or TLS.
//	http.Serve(ln, mux)
//
// See the runnable examples for working versions of both, including the auth middleware
// and the error branches.
//
// # Authentication and confidentiality are yours
//
// This package adds neither, deliberately. It only makes both easy to attach with the
// tools you already have:
//
//   - AUTHENTICATION is ordinary HTTP. Send credentials with [ListenOptions.Header] and
//     wrap [NewHandler]'s result in ordinary middleware. The handler itself authenticates
//     nothing: mounting it unwrapped is an open relay, and anyone who can reach it can
//     make the box bind whatever its revln policy permits.
//   - CONFIDENTIALITY is ordinary HTTPS. Use an https:// endpoint, or supply your own
//     [ListenOptions.DialContext] returning an encrypted conn. Over a plain http://
//     endpoint the credential in the upgrade request and every relayed byte after it are
//     in the clear. TLS certificate verification is enforced; there is no skip-verify
//     convenience. The built-in https path also forces ALPN to "http/1.1", because what
//     it writes straight after the handshake is a raw HTTP/1.1 Upgrade request.
//
// A caller-supplied [ListenOptions.DialContext] OWNS the transport, and that ownership is
// total: it is used for http:// and https:// alike, [ListenOptions.TLSConfig] is ignored,
// and an https:// endpoint does NOT wrap what it returns in TLS. A plain dialer behind an
// https:// URL therefore speaks cleartext. Whatever it returns must already be suitable
// for a raw HTTP/1.1 exchange — for encryption, return an already-handshaken *tls.Conn
// that negotiated "http/1.1" or no ALPN at all.
//
// Caller-supplied headers are VALIDATED, never silently dropped: an invalid field name, a
// value containing CR/LF/NUL or another control byte, or a hop-by-hop or framing header
// the upgrade itself owns makes [Listen] return an error before it dials. See
// [ValidateHeader].
//
// # Ownership and lifetimes
//
//   - [Listen] owns the connection it dials. It closes it on failure, and the returned
//     [revln.Listener] closes it when the session ends. Close the Listener, not the conn.
//   - [revln.Listener.Close] behaves exactly as it does in the root package: it stops the
//     remote listener and releases the bound address, but leaves already-accepted conns
//     working, and the upgraded connection stays up until they finish.
//   - The handler owns each hijacked connection for the life of its session and closes it
//     when [revln.Server.Serve] returns.
//   - [HandlerOptions.Context] is the ONLY way to cancel in-flight sessions.
//     http.Server.Shutdown does NOT own hijacked connections: once the handler hijacks,
//     the server stops tracking that connection and will neither wait for it nor close
//     it. Pass the context your shutdown path cancels, or sessions outlive your server.
//
// # Error handling
//
// [Listen] fails in three distinguishable layers, outermost first:
//
//   - LOCAL validation — a malformed endpoint, or a header rejected by [ValidateHeader].
//     Nothing was dialed.
//   - HTTP/upgrade — a *[UpgradeError]. StatusCode and Body carry what the endpoint said,
//     so a 401 from your auth middleware arrives intact; Detail explains a 101 that did
//     not actually offer this protocol.
//   - NATIVE revln — the root package's typed errors pass straight through, unflattened:
//     errors.Is(err, [revln.ErrAddrInUse]), errors.Is(err, [revln.ErrDenied]), and
//     *[revln.ListenError] all behave exactly as they do without the HTTP hop.
//
// Everything after setup — Accept, and the accepted conns — is the root package's
// surface; see its documentation for that error taxonomy.
//
// # HTTP upgrade protocols nest
//
// The connection this package hands to revln is itself the product of an HTTP hijack —
// and that composes. An application serving the returned [revln.Listener] can hijack
// again and run a WebSocket (RFC 6455), a CONNECT tunnel, or any other post-101 byte
// protocol, with no support from either revln or this package. The full stack, outermost
// first:
//
//	an RFC 6455 WebSocket
//	  over an ordinary http.Server
//	    serving a *revln.Listener
//	      whose session runs over this package's 101 upgrade carrier
//	        served by ANOTHER ordinary http.Server
//
// Two independent hijacks, neither aware of the other. No WebSocket-specific support is
// present in either package, and none is needed.
//
// # The upgrade itself
//
// The token is [UpgradeProtocol], which embeds the native protocol version, so a peer
// speaking a different version is rejected by the HTTP layer with 426 Upgrade Required
// before either side sends a frame. The handler validates the request method, the
// Connection and Upgrade tokens, and the absence of a request body; it knows nothing
// about what flows afterwards.
package http
