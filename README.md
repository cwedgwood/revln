<!--
Copyright (C) 2026 cwedgwood
SPDX-License-Identifier: Apache-2.0
-->

# revln — remote `net.Listen` for Go

`revln` is **remote listen**: it lets a program that can only make **outbound**
connections nonetheless **accept inbound** ones, on a remote host, presented as an
ordinary `net.Listener` whose `Accept` yields ordinary `net.Conn` values.

It is the mirror of a reverse dialer. *A reverse dialer dials back over an outbound
channel; revln **listens** back.*

```go
// carrier is any connected net.Conn with working deadlines: a TCP conn, a
// *tls.Conn, or a hijacked HTTP connection (see github.com/cwedgwood/revln/http).
ln, err := revln.Listen(ctx, carrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
if err != nil { /* ... */ }
defer ln.Close()

log.Printf("the box is listening on %s", ln.Addr()) // the ACTUAL bound address

// ln is a real net.Listener. Everything above it just works:
srv := &http.Server{Handler: mux}
go srv.Serve(ln)
...
srv.Shutdown(ctx) // drains correctly — see "Listener.Close semantics"
```

Clients connect to `ln.Addr()` **on the box**. They do not dial the consumer process;
same-host examples can hide this topology.

As with `net.Listen`, port `0` is intentional: it asks the box operating system to
select an available port. `Listener.Addr()` reports the resolved address; no connection
ever uses literal port zero.

## Documentation

Everything you need is in `go doc` and the runnable examples — no source reading
required.

```sh
go doc github.com/cwedgwood/revln                 # the contract: two sides, ownership, errors
go doc github.com/cwedgwood/revln Listen          # consumer side
go doc github.com/cwedgwood/revln Server.Serve    # box side
go doc github.com/cwedgwood/revln/http            # the HTTP carrier adapter
go test -run Example -v ./...                     # every example, actually executed
```

Seventeen **runnable** examples (each with an `// Output:` comment, so CI proves they still
work) cover: the whole library end to end, `net/http` served over the returned listener,
the consumer and box sides separately, ephemeral-port resolution, `Listener.Close`
semantics, the `HalfCloser`/`ResetCloser` extensions, the loopback policy, writing a
custom policy, transport-failure vs local-close, and — for `revln/http` — the full upgrade
with auth middleware, HTTP-over-revln, the three failure layers, handler construction and
cancellation, and the header rules.

The documentation itself is tested: `docs_test.go` fails the build if an exported symbol
loses its doc comment, if a `[DocLink]` stops resolving, or if an entry point loses its
runnable example.

Reference material lives in [PROTOCOL.md](PROTOCOL.md) (normative wire spec — you do not
need it to use the library) and [SECURITY.md](SECURITY.md) (threat model).

## Layering

The repository is deliberately split, and the split is the point.

| package | imports | responsibility |
|---------|---------|----------------|
| `github.com/cwedgwood/revln` | stdlib only, **never `net/http`** | the native reverse-listen protocol over one established `net.Conn` |
| `github.com/cwedgwood/revln/http` | `revln` + `net/http` | **one** carrier adapter: an HTTP/1.1 `101 Switching Protocols` upgrade |

The root package is the product. `revln/http` uses only the root's **exported** API — it
has no access to frames, ids, or any internal. Writing another carrier adapter (QUIC, a
Unix socket, an SSH channel wrapped as a `net.Conn`) requires nothing the HTTP adapter
does not have.

The root package's non-test dependency graph is asserted in CI to contain no `net/http`.

### Consumer (the side that can only dial out)

```go
carrier, err := net.Dial("tcp", "10.0.0.5:8800")   // or tls.Dial, or any net.Conn
ln, err := revln.Listen(ctx, carrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
```

### Box (the side that can bind)

```go
srv := &revln.Server{
    // The ONLY way revln ever binds anything. Fails closed: a nil Listen binds nothing.
    Listen:   revln.LoopbackPolicy(1024, 65535),
    MaxTTL:   10 * time.Minute,
    MaxConns: 64,
}
err := srv.Serve(ctx, carrier)   // carrier: the other end, however you established it
```

`Server` has no HTTP, no auth, and no application knowledge. It performs the listen its
host-supplied `ListenFunc` permits, and relays.

### HTTP carrier (optional)

The examples alias the carrier package to avoid colliding with the standard library:

```go
import revhttp "github.com/cwedgwood/revln/http"
```

```go
// box
h, _ := revhttp.NewHandler(srv, revhttp.HandlerOptions{Context: shutdownCtx})
mux.Handle("/revln", requireAuth(h))   // auth is ordinary HTTP middleware

// consumer
ln, err := revhttp.Listen(ctx, "https://box.example:8443/revln", "tcp", "127.0.0.1:0",
    revhttp.ListenOptions{Header: http.Header{"Authorization": {"Bearer " + tok}}})
```

## The carrier contract

The carrier is any already-connected `net.Conn` that is ordered, reliable and 8-bit
clean — a TCP conn, a `*tls.Conn`, an in-memory `net.Pipe`, a hijacked HTTP connection,
or your own adapter over such a stream.

revln treats the carrier as a byte stream. It makes no promise about the size, number or
boundaries of its `Write` calls, and they may change between releases; an adapter or
relay may split or combine bytes as long as their order is kept.

Written bytes must keep moving. Once `Write` has accepted bytes, the carrier must forward
them towards the peer without revln having to write again, flush or close: many of
revln's frames are answers the peer is waiting for, so a carrier that holds bytes until a
later `Write` stalls the session. Ordinary backpressure is fine, and a successful `Write`
need not mean the peer has received the bytes.

`Close` must unblock any `Read` or `Write` in progress and be safe to call while they
run, as `net.Conn` specifies; `revln.Listen` relies on it to end a session. An adapter
over a transport whose own close does not do this must provide it.

A large queue of unsent bytes can delay later traffic from any relayed connection sharing
that direction: revln cannot reorder bytes it has already handed over, so a small request
written after a bulk transfer waits behind everything queued below revln.

The carrier must implement **functional deadlines**. Both sides use `SetDeadline` to
release a carrier read or write blocked during a cancelled or timed-out handshake, and
`Serve` also uses deadlines to end a session, including on TTL expiry; a carrier that
ignores or rejects deadlines would turn those into permanent hangs. The requirement is therefore checked during setup, not
discovered during teardown:

- `revln.Listen` installs a handshake deadline first. If the carrier rejects it, Listen
  closes the carrier (it owns it) and returns an error matching `revln.ErrNoDeadlines`.
- `revln.Server.Serve` does the same, but does **not** close the carrier — it does not
  own it — and restores a zero deadline before returning.

`Serve` also uses the carrier's deadlines during its own teardown, and always restores a
zero deadline before it returns. Do not rely on a deadline you set on a carrier
surviving a `Serve` call.

A type that wraps a byte stream without deadline support (for example a bare
`ssh.Channel`) is not a carrier as-is; wrap it in a `net.Conn` adapter that implements
`SetDeadline`, `SetReadDeadline` and `SetWriteDeadline` for real.

When a deadline expires, a blocked `Read` or `Write` should fail with an error matching
`os.ErrDeadlineExceeded`, as `net.Conn` specifies. revln recognises the failures its own
teardown causes by when they happen, not by their error, so sessions still end cleanly
over a carrier that reports expiry some other way. A handshake that times out on such a
carrier, though, returns the carrier's own error, which `errors.Is(err,
os.ErrDeadlineExceeded)` does not match. `github.com/coder/websocket`'s `NetConn`
(at version 1.8.16) is one such carrier
([coder/websocket#620](https://github.com/coder/websocket/issues/620)).

## Everything above the listener just works

`Listen` returns a real `net.Listener`, so ordinary code consumes it unchanged:
`http.Server.Serve`, `tls.NewListener`, gRPC, or any Accept loop.

This extends to **HTTP upgrade protocols**. `http.ResponseWriter.Hijack` works over a
relayed connection — what it returns is an ordinary `net.Conn` — so **WebSocket (RFC
6455)**, CONNECT tunnels and any other post-101 byte protocol run over a revln listener
with *no cooperation from revln*. There is no WebSocket support in this repository and
none is needed; the acceptance suite proves it by running a minimal stdlib-only RFC 6455
handshake and bidirectional frame exchange (text, binary, both extended length forms,
ping/pong, closing handshake) over `http.Server.Serve(ln)`.

It composes, too: `revln/http`'s carrier is itself an HTTP hijack, so the tested stack is
a WebSocket over an `http.Server` serving a revln listener whose session runs over a 101
upgrade served by another `http.Server` — two independent hijacks, neither aware of the
other.

## `Listener.Close` semantics

`Close` behaves like closing a real `net.Listener`, and this is load-bearing:

- it stops the **remote** listener and releases the bound address;
- it discards the unaccepted backlog (those peers see a reset, like a real listener
  closing with a non-empty accept queue);
- it unblocks `Accept` with `net.ErrClosed`;
- it **does not touch connections already returned by `Accept`**. The carrier and the
  remote session stay up exactly as long as those connections do, then shut down
  automatically. `Close` itself never blocks.
- it is idempotent: a second `Close` returns nil (unlike `*net.TCPListener`, which
  reports `net.ErrClosed`).

That last point is why `http.Server.Shutdown` drains correctly: `Shutdown` closes the
listener first and *then* waits for in-flight requests.

A **session failure** is different and distinguishable: a TTL expiry, a carrier failure,
or a peer protocol violation aborts every connection, and their `Read`/`Write` report a
cause wrapping `revln.ErrSessionClosed` — never a bare `net.ErrClosed`, which would be
indistinguishable from an orderly local close.

`ListenOptions.DrainTimeout` bounds the post-`Close` drain for applications that may
abandon accepted connections; `Server.MaxTTL` is the backstop on the box side.

## Fidelity

Each relayed connection behaves like an independent TCP `net.Conn` on **both** ends:

- ordered and 8-bit clean;
- independent half-close each way (`HalfCloser.CloseWrite`);
- abortive close / RST (`ResetCloser.ResetClose`);
- the socket error taxonomy — `ErrReset` matches `syscall.ECONNRESET`, `ErrBrokenPipe`
  matches `syscall.EPIPE`, and an address collision matches `syscall.EADDRINUSE`, all via
  `errors.Is`, so code written against kernel sockets keeps working;
- per-connection credit-based flow control, so one stalled connection never
  head-of-line-blocks the others;
- a bounded delivery-ACK flush on `Close` (`ListenOptions.CloseLinger`) that closes the
  classic Write-then-Close data-loss race.

Extras beyond `net.Conn` are reached by type-asserting the accepted conn to `HalfCloser`
or `ResetCloser`, exactly as `*net.TCPConn` exposes `CloseWrite`.

A differential test suite runs each lifecycle scenario against **both** a real loopback
TCP pair (the oracle) and the relay, and asserts the observed outcomes are identical for
the deterministic cases whose kernel behavior is portable.

## Differences from a kernel `net.Conn` / `net.Listener`

These are the places where revln is **not** a drop-in for a kernel socket. Read them
before relying on close-time guarantees or on memory behavior under a stalled peer.

### Close-time delivery is bounded best-effort, not a kernel guarantee

A real `close()` returns immediately and the **kernel** completes delivery in the
background, surviving process exit. revln has no equivalent background agent. `Close`
waits up to `CloseLinger` (default 5s) for the box's delivery `Ack`; if it does not
arrive, `Close` closes anyway and returns `ErrFlushTimeout` — and the bytes **can** be
lost. The `Ack` means "handed to the box's kernel", not "the application read it".

That default has a **cost**: a graceful `Close` normally blocks for one carrier
round-trip while the `Ack` comes back, rather than returning immediately as a kernel
`close()` does. Set `CloseLinger` negative for the prompt, no-wait behavior if your
application does not care whether the last bytes arrived.

### A reset does not discard already-received data

A kernel socket discards its receive buffer on RST. revln delivers bytes the peer sent
*before* the ordered `Reset` and only then reports `ErrReset`. This is deliberate
(ordered framing makes it free and it loses less data), and it is the only intentional
divergence in the read path.

### Failure modes are shared across the session

Per-connection flow control means a slow connection cannot head-of-line-block the
*others*. It does **not** make the connections independent:

- **The carrier is a single point of failure.** If it dies, or the box's TTL expires,
  **every** connection in that session aborts at once. Kernel sockets fail one at a time.
- **A wedged carrier stalls everything.** If the peer stops reading the carrier, a
  per-connection sender can block *inside* a carrier write. Such a connection persists
  (with its goroutine) until `Listener.Close` or the session TTL — like TCP holding data
  at a zero window until its own timeout. This is why a finite `MaxTTL` is the default.
- **The accept backlog is a shared resource.** `ListenOptions.Backlog` counts
  connections, not bytes: beyond it (default 128) a new inbound connection is reset
  rather than queued.
- **The control path is bounded too.** Neither side's frame demultiplexer ever writes to
  the carrier it is reading — that would deadlock against a peer blocked in the mirror
  write — so control frames it raises are queued for a dedicated writer. A peer that
  provokes more than 1024 of them while not reading the carrier ends the session with a
  cause matching `revln.ErrControlOverflow` rather than growing memory or blocking.

### Memory limits

Per session, the worst case is bounded and computable:

| resource | bound |
|----------|-------|
| one frame in flight | 1 MiB (`maxFrame`) |
| receive window, per connection | the receiver's `ReceiveWindowMiB`: 8 MiB by default, 1–16 MiB |
| retained inbound bytes, per connection | twice the local receive window (hard cap) |
| consumer send queue, per connection | 1 MiB, counting bytes inside a carrier write |
| concurrent connections | `Server.MaxConns` (default 256) |
| unaccepted backlog, consumer side | `ListenOptions.Backlog` connections (default 128) |
| queued control frames, per session | 1024, then the session fails |

Both caps count every byte still held, including bytes handed to a socket or carrier
write that has not returned — so a peer that stops reading cannot make a blocked write
hide retained data and admit another window behind it.

`Server.ReceiveWindowMiB` and `ListenOptions.ReceiveWindowMiB` set how much each side
lets the other send on one connection before waiting for credit. Each side advertises
its own value in the handshake; the two can differ. A sender pauses after **one**
uncredited window per connection. Twice the window is only the receiver's hard cap on
retained input, slack for credit races: a peer that exceeds it is reset, and a
conforming peer never reaches it.

A default-configured box session can therefore retain up to `256 × 2 × 8 MiB` = 4 GiB
of inbound data, and normally no more than one window per connection. These are
byte-accounting limits, not preallocations or heap size limits. Lower
`ReceiveWindowMiB` or `MaxConns` if that is too much; a negative `MaxConns` means
unlimited and must be set deliberately. Setting `ReceiveWindowMiB: 1` on both sides
gives 1 MiB windows and a `256 × 2 MiB` = 512 MiB worst case, at the cost of throughput
on high-latency carriers.

### Other differences

- `Addr()` reports the address the **box** bound, which is not reachable from the
  consumer's own host.
- `LocalAddr()` on an accepted conn is that same remote bound address.
- There are no socket options: no `SetLinger`, `SetNoDelay`, `SetReadBuffer`, or
  `SyscallConn`. `ResetClose` is the `SetLinger(0)` equivalent.
- A zero-length `Read` returns `(0, nil)` immediately on an open conn and an error once
  locally closed. Unix TCP behaves the same; Windows TCP may block an empty read, so
  revln deliberately provides one consistent cross-platform behavior here.

## Security

revln provides **no authentication and no transport encryption of its own**. Both are
**carrier** responsibilities.

- `revln.Server` **fails closed**: with a nil `Listen` policy it binds nothing and
  refuses every request. There is no default policy.
- `revln.LoopbackPolicy` binds **loopback only** — never `0.0.0.0`, never a routable
  interface — within an explicit port range. An empty host means `127.0.0.1`, not "all
  interfaces". A requested port of 0 with a range configured does not escape the
  range: the policy scans the range and binds a free port inside it, or reports
  `CodeAddrInUse` if there is none.
- `revhttp.NewHandler` performs **no** authentication. Mounting it without middleware
  is an open relay. It refuses to be constructed with a policy-less `revln.Server`.
- `revln/http` **validates** caller-supplied headers and returns an error — it never
  silently drops one. CR/LF/NUL/control bytes, invalid field names, and any caller-set
  hop-by-hop or framing header the upgrade itself owns (`Connection`, `Upgrade`,
  `Host`, `Content-Length`, `Transfer-Encoding`, `TE`, `Trailer`, `Keep-Alive`,
  `Proxy-Connection`, `Expect`, and others) are rejected. `revhttp.ValidateHeader` is
  the authoritative list — it is the same function `Listen` calls.
- Use an `https://` endpoint (or supply your own encrypted `DialContext`) for anything
  crossing an untrusted network: the credential in the upgrade request and every relayed
  byte after it are otherwise in the clear. TLS verification is enforced; there is no
  "skip verify" convenience.

See [SECURITY.md](SECURITY.md) for reporting.

## Go version

Requires Go 1.26 or newer. CI validates Go 1.26.4 and the current stable release.

## Supported platforms

CI builds and tests on `linux/amd64` and `windows/amd64`, and cross-builds
`windows/{amd64,386}`, `darwin/{arm64,amd64}`, `linux/{386,arm64}`, `freebsd/amd64` and
`plan9/amd64`.

The error sentinels map onto real errnos (`ECONNRESET`, `EPIPE`, `EADDRINUSE`) on every
platform whose `syscall` package defines them — which is every supported platform.

**Plan 9 is not supported.** Its `syscall` package models errors as strings rather than a
numeric errno table, so there is nothing to map onto. The package still *compiles*
there — CI cross-builds `plan9/amd64` to keep that true (`errno_plan9.go`) — but the
sentinels match by identity only; matching Plan 9 error strings would be fragile and is
deliberately not attempted.

## Wire protocol

See [PROTOCOL.md](PROTOCOL.md) for the normative v4 specification: the self-identifying
preamble, the reserved control connection, the listen request/response, the frame mux,
flow control, and the (strict, closed) extension policy.

## Upgrading

Both ends of a session must speak the same native protocol version; there is no
fallback. `ProtocolVersion` 4 (module `v0.3.0` and later) does not interoperate with
version 3 (`v0.1.0`, `v0.2.0`). A mismatch fails at once with a `*revln.VersionError`
naming both versions, or, over `revln/http`, with a `426` whose `Upgrade` header names
the token the endpoint speaks (`revln/4`). Upgrade both ends together.

If revln also carries the path you use to manage the far end, so that a failed upgrade
would cut you off, stage the cutover: install the new build on the far end alongside
the old one, switch both sides, and have the far end roll back automatically if no
consumer reconnects within a bound you choose.

Use keyed struct literals for `Server`, `ListenOptions` and the `revln/http` option
types. They gain fields as the API grows; positional literals stop compiling when that
happens.

## Status

Pure standard library, zero external module dependencies. Until a 1.0 release, a minor release
may change the API or the wire protocol; incompatible wire changes always bump
`ProtocolVersion` and are called out in the release tag.

## License

Licensed under the **Apache License, Version 2.0** (`Apache-2.0`). See
[LICENSE](LICENSE) for the full text, which governs.

In short:

- **Permissive.** You may use, modify and distribute this software, including inside
  closed-source and commercial products.
- **Notices.** Keep the copyright, license and attribution notices, include a copy of
  the license with any redistribution, and mark files you changed.
- **Patents.** Contributors grant an explicit patent license covering their
  contributions; it terminates for anyone who brings patent litigation alleging that
  this software infringes.
- **Trademarks.** No trademark rights are granted.
- **As is.** No warranty, and liability is limited, as stated in the license.
