// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bufio"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cwedgwood/revln"
)

// UpgradeProtocol is the HTTP Upgrade token this package negotiates. It embeds the
// native revln protocol version, so an endpoint speaking a different version is rejected
// by the HTTP layer with 426 before either side sends a frame — the upgrade is
// self-identifying and versioned in its own right.
//
// It is a constant so it cannot be mutated at run time; TestUpgradeProtocolIsVersioned
// asserts it stays in step with revln.ProtocolVersion.
const UpgradeProtocol = "revln/3"

// Compile-time guard, both directions: bumping revln.ProtocolVersion without bumping the
// token above would silently let two incompatible versions negotiate a successful
// upgrade. A typed-constant subtraction that goes out of range is a compile error, so
// these two lines pin the version to exactly 3.
const (
	_ = uint8(revln.ProtocolVersion - 3) // fails to compile if ProtocolVersion < 3
	_ = uint8(3 - revln.ProtocolVersion) // fails to compile if ProtocolVersion > 3
)

// DefaultPath is the conventional mount point for the box handler. It is only a
// convention: the client takes the path from the endpoint URL.
const DefaultPath = "/revln"

// DefaultHandshakeTimeout bounds the HTTP upgrade exchange (request write + response
// read) when ctx carries no earlier deadline.
const DefaultHandshakeTimeout = 30 * time.Second

// ListenOptions configures the HTTP upgrade carrier and the revln session it carries.
// The zero value is valid.
type ListenOptions struct {
	// Header carries extra request headers and is the sole mechanism for authenticating
	// to the box — set whatever scheme the host expects, e.g.
	//
	//	Header: http.Header{"Authorization": {"Bearer " + token}}
	//
	// Values are VALIDATED, never silently sanitized: an invalid field name, a value
	// containing CR/LF/NUL or another control byte, or a hop-by-hop/framing header the
	// upgrade owns (Connection, Upgrade, Content-Length, Transfer-Encoding, Host, ...)
	// makes Listen return an error. See ValidateHeader.
	//
	// Headers travel in the clear unless the endpoint is https:// (or DialContext returns
	// an encrypted conn). Use TLS for any credential.
	Header http.Header

	// DialContext, if set, establishes the raw transport instead of the default dialer.
	// It is used for BOTH http:// and https:// endpoints, and TLSConfig is ignored — you
	// own the transport completely, including its confidentiality.
	//
	// What it returns MUST already be an appropriate transport for a raw HTTP/1.1
	// exchange: this package writes an HTTP/1.1 Upgrade request onto it as-is. In
	// particular an https:// endpoint does NOT wrap a custom conn in TLS; if you want
	// encryption with a custom dialer, return an already-handshaken *tls.Conn (negotiating
	// "http/1.1", or no ALPN at all — never "h2").
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// TLSConfig configures the TLS handshake for an https:// endpoint when DialContext is
	// nil. A nil TLSConfig uses secure defaults with ServerName taken from the endpoint.
	// NextProtos is always overridden to offer only "http/1.1": the bytes that follow the
	// handshake are a raw HTTP/1.1 Upgrade request, so negotiating "h2" would be wrong.
	TLSConfig *tls.Config

	// HandshakeTimeout bounds the HTTP upgrade exchange when ctx has no earlier deadline.
	// 0 selects DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration

	// Session configures the revln session that runs over the upgraded connection (TTL,
	// Once, CloseLinger, Backlog, DrainTimeout). See revln.ListenOptions.
	Session revln.ListenOptions
}

// UpgradeError reports an HTTP-level failure of the upgrade: the endpoint answered
// something other than 101, or answered 101 without the expected tokens.
type UpgradeError struct {
	// StatusCode is the HTTP status the endpoint returned. It is the code your own
	// middleware produced for an auth failure (401/403), 404 for a wrong path, 405 for a
	// wrong method, 426 when the endpoint speaks a different protocol version, or 101
	// when the upgrade itself was malformed (see Detail).
	StatusCode int
	// Status is the full status line text, e.g. "401 Unauthorized".
	Status string
	// Body is the response body, truncated to 4096 bytes, so a diagnostic from your
	// middleware reaches the caller intact. Empty for a 101.
	Body string
	// Detail explains a malformed 101: a missing or wrong Upgrade or Connection token.
	// Empty when StatusCode is not 101.
	Detail string
}

// Error implements error, preferring Detail (a malformed 101), then the response body,
// then the bare status.
func (e *UpgradeError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("revln/http: upgrade failed (HTTP %d): %s", e.StatusCode, e.Detail)
	}
	if e.Body != "" {
		return fmt.Sprintf("revln/http: upgrade failed: HTTP %s: %s", e.Status, e.Body)
	}
	return "revln/http: upgrade failed: HTTP " + e.Status
}

// maxErrBody bounds how much of a non-101 error body is read into UpgradeError.Body, so
// a hostile or misconfigured endpoint cannot force an unbounded allocation.
const maxErrBody = 4096

// maxRespHeader bounds the status line plus headers of the upgrade response. net/http
// bounds request headers on the SERVER side but imposes no such limit on a client
// reading a response, so without this a hostile endpoint could stream headers forever
// and grow the reader without bound. 64 KiB is far above any legitimate 101.
const maxRespHeader = 64 << 10

// Listen establishes an HTTP/1.1 "101 Switching Protocols" carrier to endpoint and then
// runs revln.Listen over it, asking the box to listen on network/address on ITS side.
//
// endpoint is an absolute http:// or https:// URL, e.g.
// "https://box.example:8443/revln". Use https for anything crossing an untrusted
// network: the upgrade headers (including your credential) and every relayed byte after
// them travel in the clear over a plain http:// connection.
//
// The returned *revln.Listener is an ordinary net.Listener; hand it to http.Serve,
// tls.NewListener, grpc.Server.Serve, or anything else. The caller closes it, which
// releases the remote address and — once already-accepted connections finish — the
// upgraded connection too.
//
// ctx governs only the setup (dial + upgrade + revln handshake).
func Listen(ctx context.Context, endpoint, network, address string, opts ListenOptions) (*revln.Listener, error) {
	if ctx == nil {
		return nil, errors.New("revln/http: Listen requires a non-nil context")
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("revln/http: invalid endpoint %q: %w", endpoint, err)
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("revln/http: endpoint %q must use http or https (got %q)", endpoint, u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("revln/http: endpoint %q has no host", endpoint)
	}
	if u.User != nil {
		return nil, fmt.Errorf("revln/http: endpoint %q must not contain userinfo; send authentication explicitly with ListenOptions.Header", endpoint)
	}
	if err := ValidateHeader(opts.Header); err != nil {
		return nil, err
	}
	if u.Scheme == "https" && opts.DialContext == nil && opts.TLSConfig != nil && opts.TLSConfig.InsecureSkipVerify {
		return nil, errors.New("revln/http: TLSConfig.InsecureSkipVerify is not permitted")
	}
	u.Path = cmp.Or(u.Path, "/")

	timeout := cmp.Or(opts.HandshakeTimeout, DefaultHandshakeTimeout)
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	carrier, err := dial(dialCtx, u, opts)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = carrier.SetDeadline(deadline)

	br, err := upgrade(carrier, u, opts.Header)
	if err != nil {
		carrier.Close()
		return nil, err
	}
	_ = carrier.SetDeadline(time.Time{})

	// Any bytes the box already sent after its 101 are sitting in br; splice them ahead of
	// the socket so the native handshake sees an unbroken stream.
	upgraded := &bufferedConn{Conn: carrier, r: br}
	return revln.Listen(ctx, upgraded, network, address, opts.Session)
}

func dial(ctx context.Context, u *url.URL, opts ListenOptions) (net.Conn, error) {
	addr := u.Host
	if u.Port() == "" {
		if u.Scheme == "https" {
			addr = net.JoinHostPort(u.Hostname(), "443")
		} else {
			addr = net.JoinHostPort(u.Hostname(), "80")
		}
	}
	if opts.DialContext != nil {
		c, err := opts.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("revln/http: dial %s: %w", addr, err)
		}
		if c == nil {
			return nil, errors.New("revln/http: DialContext returned a nil conn and a nil error")
		}
		return c, nil
	}
	if u.Scheme == "https" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if opts.TLSConfig != nil {
			if cloned := opts.TLSConfig.Clone(); cloned != nil {
				cfg = cloned
			}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		// ALPN is forced, and deliberately overrides whatever the caller configured. What
		// goes over this connection immediately after the handshake is a raw HTTP/1.1
		// Upgrade request. If the server were allowed to negotiate "h2" the very next bytes
		// would be an HTTP/1.1 request on an HTTP/2 connection — which fails in a confusing
		// way, or worse, is misparsed. Offering only http/1.1 makes an h2-only server fail
		// the TLS handshake with a clear no-application-protocol alert instead.
		cfg.NextProtos = []string{"http/1.1"}
		d := &tls.Dialer{Config: cfg}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("revln/http: tls dial %s: %w", addr, err)
		}
		return c, nil
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("revln/http: dial %s: %w", addr, err)
	}
	return c, nil
}

// upgrade writes the upgrade request and validates the 101 response. On success it
// returns the buffered reader positioned at the first post-upgrade byte.
func upgrade(carrier net.Conn, u *url.URL, extra http.Header) (*bufio.Reader, error) {
	req := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Path: u.Path, RawQuery: u.RawQuery},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Host:       u.Host,
		Header:     http.Header{},
	}
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	// Set the framing headers ourselves, AFTER the caller's (which ValidateHeader already
	// refused to let touch these), so they can never be overridden.
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", UpgradeProtocol)
	if err := req.Write(carrier); err != nil {
		return nil, fmt.Errorf("revln/http: send upgrade request: %w", err)
	}

	// The response headers are read through a byte-limited view of the carrier, so a
	// hostile endpoint cannot make ReadResponse consume memory without bound. The LIMIT
	// is lifted afterwards while the SAME bufio.Reader is kept, which is what preserves
	// any bytes the box already sent after its 101 — those are buffered in br and must
	// reach the native handshake.
	limit := &limitedReader{r: carrier, n: maxRespHeader}
	br := bufio.NewReader(limit)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		if limit.exhausted() {
			return nil, fmt.Errorf("revln/http: upgrade response headers exceed %d bytes", maxRespHeader)
		}
		return nil, fmt.Errorf("revln/http: read upgrade response: %w", err)
	}
	limit.unlimit()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody))
		// A rejected upgrade is never reusable. Close the carrier BEFORE the body:
		// net/http may otherwise drain the full advertised response during Body.Close,
		// defeating the bounded diagnostic read above.
		_ = carrier.Close()
		resp.Body.Close()
		return nil, &UpgradeError{
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Body:       strings.TrimSpace(string(body)),
		}
	}
	if !headerHasToken(resp.Header, "Upgrade", UpgradeProtocol) {
		return nil, &UpgradeError{
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Detail:     fmt.Sprintf("response Upgrade %q does not offer %q", resp.Header.Get("Upgrade"), UpgradeProtocol),
		}
	}
	if !headerHasToken(resp.Header, "Connection", "Upgrade") {
		return nil, &UpgradeError{
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Detail:     fmt.Sprintf("response Connection %q does not contain \"Upgrade\"", resp.Header.Get("Connection")),
		}
	}
	return br, nil
}

// bufferedConn is a net.Conn whose reads come from a bufio.Reader already wrapping the
// same conn, so bytes buffered during the HTTP upgrade are not lost. Deadlines, writes
// and Close still act on the real connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// limitedReader caps how many bytes may be read while the upgrade RESPONSE HEADERS are
// being parsed, and then steps out of the way. Unlike io.LimitedReader it can be
// unlimited in place, so the bufio.Reader wrapping it — and therefore anything the peer
// already sent after its 101 — survives the transition to the native protocol.
type limitedReader struct {
	r   io.Reader
	n   int64 // remaining budget; negative means unlimited
	hit bool
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n < 0 {
		return l.r.Read(p)
	}
	if l.n == 0 {
		l.hit = true
		return 0, errHeaderTooLarge
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

func (l *limitedReader) unlimit()        { l.n = -1 }
func (l *limitedReader) exhausted() bool { return l.hit }

var errHeaderTooLarge = errors.New("revln/http: upgrade response header limit exceeded")
