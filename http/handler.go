// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/cwedgwood/revln"
)

// HandlerOptions configures the box-side upgrade handler.
type HandlerOptions struct {
	// Context is the parent of every hijacked session. Cancelling it tears down all
	// in-flight sessions this handler started.
	//
	// This matters because http.Server.Shutdown does NOT own hijacked connections: once
	// the handler hijacks, the server considers the connection gone and Shutdown will not
	// wait for it or close it. Without a cancellable parent, a session would outlive the
	// server. Pass the same context your server shutdown path cancels.
	//
	// nil means context.Background(), i.e. sessions are bounded only by the consumer, by
	// revln.Server's TTL, and by the connection itself.
	Context context.Context

	// Logf is an optional logger; nil discards. Messages already begin with
	// "revln/http:".
	Logf func(string, ...any)
}

// NewHandler returns an http.Handler that upgrades a conforming request to the revln
// protocol and runs server.Serve over the hijacked connection.
//
// The handler performs NO authentication of its own. Wrap it:
//
//	mux.Handle("/revln", requireAuth(h))
//
// An unauthenticated mount is an open relay: anyone who can reach it can make the box
// bind whatever its revln.Server listen policy permits and relay bytes to and from it.
//
// TLS: the handler cannot tell whether it is reachable over https, so it enforces
// nothing. Serve it over TLS (or behind a trusted, encrypted hop) whenever the network
// between consumer and box is not trusted — every relayed byte, and the credential in
// the upgrade request, are otherwise in the clear.
//
// The handler validates the HTTP method, the Connection and Upgrade tokens, and the
// absence of a request body. It knows nothing about the revln frame format: after the
// 101 it hands the connection to server.Serve.
//
// NewHandler returns an error when server is nil, when its Listen policy is nil, or
// when [revln.Server.Validate] rejects its configuration. No network operation occurs
// during construction.
func NewHandler(server *revln.Server, opts HandlerOptions) (http.Handler, error) {
	if server == nil {
		return nil, errors.New("revln/http: NewHandler requires a non-nil *revln.Server")
	}
	if server.Listen == nil {
		// Fail closed at construction: a Server without a listen policy refuses every
		// request at runtime anyway, and a nil policy is far more likely a wiring mistake
		// than an intent.
		return nil, errors.New("revln/http: revln.Server.Listen policy is nil — refusing to mount a handler that can never bind")
	}
	if err := server.Validate(); err != nil {
		return nil, fmt.Errorf("revln/http: invalid revln.Server: %w", err)
	}
	parent := opts.Context
	if parent == nil {
		parent = context.Background()
	}
	return &handler{server: server, parent: parent, logf: opts.Logf}, nil
}

type handler struct {
	server *revln.Server
	parent context.Context
	logf   func(string, ...any)
}

func (h *handler) log(format string, args ...any) {
	if h.logf != nil {
		h.logf(format, args...)
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed (GET required for a protocol upgrade)", http.StatusMethodNotAllowed)
		return
	}
	// A protocol upgrade carries no request body. Reject one rather than leaving unread
	// bytes in front of the native handshake.
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		http.Error(w, "upgrade request must not carry a body", http.StatusBadRequest)
		return
	}
	if !headerHasToken(r.Header, "Connection", "Upgrade") {
		w.Header().Set("Upgrade", UpgradeProtocol)
		w.Header().Set("Connection", "Upgrade")
		http.Error(w, "expected Connection: Upgrade", http.StatusUpgradeRequired)
		return
	}
	if !headerHasToken(r.Header, "Upgrade", UpgradeProtocol) {
		w.Header().Set("Upgrade", UpgradeProtocol)
		w.Header().Set("Connection", "Upgrade")
		http.Error(w, "unsupported upgrade protocol: this endpoint speaks "+UpgradeProtocol, http.StatusUpgradeRequired)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "connection hijacking unsupported by this server", http.StatusInternalServerError)
		return
	}
	carrier, brw, err := hj.Hijack()
	if err != nil {
		h.log("revln/http: hijack failed: %v", err)
		http.Error(w, "hijack failed", http.StatusInternalServerError)
		return
	}
	defer carrier.Close()

	// Flush anything net/http had buffered for this response before we take the wire.
	if brw != nil && brw.Writer.Buffered() > 0 {
		if err := brw.Writer.Flush(); err != nil {
			h.log("revln/http: flush pre-upgrade buffer: %v", err)
			return
		}
	}
	if _, err := carrier.Write([]byte(
		"HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: " + UpgradeProtocol + "\r\n" +
			"Connection: Upgrade\r\n\r\n")); err != nil {
		h.log("revln/http: write 101: %v", err)
		return
	}

	// Bytes the consumer pipelined immediately after its request may already be buffered
	// in brw.Reader; splice them ahead of the socket so the native handshake sees an
	// unbroken stream.
	session := net.Conn(carrier)
	if brw != nil && brw.Reader != nil {
		session = &bufferedConn{Conn: carrier, r: brw.Reader}
	}

	// http.Server.Shutdown does not own a hijacked connection, so the session's lifetime
	// must hang off the caller-supplied parent, not off the request. During orderly
	// shutdown, first let consumer listeners close and drain, then cancel this parent;
	// cancelling first correctly reports still-live sessions as context-cancelled.
	ctx, cancel := context.WithCancel(h.parent)
	defer cancel()

	if err := h.server.Serve(ctx, session); err != nil {
		h.log("revln/http: session from %s ended: %v", r.RemoteAddr, err)
	}
}
