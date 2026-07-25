// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwedgwood/revln"
)

// This file is the ACCEPTANCE SUITE. It is deliberately black-box (package revln_test):
// it uses only the exported API, exactly as an integrator reading `go doc` would, and it
// encodes the three things a revln listener must be able to do.
//
//  1. Behave like a remote net.Listen: port 0 resolution, Accept/Dial, bidirectional
//     bytes, deadlines, half-close, and Close-with-drain.
//  2. Carry ordinary net/http via http.Server.Serve: methods, bodies, headers, status
//     codes, connection reuse, and graceful shutdown.
//  3. Carry an RFC 6455 WebSocket upgrade over that same net/http server, with ZERO
//     revln-specific support. The WebSocket code below is a minimal stdlib-only
//     implementation written against net.Conn; if the net.Listener / net.Conn layering
//     is correct, the upgrade works for free. If revln ever needs a special case for it,
//     the layering is wrong and this test is where that shows up.

// ---------------------------------------------------------------------------
// 1. Remote net.Listen semantics
// ---------------------------------------------------------------------------

// TestAcceptanceTCPBasics covers the net.Listener / net.Conn contract end to end.
func TestAcceptanceTCPBasics(t *testing.T) {
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})

	t.Run("port zero resolves to a real address", func(t *testing.T) {
		if ln.Addr().Network() != "tcp" {
			t.Fatalf("Addr().Network() = %q, want tcp", ln.Addr().Network())
		}
		host, port, err := net.SplitHostPort(ln.Addr().String())
		if err != nil {
			t.Fatalf("Addr() %q is not host:port: %v", ln.Addr(), err)
		}
		if host != "127.0.0.1" || port == "0" {
			t.Fatalf("Addr() = %q, want a resolved 127.0.0.1:<port>", ln.Addr())
		}
		if boxAddr != ln.Addr().String() {
			t.Fatalf("box address %q != Addr() %q", boxAddr, ln.Addr())
		}
		if _, ok := ln.Addr().(*net.TCPAddr); !ok {
			t.Fatalf("Addr type = %T, want *net.TCPAddr for a TCP listener", ln.Addr())
		}
	})

	t.Run("accept dial and bidirectional bytes", func(t *testing.T) {
		accepted := make(chan net.Conn, 1)
		go func() {
			if c, err := ln.Accept(); err == nil {
				accepted <- c
			}
		}()
		peer, err := net.DialTimeout("tcp", boxAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer peer.Close()
		c := <-accepted
		defer c.Close()

		// Peer -> consumer, then consumer -> peer, including 8-bit-clean bytes.
		payload := []byte{0x00, 0x01, 0xff, 0xfe, 0x80, 'h', 'i', '\n'}
		if _, err := peer.Write(payload); err != nil {
			t.Fatalf("peer write: %v", err)
		}
		got := make([]byte, len(payload))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("consumer read: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("consumer read %x, want %x", got, payload)
		}
		if _, err := c.Write(got); err != nil {
			t.Fatalf("consumer write: %v", err)
		}
		back := make([]byte, len(payload))
		_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(peer, back); err != nil {
			t.Fatalf("peer read: %v", err)
		}
		if !bytes.Equal(back, payload) {
			t.Fatalf("peer read %x, want %x", back, payload)
		}

		// RemoteAddr must be the real box-side peer, so logging and rate limiting work.
		if !strings.HasPrefix(c.RemoteAddr().String(), "127.0.0.1:") {
			t.Fatalf("RemoteAddr = %q, want the box-side loopback peer", c.RemoteAddr())
		}
	})

	t.Run("read deadline fires and the conn stays usable", func(t *testing.T) {
		c, peer := acceptPair(t, ln, boxAddr)
		defer c.Close()
		defer peer.Close()

		if err := c.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}
		_, err := c.Read(make([]byte, 16))
		if !errors.Is(err, context.DeadlineExceeded) && !isTimeout(err) {
			t.Fatalf("idle read = %v, want a timeout", err)
		}
		// Clearing the deadline makes it usable again — the conn was NOT invalidated.
		if err := c.SetReadDeadline(time.Time{}); err != nil {
			t.Fatalf("clear deadline: %v", err)
		}
		if _, err := peer.Write([]byte("after-deadline")); err != nil {
			t.Fatalf("peer write: %v", err)
		}
		got := make([]byte, len("after-deadline"))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("read after deadline reset: %v", err)
		}
		if string(got) != "after-deadline" {
			t.Fatalf("read %q", got)
		}
	})

	t.Run("half close", func(t *testing.T) {
		c, peer := acceptPair(t, ln, boxAddr)
		defer c.Close()
		defer peer.Close()

		// Consumer closes only its write half: the peer drains, then sees EOF.
		if _, err := c.Write([]byte("final")); err != nil {
			t.Fatalf("write: %v", err)
		}
		hc, ok := c.(revln.HalfCloser)
		if !ok {
			t.Fatal("accepted conn does not implement revln.HalfCloser")
		}
		if err := hc.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
		rest, err := io.ReadAll(peer)
		if err != nil {
			t.Fatalf("peer ReadAll: %v", err)
		}
		if string(rest) != "final" {
			t.Fatalf("peer read %q then EOF, want \"final\"", rest)
		}
		// The peer's write half is still open and the consumer can still read it.
		if _, err := peer.Write([]byte("still-writing")); err != nil {
			t.Fatalf("peer write after our CloseWrite: %v", err)
		}
		got := make([]byte, len("still-writing"))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("read after our CloseWrite: %v", err)
		}
		if string(got) != "still-writing" {
			t.Fatalf("read %q", got)
		}
	})
}

// TestAcceptanceListenerCloseDrains is the lifecycle requirement on its own, because
// everything graceful depends on it: closing the listener must release the remote
// address and unblock Accept without disturbing a connection already handed out.
func TestAcceptanceListenerCloseDrains(t *testing.T) {
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})
	c, peer := acceptPair(t, ln, boxAddr)
	defer peer.Close()

	if err := ln.Close(); err != nil {
		t.Fatalf("Listener.Close: %v", err)
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}

	// The remote address is released, so a new listener can take it.
	released := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if l2, err := net.Listen("tcp", boxAddr); err == nil {
			l2.Close()
			released = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !released {
		t.Fatalf("address %s not released after Listener.Close", boxAddr)
	}

	// The accepted conn keeps working in BOTH directions until we close it.
	if _, err := c.Write([]byte("draining")); err != nil {
		t.Fatalf("write after Listener.Close: %v", err)
	}
	got := make([]byte, len("draining"))
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(peer, got); err != nil {
		t.Fatalf("peer read after Listener.Close: %v", err)
	}
	if string(got) != "draining" {
		t.Fatalf("peer read %q", got)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("conn Close: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 2. net/http over the revln listener
// ---------------------------------------------------------------------------

// TestAcceptanceHTTPOverListener exercises ordinary HTTP semantics through
// http.Server.Serve(ln): methods, request bodies, request and response headers, status
// codes, connection reuse, and graceful shutdown.
func TestAcceptanceHTTPOverListener(t *testing.T) {
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})

	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Echo-Method", r.Method)
		w.Header().Set("X-Echo-Header", r.Header.Get("X-Client-Header"))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "body=%s", body)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "deliberate", http.StatusTeapot)
	})
	// /count records which relayed connection served each request. Every relayed conn has
	// its own box-side peer address, so counting the distinct values is a direct measure
	// of how many underlying connections were actually accepted.
	var (
		countMu    sync.Mutex
		countConns = map[string]int{}
	)
	mux.HandleFunc("/count", func(w http.ResponseWriter, r *http.Request) {
		countMu.Lock()
		countConns[r.RemoteAddr]++
		countMu.Unlock()
		fmt.Fprint(w, "ok")
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	// One transport, so connection reuse is genuinely exercised.
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	base := "http://" + boxAddr

	t.Run("methods bodies headers and status", func(t *testing.T) {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			body := strings.NewReader("payload-" + method)
			req, err := http.NewRequest(method, base+"/echo", body)
			if err != nil {
				t.Fatalf("NewRequest %s: %v", method, err)
			}
			req.Header.Set("X-Client-Header", "sent-"+method)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("%s read body: %v", method, err)
			}
			if resp.StatusCode != http.StatusAccepted {
				t.Fatalf("%s status = %d, want 202", method, resp.StatusCode)
			}
			if resp.Header.Get("X-Echo-Method") != method {
				t.Fatalf("%s: server saw method %q", method, resp.Header.Get("X-Echo-Method"))
			}
			if want := "sent-" + method; resp.Header.Get("X-Echo-Header") != want {
				t.Fatalf("%s: request header did not arrive: %q", method, resp.Header.Get("X-Echo-Header"))
			}
			if want := "body=payload-" + method; string(got) != want {
				t.Fatalf("%s: body = %q, want %q", method, got, want)
			}
		}
	})

	t.Run("status codes propagate", func(t *testing.T) {
		resp, err := client.Get(base + "/status")
		if err != nil {
			t.Fatalf("GET /status: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusTeapot {
			t.Fatalf("status = %d, want 418", resp.StatusCode)
		}
	})

	t.Run("connection reuse across many requests", func(t *testing.T) {
		const n = 12
		for i := range n {
			resp, err := client.Get(base + "/count")
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		// Reuse is ASSERTED, not assumed: all n requests must have arrived on ONE relayed
		// connection. A conn that was silently re-accepted per request would show up as
		// several distinct box-side peer addresses.
		countMu.Lock()
		defer countMu.Unlock()
		if len(countConns) != 1 {
			t.Fatalf("%d requests were served over %d relayed connections (%v), want exactly 1",
				n, len(countConns), countConns)
		}
		for addr, hits := range countConns {
			if hits != n {
				t.Fatalf("relayed conn %s served %d of %d requests", addr, hits, n)
			}
		}
	})

	t.Run("graceful shutdown", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		select {
		case err := <-served:
			if !errors.Is(err, http.ErrServerClosed) {
				t.Fatalf("Serve = %v, want http.ErrServerClosed", err)
			}
		case <-time.After(15 * time.Second):
			t.Fatal("Serve did not return after Shutdown")
		}
	})
}

// TestAcceptanceHTTPShutdownDrainsInFlight proves Shutdown waits for a request that is
// already being served — the property that depends on Listener.Close not killing
// accepted conns.
func TestAcceptanceHTTPShutdownDrainsInFlight(t *testing.T) {
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})

	started := make(chan struct{})
	release := make(chan struct{})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			fmt.Fprint(w, "completed-after-shutdown-began")
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go srv.Serve(ln)

	type result struct {
		body string
		err  error
	}
	res := make(chan result, 1)
	go func() {
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Get("http://" + boxAddr + "/slow")
		if err != nil {
			res <- result{err: err}
			return
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		res <- result{body: string(b), err: err}
	}()

	select {
	case <-started:
	case <-time.After(15 * time.Second):
		t.Fatal("handler never started")
	}

	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		shutdownDone <- srv.Shutdown(ctx)
	}()
	time.Sleep(200 * time.Millisecond) // let Shutdown close the listener
	close(release)

	select {
	case r := <-res:
		if r.err != nil {
			t.Fatalf("in-flight request killed by Shutdown: %v", r.err)
		}
		if r.body != "completed-after-shutdown-began" {
			t.Fatalf("in-flight body = %q", r.body)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("in-flight request never completed")
	}
	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

// ---------------------------------------------------------------------------
// 3. RFC 6455 WebSocket over the same net/http server
// ---------------------------------------------------------------------------

// TestAcceptanceWebSocketOverListener is the strongest layering claim in this suite.
//
// It runs an RFC 6455 handshake and a bidirectional frame exchange over an http.Server
// that is serving the revln listener. The WebSocket code is written entirely against
// net.Conn and http.Hijacker — revln has NO WebSocket support, and must need none. In
// particular this exercises http.ResponseWriter.Hijack over a relayed connection, which
// is what every HTTP upgrade protocol depends on.
func TestAcceptanceWebSocketOverListener(t *testing.T) {
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})

	var serverErr error
	var serverOnce sync.Once
	fail := func(err error) { serverOnce.Do(func() { serverErr = err }) }

	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, br, err := wsAcceptUpgrade(w, r)
		if err != nil {
			fail(err)
			return
		}
		defer conn.Close()
		// net/http set deadlines for reading the request; the upgraded protocol owns the
		// connection now, so clear them. Exactly as against a kernel socket.
		if err := conn.SetDeadline(time.Time{}); err != nil {
			fail(fmt.Errorf("clear deadlines after hijack: %w", err))
			return
		}
		for {
			f, err := wsReadFrame(br)
			if err != nil {
				if !errors.Is(err, io.EOF) {
					fail(fmt.Errorf("server read frame: %w", err))
				}
				return
			}
			switch f.opcode {
			case wsOpText, wsOpBinary:
				// Echo it back, unmasked (server -> client frames are never masked).
				if err := wsWriteFrame(conn, wsFrame{fin: true, opcode: f.opcode, data: f.data}, false); err != nil {
					fail(fmt.Errorf("server echo: %w", err))
					return
				}
			case wsOpPing:
				if err := wsWriteFrame(conn, wsFrame{fin: true, opcode: wsOpPong, data: f.data}, false); err != nil {
					fail(fmt.Errorf("server pong: %w", err))
					return
				}
			case wsOpClose:
				_ = wsWriteFrame(conn, wsFrame{fin: true, opcode: wsOpClose, data: f.data}, false)
				return
			}
		}
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})

	// ---- client: dial the box's port and perform the RFC 6455 handshake ----------
	conn, br, err := wsDial(t, boxAddr, "/ws")
	if err != nil {
		t.Fatalf("websocket handshake over revln: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("client SetDeadline: %v", err)
	}

	// A short text frame.
	roundTrip(t, conn, br, wsOpText, []byte("hello websocket"))
	// A 126-length-form frame (>125 bytes).
	roundTrip(t, conn, br, wsOpBinary, bytes.Repeat([]byte{0xA5}, 1000))
	// A 127-length-form frame (>65535 bytes), which also proves multi-frame relaying.
	roundTrip(t, conn, br, wsOpBinary, bytes.Repeat([]byte{0x5A}, 70000))
	// Control frame: ping must come back as a pong with the same payload.
	if err := wsWriteFrame(conn, wsFrame{fin: true, opcode: wsOpPing, data: []byte("ping-payload")}, true); err != nil {
		t.Fatalf("client ping: %v", err)
	}
	pong, err := wsReadFrame(br)
	if err != nil {
		t.Fatalf("client read pong: %v", err)
	}
	if pong.opcode != wsOpPong || string(pong.data) != "ping-payload" {
		t.Fatalf("pong = opcode %#x payload %q", pong.opcode, pong.data)
	}
	// Closing handshake.
	closePayload := append(binary.BigEndian.AppendUint16(nil, 1000), []byte("bye")...)
	if err := wsWriteFrame(conn, wsFrame{fin: true, opcode: wsOpClose, data: closePayload}, true); err != nil {
		t.Fatalf("client close frame: %v", err)
	}
	closed, err := wsReadFrame(br)
	if err != nil {
		t.Fatalf("client read close: %v", err)
	}
	if closed.opcode != wsOpClose {
		t.Fatalf("expected a close frame, got opcode %#x", closed.opcode)
	}
	if code := binary.BigEndian.Uint16(closed.data[:2]); code != 1000 {
		t.Fatalf("close code = %d, want 1000", code)
	}

	if serverErr != nil {
		t.Fatalf("websocket server side: %v", serverErr)
	}
}

// roundTrip sends one masked client frame and asserts the echo comes back intact.
func roundTrip(t *testing.T, conn net.Conn, br *bufio.Reader, opcode byte, payload []byte) {
	t.Helper()
	if err := wsWriteFrame(conn, wsFrame{fin: true, opcode: opcode, data: payload}, true); err != nil {
		t.Fatalf("client write %d-byte frame: %v", len(payload), err)
	}
	got, err := wsReadFrame(br)
	if err != nil {
		t.Fatalf("client read %d-byte echo: %v", len(payload), err)
	}
	if got.opcode != opcode {
		t.Fatalf("echo opcode = %#x, want %#x", got.opcode, opcode)
	}
	if !got.fin {
		t.Fatal("echo frame is not FIN")
	}
	if !bytes.Equal(got.data, payload) {
		t.Fatalf("echo of a %d-byte frame differs (got %d bytes)", len(payload), len(got.data))
	}
}

// --- minimal RFC 6455, standard library only --------------------------------
//
// Deliberately small and revln-agnostic: it talks to a net.Conn. Its only purpose is to
// prove an HTTP upgrade protocol works over a relayed listener with no cooperation from
// revln.

// wsGUID is the RFC 6455 section 1.3 handshake GUID.
const wsGUID = "258EAFA5-E914-47DA-95CA-5AB0DC85B11C"

// WebSocket opcodes (RFC 6455 section 5.2).
const (
	wsOpText   byte = 0x1
	wsOpBinary byte = 0x2
	wsOpClose  byte = 0x8
	wsOpPing   byte = 0x9
	wsOpPong   byte = 0xA
)

// wsMaxPayload bounds a frame so a malformed length cannot allocate without limit.
const wsMaxPayload = 1 << 20

type wsFrame struct {
	fin    bool
	opcode byte
	data   []byte
}

// wsAcceptKey computes the Sec-WebSocket-Accept value for a Sec-WebSocket-Key.
func wsAcceptKey(key string) string {
	h := sha1.New()
	io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// wsAcceptUpgrade validates an RFC 6455 request, hijacks the connection and writes the
// 101 response. It uses only net/http's exported hijack interface.
func wsAcceptUpgrade(w http.ResponseWriter, r *http.Request) (net.Conn, *bufio.Reader, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
		!hasHeaderToken(r.Header, "Connection", "upgrade") {
		http.Error(w, "expected a websocket upgrade", http.StatusBadRequest)
		return nil, nil, errors.New("not a websocket upgrade request")
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, nil, errors.New("unsupported websocket version")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, nil, errors.New("missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return nil, nil, errors.New("ResponseWriter is not an http.Hijacker")
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, nil, fmt.Errorf("hijack: %w", err)
	}
	if _, err := brw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n"); err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("write 101: %w", err)
	}
	if err := brw.Flush(); err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("flush 101: %w", err)
	}
	return conn, brw.Reader, nil
}

// wsDial performs the client half of the RFC 6455 handshake against addr.
func wsDial(t *testing.T, addr, path string) (net.Conn, *bufio.Reader, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("dial: %w", err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		conn.Close()
		return nil, nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		conn.Close()
		return nil, nil, err
	}
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("write handshake: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("read handshake response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		conn.Close()
		return nil, nil, fmt.Errorf("handshake status %s: %s", resp.Status, body)
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wsAcceptKey(key) {
		conn.Close()
		return nil, nil, fmt.Errorf("Sec-WebSocket-Accept = %q, want %q", got, wsAcceptKey(key))
	}
	if !hasHeaderToken(resp.Header, "Connection", "upgrade") ||
		!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		conn.Close()
		return nil, nil, errors.New("101 response did not confirm the websocket upgrade")
	}
	return conn, br, nil
}

// wsWriteFrame writes one frame. masked must be true for client-to-server frames and
// false for server-to-client frames (RFC 6455 section 5.1).
func wsWriteFrame(w io.Writer, f wsFrame, masked bool) error {
	b0 := f.opcode
	if f.fin {
		b0 |= 0x80
	}
	hdr := []byte{b0}
	n := len(f.data)
	var maskBit byte
	if masked {
		maskBit = 0x80
	}
	switch {
	case n <= 125:
		hdr = append(hdr, maskBit|byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, maskBit|126)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(n))
	default:
		hdr = append(hdr, maskBit|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	payload := f.data
	if masked {
		var key [4]byte
		if _, err := rand.Read(key[:]); err != nil {
			return err
		}
		hdr = append(hdr, key[:]...)
		payload = slices.Clone(f.data)
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// wsReadFrame reads exactly one frame, unmasking it if necessary.
func wsReadFrame(r io.Reader) (wsFrame, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return wsFrame{}, err
	}
	f := wsFrame{fin: h[0]&0x80 != 0, opcode: h[0] & 0x0F}
	masked := h[1]&0x80 != 0
	n := int(h[1] & 0x7F)
	switch n {
	case 126:
		var e [2]byte
		if _, err := io.ReadFull(r, e[:]); err != nil {
			return f, err
		}
		n = int(binary.BigEndian.Uint16(e[:]))
	case 127:
		var e [8]byte
		if _, err := io.ReadFull(r, e[:]); err != nil {
			return f, err
		}
		u := binary.BigEndian.Uint64(e[:])
		if u > wsMaxPayload {
			return f, fmt.Errorf("frame payload %d exceeds %d", u, wsMaxPayload)
		}
		n = int(u)
	}
	var key [4]byte
	if masked {
		if _, err := io.ReadFull(r, key[:]); err != nil {
			return f, err
		}
	}
	f.data = make([]byte, n)
	if _, err := io.ReadFull(r, f.data); err != nil {
		return f, err
	}
	if masked {
		for i := range f.data {
			f.data[i] ^= key[i%4]
		}
	}
	return f, nil
}

// hasHeaderToken reports whether a comma-separated header field contains token.
func hasHeaderToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for part := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// --- shared helpers ---------------------------------------------------------

// acceptPair dials the box address and returns the matching accepted conn and peer.
func acceptPair(t *testing.T, ln net.Listener, boxAddr string) (accepted, peer net.Conn) {
	t.Helper()
	ch := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			ch <- c
		}
	}()
	peer, err := net.DialTimeout("tcp", boxAddr, 10*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", boxAddr, err)
	}
	select {
	case accepted = <-ch:
		return accepted, peer
	case <-time.After(10 * time.Second):
		peer.Close()
		t.Fatal("no accept")
		return nil, nil
	}
}

// isTimeout reports whether err is a net.Error timeout, the shape a deadline expiry
// takes on any net.Conn.
func isTimeout(err error) bool {
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}
