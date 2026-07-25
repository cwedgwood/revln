// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package http_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"time"

	"github.com/cwedgwood/revln"
	revhttp "github.com/cwedgwood/revln/http"
)

// Every example here is RUNNABLE and self-contained: it stands the box up on an
// httptest server and connects to it as a consumer would, in one process.

// Example is the whole adapter in one piece: a box mounts the upgrade handler behind
// auth middleware, a consumer upgrades to it, and a program on the box that connects to
// the bound port is handed to the consumer as an ordinary net.Conn.
func Example() {
	// ---- BOX SIDE --------------------------------------------------------------
	// Cancelling this context ends every hijacked session. http.Server.Shutdown cannot
	// do it for you — it does not own hijacked connections.
	sessionCtx, endSessions := context.WithCancel(context.Background())
	defer endSessions()

	h, err := revhttp.NewHandler(
		&revln.Server{
			Listen: revln.LoopbackPolicy(0, 0), // REQUIRED; a nil policy binds nothing
			MaxTTL: time.Minute,
		},
		revhttp.HandlerOptions{Context: sessionCtx},
	)
	if err != nil {
		log.Fatal(err)
	}

	// Authentication is ordinary middleware. The handler itself authenticates NOTHING.
	requireAuth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer s3cr3t" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	mux := http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, requireAuth(h))
	box := httptest.NewServer(mux) // use httptest.NewTLSServer, or real TLS, in anger
	defer box.Close()

	// ---- CONSUMER SIDE ---------------------------------------------------------
	ln, err := revhttp.Listen(
		context.Background(),
		box.URL+revhttp.DefaultPath,
		"tcp", "127.0.0.1:0", // ask the box for an ephemeral loopback port
		revhttp.ListenOptions{
			Header: http.Header{"Authorization": {"Bearer s3cr3t"}},
		},
	)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close() // closes the upgraded connection once accepted conns finish

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()

	// ---- A PROGRAM ON THE BOX ---------------------------------------------------
	peer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer peer.Close()
	if _, err := io.WriteString(peer, "over an HTTP upgrade"); err != nil {
		log.Fatal(err)
	}
	reply := make([]byte, len("over an HTTP upgrade"))
	if _, err := io.ReadFull(peer, reply); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("the consumer echoed: %s\n", reply)

	// Output:
	// the consumer echoed: over an HTTP upgrade
}

// Example_httpOverRevln stacks ordinary net/http on the listener the upgrade produced.
// Two independent HTTP layers: the outer one is only a carrier, and the inner one has no
// idea revln exists.
func Example_httpOverRevln() {
	sessionCtx, endSessions := context.WithCancel(context.Background())
	defer endSessions()

	h, err := revhttp.NewHandler(
		&revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute},
		revhttp.HandlerOptions{Context: sessionCtx},
	)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, h)
	box := httptest.NewServer(mux)
	defer box.Close()

	ln, err := revhttp.Listen(context.Background(), box.URL+revhttp.DefaultPath,
		"tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}

	app := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "served over revln") }),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go app.Serve(ln)

	resp, err := http.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(body))

	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fmt.Println("shutdown err:", app.Shutdown(shutCtx))

	// Output:
	// served over revln
	// shutdown err: <nil>
}

// ExampleListen shows the three distinguishable failure layers a consumer sees: local
// validation, the HTTP upgrade, and the native revln result.
func ExampleListen() {
	// The permitted range is chosen at run time, so the example is hermetic and safe to
	// run in parallel: it never depends on a particular port being free, and nothing it
	// prints names a port.
	lo, hi := freeRange()
	h, err := revhttp.NewHandler(
		&revln.Server{Listen: revln.LoopbackPolicy(lo, hi), MaxTTL: time.Minute},
		revhttp.HandlerOptions{},
	)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, h)
	box := httptest.NewServer(mux)
	defer box.Close()
	endpoint := box.URL + revhttp.DefaultPath

	// 1. LOCAL: a header that would inject CRLF never reaches the network.
	inRange := net.JoinHostPort("127.0.0.1", strconv.Itoa(lo))
	_, err = revhttp.Listen(context.Background(), endpoint, "tcp", inRange,
		revhttp.ListenOptions{Header: http.Header{"X-Bad": {"a\r\nX-Injected: 1"}}})
	_, isUpgrade := errors.AsType[*revhttp.UpgradeError](err)
	fmt.Println("bad header rejected locally:", err != nil && !isUpgrade)

	// 2. HTTP: anything the endpoint answers other than a proper 101.
	_, err = revhttp.Listen(context.Background(), box.URL+"/not-mounted-here",
		"tcp", inRange, revhttp.ListenOptions{})
	if ue, ok := errors.AsType[*revhttp.UpgradeError](err); ok {
		fmt.Println("upgrade failed with HTTP", ue.StatusCode)
	}

	// 3. NATIVE: the box's own typed result, passed through unflattened.
	outOfRange := net.JoinHostPort("127.0.0.1", strconv.Itoa(hi+1))
	_, err = revhttp.Listen(context.Background(), endpoint, "tcp", outOfRange,
		revhttp.ListenOptions{})
	fmt.Println("policy refusal is revln.ErrDenied:", errors.Is(err, revln.ErrDenied))
	if le, ok := errors.AsType[*revln.ListenError](err); ok {
		fmt.Println("native code:", le.Code)
	}

	// And the happy path.
	ln, err := revhttp.Listen(context.Background(), endpoint, "tcp", inRange,
		revhttp.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	fmt.Println("bound inside the permitted range:", ln.Addr().String() == inRange)

	// Output:
	// bad header rejected locally: true
	// upgrade failed with HTTP 404
	// policy refusal is revln.ErrDenied: true
	// native code: denied by policy
	// bound inside the permitted range: true
}

// freeRange returns a small loopback TCP port range that is free right now. Examples use
// it instead of hard-coded ports so they never collide with each other, with other
// packages tested in parallel, or with whatever else the machine is running.
func freeRange() (lo, hi int) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	lo = probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	return lo, lo + 9
}

// ExampleNewHandler shows the box side on its own, including what the handler refuses.
// It performs NO authentication: wrap it.
func ExampleNewHandler() {
	// A nil Server, or a Server without a listen policy, is refused at construction —
	// such a handler could never bind anything, so it is always a wiring mistake.
	if _, err := revhttp.NewHandler(&revln.Server{}, revhttp.HandlerOptions{}); err != nil {
		fmt.Println("policy-less server refused at construction")
	}

	sessionCtx, endSessions := context.WithCancel(context.Background())
	defer endSessions()
	h, err := revhttp.NewHandler(
		&revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute},
		revhttp.HandlerOptions{Context: sessionCtx},
	)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, h)
	box := httptest.NewServer(mux)
	defer box.Close()

	// The handler answers 426 with the token it does speak, so a stale client learns why.
	resp, err := http.Get(box.URL + revhttp.DefaultPath)
	if err != nil {
		log.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	fmt.Println("plain GET ->", resp.StatusCode, resp.Header.Get("Upgrade"))

	// A real consumer upgrades successfully.
	ln, err := revhttp.Listen(context.Background(), box.URL+revhttp.DefaultPath,
		"tcp", "127.0.0.1:0", revhttp.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	fmt.Println("upgraded and bound on", ln.Addr().Network())

	// Cancelling the handler's context ends the session, which http.Server.Shutdown
	// could not have done — it does not own hijacked connections.
	endSessions()
	_, err = ln.Accept()
	fmt.Println("cancelling the handler context ends sessions:", errors.Is(err, revln.ErrSessionClosed))

	// Output:
	// policy-less server refused at construction
	// plain GET -> 426 revln/3
	// upgraded and bound on tcp
	// cancelling the handler context ends sessions: true
}

// ExampleValidateHeader shows exactly which caller-supplied headers are refused, and
// why. Listen applies this before it dials, so an invalid header is never silently
// dropped — you always learn that your credential did not go out.
func ExampleValidateHeader() {
	cases := []http.Header{
		{"Authorization": {"Bearer token"}}, // fine
		{"X-Trace-Id": {"abc\tdef"}},        // fine: a tab is legal in a value
		{"X-Evil": {"a\r\nX-Injected: 1"}},  // header injection
		{"X-Evil": {"a\x00b"}},              // NUL
		{"Bad Name": {"v"}},                 // not an HTTP token
		{"Connection": {"close"}},           // hop-by-hop; the upgrade owns it
		{"Content-Length": {"10"}},          // framing; the upgrade owns it
		{"Upgrade": {"websocket"}},          // the upgrade owns it
		{"Host": {"evil.example"}},          // the upgrade owns it
		{"Transfer-Encoding": {"chunked"}},  // framing; the upgrade owns it
	}
	for _, h := range cases {
		var name string
		for k := range h {
			name = k
		}
		if err := revhttp.ValidateHeader(h); err != nil {
			fmt.Printf("%-18s rejected\n", name)
		} else {
			fmt.Printf("%-18s accepted\n", name)
		}
	}

	// Output:
	// Authorization      accepted
	// X-Trace-Id         accepted
	// X-Evil             rejected
	// X-Evil             rejected
	// Bad Name           rejected
	// Connection         rejected
	// Content-Length     rejected
	// Upgrade            rejected
	// Host               rejected
	// Transfer-Encoding  rejected
}
