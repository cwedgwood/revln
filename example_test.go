// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/cwedgwood/revln"
)

// Every example in this file is RUNNABLE and self-contained: it stands both sides up in
// one process, joined by a net.Pipe standing in for whatever carrier you actually have.
// In a real deployment the two sides are on different machines and the carrier is a TCP
// conn, a *tls.Conn, or the HTTP upgrade from github.com/cwedgwood/revln/http.

// Example is the whole library in one piece: a box binds a loopback port on request, and
// a program on the box that connects to it is handed to the consumer as an ordinary
// net.Conn.
func Example() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The carrier. Both ends already exist and are already trusted; revln neither
	// establishes nor authenticates it.
	consumerCarrier, boxCarrier := net.Pipe()

	// ---- BOX SIDE --------------------------------------------------------------
	// Serve binds only what the policy permits. A nil Listen policy binds NOTHING.
	box := &revln.Server{
		Listen: revln.LoopbackPolicy(0, 0), // loopback only, any port
		MaxTTL: time.Minute,
	}
	go func() {
		// Serve does not close boxCarrier; whoever established it owns it.
		defer boxCarrier.Close()
		_ = box.Serve(ctx, boxCarrier)
	}()

	// ---- CONSUMER SIDE ---------------------------------------------------------
	// "127.0.0.1:0" asks the box for an ephemeral loopback port. ln.Addr() then reports
	// the port the box ACTUALLY bound.
	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close() // releases the remote port; already-accepted conns keep working

	// An ordinary Accept loop. Nothing here is revln-specific.
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // net.ErrClosed (we closed), ErrRemoteClosed, or ErrSessionClosed
			}
			go func() {
				defer c.Close() // the caller owns every accepted conn
				io.Copy(c, c)   // echo
			}()
		}
	}()

	// ---- A PROGRAM ON THE BOX ---------------------------------------------------
	// This is the client that can reach the box's loopback but not the consumer.
	peer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer peer.Close()

	if _, err := io.WriteString(peer, "hello from the box"); err != nil {
		log.Fatal(err)
	}
	reply := make([]byte, len("hello from the box"))
	if _, err := io.ReadFull(peer, reply); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("the consumer echoed: %s\n", reply)

	// Output:
	// the consumer echoed: hello from the box
}

// Example_httpServer serves ordinary net/http over the listener revln returns. The HTTP
// layer has no idea revln exists — it only ever sees net.Listener and net.Conn — and
// http.Server.Shutdown drains correctly because Listener.Close leaves accepted
// connections alone.
func Example_httpServer() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	box := &revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	go func() { defer boxCarrier.Close(); _ = box.Serve(ctx, boxCarrier) }()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "handled %s %s", r.Method, r.URL.Path)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln) // plain net/http over a plain net.Listener

	// A client on the box fetches the URL the box's own loopback port serves.
	resp, err := http.Get("http://" + ln.Addr().String() + "/hello")
	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(body))

	// Shutdown closes the listener (releasing the remote port) and then waits for
	// in-flight requests. Both halves work because of Listener.Close's semantics.
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	fmt.Println("shutdown err:", srv.Shutdown(shutCtx))

	// Output:
	// handled GET /hello
	// shutdown err: <nil>
}

// ExampleListen shows the consumer side on its own, including the errors worth
// branching on. ctx bounds ONLY the handshake; the session then lives until Close.
func ExampleListen() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	// A box whose policy allows only ports 20000-20010.
	box := &revln.Server{Listen: revln.LoopbackPolicy(20000, 20010), MaxTTL: time.Minute}
	go func() { defer boxCarrier.Close(); _ = box.Serve(ctx, boxCarrier) }()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:30000", revln.ListenOptions{
		// TTL bounds the whole session on the box.
		// Once releases the bound address after the first accepted connection.
		// CloseLinger bounds each conn's Close; 0 is the safe 5s default.
		TTL: 5 * time.Minute,
	})
	switch {
	case errors.Is(err, revln.ErrAddrInUse):
		// Retryable: that address is taken on the box. Pick another and try again.
		fmt.Println("address in use on the box")
	case errors.Is(err, revln.ErrDenied):
		// Not retryable with the same address: the box's policy refuses it.
		fmt.Println("refused by the box's policy")
	case err != nil:
		fmt.Println("setup failed:", err)
	default:
		defer ln.Close()
		fmt.Println("listening on", ln.Addr())
	}

	// The typed form carries a machine-readable code and the box's own message.
	if le, ok := errors.AsType[*revln.ListenError](err); ok {
		fmt.Println("code:", le.Code)
	}

	// Output:
	// refused by the box's policy
	// code: denied by policy
}

// ExampleServer_Serve shows the box side on its own. The listen policy is the ONLY way
// the Server ever binds anything, and a nil policy fails closed.
func ExampleServer_Serve() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	// A policy is net-only: no HTTP, no auth, no application knowledge. Wrap
	// LoopbackPolicy to log, or write your own from scratch.
	base := revln.LoopbackPolicy(0, 0)
	policy := func(ctx context.Context, network, address string) (net.Listener, error) {
		fmt.Printf("consumer asked for %s %s\n", network, address)
		return base(ctx, network, address)
	}

	box := &revln.Server{
		Listen:   policy,
		MaxTTL:   time.Minute, // 0 would select the safe DefaultMaxTTL, not "unlimited"
		MaxConns: 16,          // 0 would select DefaultMaxConns
	}
	served := make(chan error, 1)
	go func() {
		defer boxCarrier.Close() // Serve does not close the carrier; we do
		served <- box.Serve(ctx, boxCarrier)
	}()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	ln.Close() // ends the session: nothing was ever accepted

	fmt.Println("serve returned:", <-served)

	// A Server with no policy refuses everything and binds nothing.
	c1, c2 := net.Pipe()
	go func() { defer c2.Close(); _ = (&revln.Server{}).Serve(context.Background(), c2) }()
	_, err = revln.Listen(context.Background(), c1, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	fmt.Println("policy-less box denies:", errors.Is(err, revln.ErrDenied))

	// Output:
	// consumer asked for tcp 127.0.0.1:0
	// serve returned: <nil>
	// policy-less box denies: true
}

// ExampleListener_Addr shows that a requested ephemeral port (0) comes back resolved to
// the port the box actually bound — which is what remote clients connect to.
func ExampleListener_Addr() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	box := &revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	go func() { defer boxCarrier.Close(); _ = box.Serve(ctx, boxCarrier) }()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("network:", ln.Addr().Network())
	fmt.Println("host:", host)
	fmt.Println("resolved to a real port:", port != "0")

	// Output:
	// network: tcp
	// host: 127.0.0.1
	// resolved to a real port: true
}

// ExampleListener_Close shows the net.Listener semantics that make graceful shutdown
// work: Close stops the remote listener and releases the address, but a connection
// already returned by Accept keeps working until the application closes it.
func ExampleListener_Close() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	box := &revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	go func() { defer boxCarrier.Close(); _ = box.Serve(ctx, boxCarrier) }()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	peer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer peer.Close()
	c := <-accepted
	defer c.Close()

	ln.Close() // stop accepting, release the remote address

	// Accept is unblocked...
	_, err = ln.Accept()
	fmt.Println("accept after close is net.ErrClosed:", errors.Is(err, net.ErrClosed))

	// ...but the already-accepted connection is untouched.
	if _, err := io.WriteString(c, "still working"); err != nil {
		log.Fatal(err)
	}
	got := make([]byte, len("still working"))
	if _, err := io.ReadFull(peer, got); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("accepted conn still carries data: %s\n", got)

	// Output:
	// accept after close is net.ErrClosed: true
	// accepted conn still carries data: still working
}

// ExampleHalfCloser shows the two extensions an accepted conn offers beyond net.Conn.
// Type-assert for them exactly as you would for *net.TCPConn's CloseWrite.
func ExampleHalfCloser() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	box := &revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	go func() { defer boxCarrier.Close(); _ = box.Serve(ctx, boxCarrier) }()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	peer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer peer.Close()
	c := <-accepted
	defer c.Close()

	// Write a reply and then close ONLY our write half: the peer reads the bytes and
	// then io.EOF, but may keep writing to us.
	if _, err := io.WriteString(c, "final answer"); err != nil {
		log.Fatal(err)
	}
	hc, ok := c.(revln.HalfCloser)
	fmt.Println("accepted conn is a HalfCloser:", ok)
	if ok {
		hc.CloseWrite()
	}
	rest, err := io.ReadAll(peer) // drains the bytes, then sees EOF
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("peer read %q then EOF\n", rest)

	// ResetClose is the abortive alternative to Close (an RST, like SetLinger(0)+Close):
	// the peer's next Read/Write reports ErrReset.
	_, isResetCloser := c.(revln.ResetCloser)
	fmt.Println("accepted conn is a ResetCloser:", isResetCloser)

	// Output:
	// accepted conn is a HalfCloser: true
	// peer read "final answer" then EOF
	// accepted conn is a ResetCloser: true
}

// ExampleLoopbackPolicy shows the safe default box policy: loopback only, within an
// explicit port range, failing closed on everything else.
func ExampleLoopbackPolicy() {
	// The permitted range is chosen at run time so the example is hermetic and safe to
	// run in parallel with anything else: it never depends on a particular port being
	// free, and nothing it prints names a port.
	lo, hi := freeRange()
	policy := revln.LoopbackPolicy(lo, hi)

	inRange := net.JoinHostPort("127.0.0.1", strconv.Itoa(lo))
	outOfRange := net.JoinHostPort("127.0.0.1", strconv.Itoa(hi+1))

	for _, req := range []struct{ what, network, address string }{
		{"loopback, port inside the range", "tcp", inRange},
		{"loopback, port outside the range", "tcp", outOfRange},
		{"all interfaces", "tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(lo))},
		{"a network the policy does not bind", "udp", inRange},
		{"loopback, port 0 (a free port inside the range)", "tcp", "127.0.0.1:0"},
	} {
		ln, err := policy(context.Background(), req.network, req.address)
		if err == nil {
			ln.Close()
			fmt.Printf("%s -> allowed\n", req.what)
			continue
		}
		code := revln.CodeInternal
		if el, ok := errors.AsType[*revln.ErrListen](err); ok {
			code = el.Code
		}
		fmt.Printf("%s -> %s\n", req.what, code)
	}

	// Output:
	// loopback, port inside the range -> allowed
	// loopback, port outside the range -> denied by policy
	// all interfaces -> denied by policy
	// a network the policy does not bind -> unsupported network
	// loopback, port 0 (a free port inside the range) -> allowed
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

// ExampleBindLoopback binds a loopback address covering both 127.0.0.1 and [::1] on one
// port and presents them as a single net.Listener. Use it inside a custom listen policy;
// LoopbackPolicy already does.
func ExampleBindLoopback() {
	ln, err := revln.BindLoopback("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.WriteString(c, "accepted")
		c.Close()
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	got, err := io.ReadAll(c)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%s on a %s listener\n", got, ln.Addr().Network())

	// Output:
	// accepted on a tcp listener
}

// Example_sessionFailure shows how a transport failure is distinguishable from a local
// close. That distinction matters: "the network died" and "I shut down" need different
// handling, and revln never conflates them.
func Example_sessionFailure() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	box := &revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	go func() { _ = box.Serve(ctx, boxCarrier) }()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	// Kill the carrier under the session, as a network partition would.
	boxCarrier.Close()

	_, err = ln.Accept()
	fmt.Println("session failure:", errors.Is(err, revln.ErrSessionClosed))
	fmt.Println("not mistaken for a local close:", !errors.Is(err, net.ErrClosed))

	// Output:
	// session failure: true
	// not mistaken for a local close: true
}

// Example_httpHijack shows that http.ResponseWriter.Hijack works over a revln listener.
// This is the mechanism every HTTP upgrade protocol depends on — WebSocket (RFC 6455),
// CONNECT tunnels, and anything else that takes over the connection after a 101 — so all
// of them work over revln with NO support from this package.
//
// Two rules apply exactly as they do against a kernel socket: read through the
// bufio.ReadWriter that Hijack returns (net/http may already have buffered bytes past
// the request), and clear the deadlines net/http set for header parsing, because the
// upgraded protocol now owns them.
func Example_httpHijack() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	box := &revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	go func() { defer boxCarrier.Close(); _ = box.Serve(ctx, boxCarrier) }()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/upgrade", func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack() // conn is an ordinary net.Conn
		if err != nil {
			return
		}
		defer conn.Close()
		// net/http set deadlines to read the request; the upgraded protocol owns the
		// connection now.
		conn.SetDeadline(time.Time{})

		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\n" +
			"Upgrade: example-protocol\r\nConnection: Upgrade\r\n\r\n")
		brw.Flush()

		// Past this point it is a raw byte protocol. Read through brw.Reader so any
		// bytes net/http already buffered are not lost.
		line, err := brw.Reader.ReadString('\n')
		if err != nil {
			return
		}
		io.WriteString(conn, "echo:"+line)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()

	// A client on the box performs the upgrade by hand.
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET /upgrade HTTP/1.1\r\nHost: "+ln.Addr().String()+"\r\n"+
		"Upgrade: example-protocol\r\nConnection: Upgrade\r\n\r\n")

	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("upgraded:", resp.Status)

	// Now speak the post-upgrade protocol on the same conn.
	io.WriteString(c, "ping\n")
	reply, err := br.ReadString('\n')
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(reply)

	// Output:
	// upgraded: 101 Switching Protocols
	// echo:ping
}

// Example_connDeadlines shows that deadlines behave exactly as they do on a kernel
// socket: an expired deadline fails the pending call with a timeout error and leaves the
// connection fully usable afterwards.
func Example_connDeadlines() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	consumerCarrier, boxCarrier := net.Pipe()

	box := &revln.Server{Listen: revln.LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	go func() { defer boxCarrier.Close(); _ = box.Serve(ctx, boxCarrier) }()

	ln, err := revln.Listen(ctx, consumerCarrier, "tcp", "127.0.0.1:0", revln.ListenOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	peer, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer peer.Close()
	c := <-accepted
	defer c.Close()

	// Nothing is coming, so the read deadline fires.
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, err = c.Read(make([]byte, 16))
	var ne net.Error
	fmt.Println("timed out:", errors.As(err, &ne) && ne.Timeout())
	fmt.Println("os.ErrDeadlineExceeded:", errors.Is(err, os.ErrDeadlineExceeded))

	// The conn is NOT invalidated: clear the deadline and carry on.
	c.SetReadDeadline(time.Time{})
	if _, err := io.WriteString(peer, "still fine"); err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, len("still fine"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("read after the deadline expired: %s\n", buf)

	// Output:
	// timed out: true
	// os.ErrDeadlineExceeded: true
	// read after the deadline expired: still fine
}
