// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"errors"
	"io"
	"net"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

// This file is the TCP-fidelity differential harness. runFidelityScenarios runs each
// scenario against BOTH a real loopback TCP pair (the oracle — proving the expected
// outcomes are what real TCP does) and the relay pair. Because some scenarios are
// inherently nondeterministic on loopback (e.g. a graceful close can surface as EOF or a
// late RST depending on timing), those assertions accept a per-side SET of TCP-plausible
// outcomes: passing proves each side landed in the set, not that the two chose the same
// member. TestFidelityDifferential complements this with a STRICT comparison for the
// scenarios whose outcome IS deterministic — it records the oracle's exact outcome and
// asserts the relay produced the identical one.

type outcome int

const (
	outOK         outcome = iota // n>=0, nil error
	outEOF                       // io.EOF
	outReset                     // connection reset (ECONNRESET / ErrReset)
	outBrokenPipe                // EPIPE / ErrBrokenPipe
	outClosed                    // local close (net.ErrClosed)
	outDeadline                  // timeout
	outOther
)

func (o outcome) String() string {
	switch o {
	case outOK:
		return "ok"
	case outEOF:
		return "eof"
	case outReset:
		return "reset"
	case outBrokenPipe:
		return "brokenpipe"
	case outClosed:
		return "closed"
	case outDeadline:
		return "deadline"
	default:
		return "other"
	}
}

// classify maps a Read/Write result — from a real TCP conn OR the relay — into a
// TCP-observable category, so the two can be compared.
func classify(err error) outcome {
	switch {
	case err == nil:
		return outOK
	case errors.Is(err, io.EOF):
		return outEOF
	case errors.Is(err, ErrReset), matchesAnyErrno(err, errnoReset):
		return outReset
	case errors.Is(err, ErrBrokenPipe), matchesAnyErrno(err, errnoBrokenPipe):
		return outBrokenPipe
	}
	if errors.Is(err, net.ErrClosed) {
		return outClosed
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return outDeadline
	}
	return outOther
}

func matchesAnyErrno(err error, errnos []error) bool {
	for _, errno := range errnos {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

// pairMaker builds a connected conn pair. a is the "accepted" side (the consumer virtual
// conn for the relay), b is the "dialing" peer (a real TCP conn for both).
type pairMaker func(t *testing.T) (a, b net.Conn)

func realPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	b, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	select {
	case a := <-accepted:
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, b
	case <-time.After(3 * time.Second):
		t.Fatal("no accept")
		return nil, nil
	}
}

func relayPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	r := startRelay(t, relayOpts{Listen: ListenOptions{CloseLinger: 250 * time.Millisecond}})
	a, b := r.accept1(t)
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// --- outcome helpers --------------------------------------------------------

func readOut(t *testing.T, c net.Conn, dur time.Duration) (int, outcome) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(dur))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	return n, classify(err)
}

// readAllUntilTerminal reads until a non-OK outcome, returning the bytes and the
// terminal outcome (eof/reset/…).
func readAllUntilTerminal(t *testing.T, c net.Conn, dur time.Duration) ([]byte, outcome) {
	t.Helper()
	deadline := time.Now().Add(dur)
	var got []byte
	for {
		_ = c.SetReadDeadline(deadline)
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			return got, classify(err)
		}
	}
}

// writeUntilTerminal writes small chunks until Write returns an error, returning the
// terminal outcome. TCP may accept the first write(s) into the send buffer before the
// peer's reset/close is observed, so a single Write is not enough.
func writeUntilTerminal(t *testing.T, c net.Conn, dur time.Duration) outcome {
	t.Helper()
	deadline := time.Now().Add(dur)
	for time.Now().Before(deadline) {
		_ = c.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := c.Write([]byte("probe")); err != nil {
			if o := classify(err); o != outDeadline {
				return o
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return outOther
}

func want(t *testing.T, label string, got outcome, allowed ...outcome) {
	t.Helper()
	if slices.Contains(allowed, got) {
		return
	}
	t.Fatalf("%s: got %v, want one of %v", label, got, allowed)
}

// --- scenarios --------------------------------------------------------------

// runFidelityScenarios runs the shared assertions against a pair maker.
func runFidelityScenarios(t *testing.T, mk pairMaker) {
	// 1. Peer half-close (SHUT_WR): a reads the data then EOF, but can still write back.
	t.Run("peer_halfclose_then_write_back", func(t *testing.T) {
		a, b := mk(t)
		if _, err := b.Write([]byte("ping")); err != nil {
			t.Fatalf("b.Write: %v", err)
		}
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			t.Skip("peer has no CloseWrite")
		}
		data, term := readAllUntilTerminal(t, a, 2*time.Second)
		if !bytes.Equal(data, []byte("ping")) {
			t.Fatalf("a read %q, want ping", data)
		}
		want(t, "a read after peer FIN", term, outEOF)
		// a can still write; b (read side open) receives it.
		if _, err := a.Write([]byte("pong")); err != nil {
			t.Fatalf("a.Write after peer FIN: %v", err)
		}
		got, bterm := readOut(t, b, 2*time.Second)
		if bterm != outOK {
			t.Fatalf("b.Read reply outcome %v", bterm)
		}
		_ = got
	})

	// 2. Local half-close: a CloseWrites; b reads a's data then EOF; b can still reply.
	t.Run("local_halfclose", func(t *testing.T) {
		a, b := mk(t)
		if _, err := a.Write([]byte("data")); err != nil {
			t.Fatalf("a.Write: %v", err)
		}
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			t.Skip("a has no CloseWrite")
		}
		data, term := readAllUntilTerminal(t, b, 2*time.Second)
		if !bytes.Equal(data, []byte("data")) {
			t.Fatalf("b read %q, want data", data)
		}
		want(t, "b read after a FIN", term, outEOF)
		if _, err := b.Write([]byte("reply")); err != nil {
			t.Fatalf("b.Write: %v", err)
		}
		if _, err := b.Write([]byte("reply")); err != nil {
			t.Fatalf("b.Write: %v", err)
		}
		_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
		rbuf := make([]byte, 8)
		rn, rerr := io.ReadFull(a, rbuf[:5])
		if rerr != nil || string(rbuf[:rn]) != "reply" {
			t.Fatalf("a read reply = %q err=%v, want \"reply\"", rbuf[:rn], rerr)
		}
		a.Close()
	})

	// 3. Peer full close: a reads any data then EOF, and further writes eventually fail
	//    (broken pipe or reset), like writing to a fully-closed TCP peer.
	t.Run("peer_full_close_then_write_fails", func(t *testing.T) {
		a, b := mk(t)
		if _, err := b.Write([]byte("bye")); err != nil {
			t.Fatalf("b.Write: %v", err)
		}
		b.Close() // full close
		data, term := readAllUntilTerminal(t, a, 2*time.Second)
		if !bytes.Equal(data, []byte("bye")) {
			t.Fatalf("a read %q, want bye", data)
		}
		want(t, "a read after peer full close", term, outEOF, outReset)
		want(t, "a write after peer full close", writeUntilTerminal(t, a, 2*time.Second), outBrokenPipe, outReset)
	})

	// 4. Abortive close (RST): a's Read observes a reset, not a clean EOF.
	t.Run("peer_reset", func(t *testing.T) {
		a, b := mk(t)
		tb, ok := b.(*net.TCPConn)
		if !ok {
			t.Skip("peer is not *net.TCPConn")
		}
		tb.SetLinger(0)
		tb.Close() // RST
		_, term := readOut(t, a, 2*time.Second)
		want(t, "a read after peer RST", term, outReset)
	})

	// 4b. Data then RST: revln's ordered framing guarantees that bytes sent before Reset
	//     are delivered first. Unix TCP does the same in this scenario. Windows TCP may
	//     discard its queued receive data and return WSAECONNRESET immediately.
	t.Run("peer_data_then_reset", func(t *testing.T) {
		a, b := mk(t)
		_, relay := a.(*conn)
		tb, ok := b.(*net.TCPConn)
		if !ok {
			t.Skip("peer is not *net.TCPConn")
		}
		if _, err := tb.Write([]byte("hello")); err != nil {
			t.Fatalf("b.Write: %v", err)
		}
		time.Sleep(250 * time.Millisecond) // ensure "hello" is queued at a before the RST
		tb.SetLinger(0)
		tb.Close() // RST
		// First read: the buffered "hello". (Real TCP returns it before ECONNRESET.)
		_ = a.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		n, err := a.Read(buf)
		if classify(err) == outReset && n == 0 {
			if !relay && runtime.GOOS == "windows" {
				return // valid Winsock behavior for the real-TCP oracle
			}
			t.Fatalf("read after data-then-RST lost the pre-reset data (got reset immediately)")
		}
		if n > 0 && string(buf[:n]) != "hello" {
			t.Fatalf("pre-reset data = %q, want hello", buf[:n])
		}
		// A subsequent read reports the reset.
		_, term := readOut(t, a, 2*time.Second)
		want(t, "read after draining pre-reset data", term, outReset)
	})

	// 5. Read deadline expires, then the conn is still usable.
	t.Run("read_deadline_then_reuse", func(t *testing.T) {
		a, b := mk(t)
		_, term := readOut(t, a, 100*time.Millisecond) // nothing sent → deadline
		want(t, "idle read", term, outDeadline)
		if _, err := b.Write([]byte("z")); err != nil {
			t.Fatalf("b.Write: %v", err)
		}
		_ = a.SetReadDeadline(time.Time{})
		if _, o := readOut(t, a, 2*time.Second); o != outOK {
			t.Fatalf("read after deadline reset outcome %v, want ok", o)
		}
	})

	// 6. Simultaneous close must not hang.
	t.Run("simultaneous_close", func(t *testing.T) {
		a, b := mk(t)
		done := make(chan struct{}, 2)
		go func() { a.Close(); done <- struct{}{} }()
		go func() { b.Close(); done <- struct{}{} }()
		for range 2 {
			select {
			case <-done:
			case <-time.After(6 * time.Second):
				t.Fatal("close hung")
			}
		}
	})

	// 7. Abortive close (a resets): the peer observes a reset, not a clean EOF.
	t.Run("local_abortive_close", func(t *testing.T) {
		a, b := mk(t)
		if rc, ok := a.(interface{ ResetClose() error }); ok {
			rc.ResetClose() // relay
		} else if tc, ok := a.(*net.TCPConn); ok {
			tc.SetLinger(0)
			tc.Close() // oracle: SO_LINGER 0 + Close == RST
		} else {
			t.Skip("no abortive close")
		}
		_, term := readOut(t, b, 2*time.Second)
		want(t, "peer read after our abortive close", term, outReset)
	})

	// 8. Close with UNREAD inbound data → RST (TCP sends a reset, not a clean FIN, if you
	//    close a socket that still has unread receive data).
	t.Run("close_with_unread_data_resets", func(t *testing.T) {
		a, b := mk(t)
		if _, err := b.Write([]byte("unread-bytes")); err != nil {
			t.Fatalf("b.Write: %v", err)
		}
		time.Sleep(250 * time.Millisecond) // ensure the data is buffered at a before Close
		a.Close()                          // a never read it → abortive
		_, term := readOut(t, b, 2*time.Second)
		want(t, "peer read after close-with-unread", term, outReset)
	})

	// 9. CloseWrite THEN full Close: after a half-closes its write and then fully closes,
	//    the peer's subsequent writes must fail (the full close tears the connection down —
	//    for the relay this proves the StopSending reached the box even though the sender
	//    had already emitted its Fin for the CloseWrite). This guards the case where
	//    "CloseWrite→Close loses StopSending" finding.
	t.Run("closewrite_then_close_peer_write_fails", func(t *testing.T) {
		a, b := mk(t)
		cw, ok := a.(interface{ CloseWrite() error })
		if !ok {
			t.Skip("a has no CloseWrite")
		}
		cw.CloseWrite() // a's write half → b reads EOF
		_, term := readAllUntilTerminal(t, b, 2*time.Second)
		want(t, "b read after a CloseWrite", term, outEOF)
		a.Close() // full close → peer connection torn down
		want(t, "b write after a full close", writeUntilTerminal(t, b, 3*time.Second), outBrokenPipe, outReset)
	})
}

func TestFidelityRealTCP(t *testing.T) { runFidelityScenarios(t, realPair) }
func TestFidelityRelay(t *testing.T)   { runFidelityScenarios(t, relayPair) }

// TestFidelityDifferential is a STRICT differential: for scenarios whose outcome is
// deterministic on loopback, it records the real-TCP oracle's EXACT observed outcome and
// asserts the relay produces the identical one — not merely a member of a plausible set.
// This closes the gap that runFidelityScenarios (per-side allowed-sets) leaves: it proves
// the relay and the oracle chose the SAME outcome, not just individually-plausible ones.
func TestFidelityDifferential(t *testing.T) {
	scenarios := []struct {
		name string
		run  func(t *testing.T, mk pairMaker) outcome
	}{
		// Peer half-closes its write side → our read drains data then reports EOF.
		{"peer_halfclose_read_eof", func(t *testing.T, mk pairMaker) outcome {
			a, b := mk(t)
			if _, err := b.Write([]byte("x")); err != nil {
				t.Fatalf("b.Write: %v", err)
			}
			b.(interface{ CloseWrite() error }).CloseWrite()
			_, term := readAllUntilTerminal(t, a, 2*time.Second)
			return term
		}},
		// Peer gracefully full-closes with no unread data → our read reports EOF (FIN).
		{"peer_graceful_close_read_eof", func(t *testing.T, mk pairMaker) outcome {
			a, b := mk(t)
			b.Close()
			_, term := readAllUntilTerminal(t, a, 2*time.Second)
			return term
		}},
		// Peer RSTs → our read reports a reset.
		{"peer_rst_read_reset", func(t *testing.T, mk pairMaker) outcome {
			a, b := mk(t)
			tb := b.(*net.TCPConn)
			tb.SetLinger(0)
			tb.Close()
			_, term := readOut(t, a, 2*time.Second)
			return term
		}},
		// We half-close our write side → the peer reads its data then EOF.
		{"local_closewrite_peer_reads_eof", func(t *testing.T, mk pairMaker) outcome {
			a, b := mk(t)
			if _, err := a.Write([]byte("y")); err != nil {
				t.Fatalf("a.Write: %v", err)
			}
			a.(interface{ CloseWrite() error }).CloseWrite()
			_, term := readAllUntilTerminal(t, b, 2*time.Second)
			return term
		}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			var oracle, relay outcome
			t.Run("oracle", func(t *testing.T) { oracle = sc.run(t, realPair) })
			t.Run("relay", func(t *testing.T) { relay = sc.run(t, relayPair) })
			if oracle != relay {
				t.Fatalf("relay outcome %v != oracle outcome %v (not observationally identical)", relay, oracle)
			}
		})
	}
}

// TestHoLIsolation: a stalled reader on one conn must NOT block data flowing on another
// conn — the flow-control property. Without per-conn windowing the shared demux loop
// would block on the stalled conn and starve the others.
func TestHoLIsolation(t *testing.T) {
	r := startRelay(t, relayOpts{})
	l := r.L
	defer l.Close()

	// conn A: the box-side peer will flood it, but the consumer side never reads → its
	// window closes and it stalls. conn B must still work end to end.
	aStall, brA := r.accept1(t)
	defer aStall.Close()
	defer brA.Close()
	bWork, brB := r.accept1(t)
	defer bWork.Close()
	defer brB.Close()

	// Flood A from the box side; the consumer never reads A, so A's window fills and the
	// box pump for A blocks — but only A.
	go func() {
		buf := make([]byte, 64*1024)
		for {
			if _, err := brA.Write(buf); err != nil {
				return
			}
		}
	}()

	// B must still round-trip promptly despite A being stalled.
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 5)
		_ = brB.SetReadDeadline(time.Now().Add(4 * time.Second))
		io.ReadFull(brB, buf)
		brB.Write(buf) // echo
	})

	deadline := time.Now().Add(4 * time.Second)
	_ = bWork.SetWriteDeadline(deadline)
	if _, err := bWork.Write([]byte("hello")); err != nil {
		t.Fatalf("B write blocked by stalled A: %v", err)
	}
	_ = bWork.SetReadDeadline(deadline)
	got := make([]byte, 5)
	if _, err := io.ReadFull(bWork, got); err != nil {
		t.Fatalf("B read blocked by stalled A: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("B echo = %q, want hello", got)
	}
	wg.Wait()
}
