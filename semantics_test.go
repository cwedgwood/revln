// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// TestZeroLengthReadMatchesTCP is a DIFFERENTIAL test against a real loopback socket.
//
// internal/poll returns (0, nil) for a zero-length read on an OPEN descriptor without
// consulting the peer's state at all — it never issues the syscall — and only a locally
// closed descriptor turns it into an error. So a zero-length read must be (0, nil) even
// after the peer FIN'd or RST the connection, and an error only once WE closed. Getting
// this wrong the obvious way (falling into the blocking wait loop) hangs any caller that
// does Read(p[:0]) as a liveness probe.
func TestZeroLengthReadMatchesTCP(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows TCP may block an empty Read; revln intentionally returns (0, nil) consistently across platforms")
	}
	cases := []struct {
		name string
		// prep mutates the pair before the zero-length read; it returns whether the local
		// side was closed by the preparation.
		prep func(t *testing.T, a, b net.Conn)
	}{
		{"idle open conn", func(t *testing.T, a, b net.Conn) {}},
		{"after peer FIN", func(t *testing.T, a, b net.Conn) {
			if cw, ok := b.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			// Let the FIN land.
			_ = a.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 1)
			for {
				if _, err := a.Read(buf); err != nil {
					break
				}
			}
			_ = a.SetReadDeadline(time.Time{})
		}},
		{"with buffered data", func(t *testing.T, a, b net.Conn) {
			if _, err := b.Write([]byte("buffered")); err != nil {
				t.Fatalf("b.Write: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var oracle, relay struct {
				n   int
				err error
			}
			t.Run("oracle", func(t *testing.T) {
				a, b := realPair(t)
				tc.prep(t, a, b)
				oracle.n, oracle.err = readZero(t, a)
			})
			t.Run("relay", func(t *testing.T) {
				a, b := relayPair(t)
				tc.prep(t, a, b)
				relay.n, relay.err = readZero(t, a)
			})
			if oracle.n != relay.n || (oracle.err == nil) != (relay.err == nil) {
				t.Fatalf("zero-length read: relay (%d, %v) != oracle (%d, %v)",
					relay.n, relay.err, oracle.n, oracle.err)
			}
			if oracle.err != nil {
				t.Fatalf("real TCP returned an error for a zero-length read on an open conn: %v", oracle.err)
			}
		})
	}
}

// TestZeroLengthReadAfterLocalCloseMatchesTCP: once WE close, even a zero-length read
// must fail — internal/poll fails the readLock on a closed descriptor.
func TestZeroLengthReadAfterLocalCloseMatchesTCP(t *testing.T) {
	t.Run("oracle", func(t *testing.T) {
		a, _ := realPair(t)
		a.Close()
		if _, err := a.Read(nil); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("real TCP zero-length read after local Close = %v, want net.ErrClosed", err)
		}
	})
	t.Run("relay", func(t *testing.T) {
		a, _ := relayPair(t)
		a.Close()
		if _, err := a.Read(nil); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("relay zero-length read after local Close = %v, want net.ErrClosed", err)
		}
	})
}

// TestZeroLengthReadDoesNotBlock pins the property that motivated the differential: a
// zero-length read on an idle conn must return immediately, not park on the condition
// variable waiting for bytes that were never asked for.
func TestZeroLengthReadDoesNotBlock(t *testing.T) {
	a, _ := relayPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = a.Read(nil)
		_, _ = a.Read(make([]byte, 0))
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("zero-length Read blocked — it must return (0, nil) immediately")
	}
}

// TestZeroLengthReadIgnoresDeadline: because the kernel never blocks for an empty
// buffer, an already-expired read deadline must NOT turn a zero-length read into
// os.ErrDeadlineExceeded.
func TestZeroLengthReadIgnoresDeadline(t *testing.T) {
	t.Run("oracle", func(t *testing.T) {
		a, _ := realPair(t)
		_ = a.SetReadDeadline(time.Now().Add(-time.Second))
		if _, err := a.Read(nil); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Skipf("real TCP applies the deadline to a zero-length read on this platform: %v", err)
		}
	})
	t.Run("relay", func(t *testing.T) {
		a, _ := relayPair(t)
		_ = a.SetReadDeadline(time.Now().Add(-time.Second))
		if _, err := a.Read(nil); err != nil {
			t.Fatalf("relay zero-length read with an expired deadline = %v, want (0, nil)", err)
		}
	})
}

func readZero(t *testing.T, c net.Conn) (int, error) {
	t.Helper()
	done := make(chan struct{})
	var (
		n   int
		err error
	)
	go func() {
		defer close(done)
		n, err = c.Read(make([]byte, 0))
	}()
	select {
	case <-done:
		return n, err
	case <-time.After(3 * time.Second):
		t.Fatal("zero-length Read blocked")
		return 0, nil
	}
}

// TestSessionFailurePreservesCause: when the shared carrier dies under a live
// connection, the application must see the TRANSPORT error — not a bogus net.ErrClosed
// implying it closed the conn itself. Getting this wrong makes a network failure
// indistinguishable from an orderly local shutdown.
func TestSessionFailurePreservesCause(t *testing.T) {
	r := startRelay(t, relayOpts{})
	c, br := r.accept1(t)
	defer br.Close()

	// Kill the carrier under the session, hard.
	r.Box.Close()

	deadline := time.Now().Add(5 * time.Second)
	var werr error
	for time.Now().Before(deadline) {
		if _, werr = c.Write([]byte("payload")); werr != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if werr == nil {
		t.Fatal("Write kept succeeding after the carrier died")
	}
	if !errors.Is(werr, ErrSessionClosed) {
		t.Fatalf("Write after carrier death = %v, want a cause wrapping ErrSessionClosed", werr)
	}
	if errors.Is(werr, net.ErrClosed) {
		t.Fatalf("Write after carrier death = %v — a transport failure must not be reported as a local close", werr)
	}
	// The underlying transport error is still reachable for diagnosis. Which errno the
	// kernel reports depends on whether our read or our write noticed the dead peer
	// first, so accept any of the plausible set — the point is that SOMETHING concrete
	// survived, not a bare sentinel.
	if !errors.Is(werr, io.EOF) && !errors.Is(werr, syscall.ECONNRESET) && !errors.Is(werr, syscall.EPIPE) {
		t.Fatalf("session cause %v does not wrap the underlying transport error", werr)
	}
	if werr.Error() == ErrSessionClosed.Error() {
		t.Fatal("session cause is the bare sentinel: the transport detail was dropped")
	}

	if _, rerr := c.Read(make([]byte, 8)); !errors.Is(rerr, ErrSessionClosed) {
		t.Fatalf("Read after carrier death = %v, want a cause wrapping ErrSessionClosed", rerr)
	}
	if _, aerr := r.L.Accept(); !errors.Is(aerr, ErrSessionClosed) {
		t.Fatalf("Accept after carrier death = %v, want a cause wrapping ErrSessionClosed", aerr)
	}
}

// TestCarrierWriteFailurePreservesCause drives the OTHER failure path: the carrier is
// still readable but every write fails. The sender goroutine must report that write
// error as the session cause. A bare net.ErrClosed here would be indistinguishable from
// an orderly local close and would hide the real reason.
func TestCarrierWriteFailurePreservesCause(t *testing.T) {
	r := startRelay(t, relayOpts{})
	c, br := r.accept1(t)
	defer br.Close()

	// Make writes fail without closing the read side: an expired write deadline turns
	// every carrier write into a timeout error.
	if err := r.Consumer.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline on the carrier: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	var werr error
	for time.Now().Before(deadline) {
		if _, werr = c.Write([]byte("payload")); werr != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if werr == nil {
		t.Fatal("Write kept succeeding while every carrier write failed")
	}
	if !errors.Is(werr, ErrSessionClosed) {
		t.Fatalf("Write after a carrier write failure = %v, want a cause wrapping ErrSessionClosed", werr)
	}
	if !errors.Is(werr, os.ErrDeadlineExceeded) {
		t.Fatalf("session cause %v lost the underlying carrier write error", werr)
	}
}

// TestStandardErrnoMatching pins the promise that the relayed error taxonomy is
// interchangeable with a kernel socket's: code written with errors.Is(err,
// syscall.ECONNRESET) keeps working over revln.
func TestStandardErrnoMatching(t *testing.T) {
	r := startRelay(t, relayOpts{})
	c, br := r.accept1(t)
	defer br.Close()

	// Peer RST -> ErrReset, which must also match syscall.ECONNRESET.
	if err := br.(*net.TCPConn).SetLinger(0); err != nil {
		t.Fatalf("SetLinger: %v", err)
	}
	br.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := c.Read(make([]byte, 8))
	if !errors.Is(err, ErrReset) {
		t.Fatalf("Read after peer RST = %v, want ErrReset", err)
	}
	assertErrnoMatch(t, err, "ECONNRESET", errnoReset)

	// Peer closed its read side -> ErrBrokenPipe, which must match syscall.EPIPE.
	c2, br2 := r.accept1(t)
	defer br2.Close()
	if cr, ok := br2.(*net.TCPConn); ok {
		if err := cr.CloseRead(); err != nil {
			t.Fatalf("CloseRead: %v", err)
		}
	}
	// Push until the box's write to the peer fails and it reports StopSending. Each Write
	// carries its own deadline so a closed flow-control window cannot park the test.
	deadline := time.Now().Add(5 * time.Second)
	var w2 error
	for time.Now().Before(deadline) {
		_ = c2.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_, w2 = c2.Write(make([]byte, 32<<10))
		if w2 != nil && !errors.Is(w2, os.ErrDeadlineExceeded) {
			break
		}
		w2 = nil
	}
	if w2 == nil {
		// Whether a real socket surfaces the peer's closed read half as EPIPE or ECONNRESET
		// (and how quickly) is a kernel behavior, so this arm is genuinely platform
		// dependent. The INVARIANT it guards — the sentinel is returned and matches the
		// portable errno — is covered deterministically by TestBrokenPipeErrnoIsDeterministic
		// and TestResetErrnoIsDeterministic, which drive the frames directly.
		t.Skip("box-side peer never reported a broken write half on this platform " +
			"(the invariant is covered deterministically by TestBrokenPipeErrnoIsDeterministic)")
	}
	if errors.Is(w2, ErrBrokenPipe) {
		assertErrnoMatch(t, w2, "EPIPE", errnoBrokenPipe)
	} else if !errors.Is(w2, ErrReset) {
		t.Fatalf("Write to a peer with a closed read half = %v, want ErrBrokenPipe or ErrReset", w2)
	}
}

// assertErrnoMatch checks errors.Is(err, <errno>) for every errno the sentinel claims to
// stand in for. On plan9 the list is empty and the check is vacuous by design.
func assertErrnoMatch(t *testing.T, err error, name string, errnos []error) {
	t.Helper()
	if len(errnos) == 0 {
		t.Logf("no portable %s on this platform — identity matching only", name)
		return
	}
	for _, errno := range errnos {
		if !errors.Is(err, errno) {
			t.Fatalf("errors.Is(%v, %s) = false — the sentinel must match the real errno", err, name)
		}
	}
}

// TestSentinelsAreNetErrors: ErrReset and ErrBrokenPipe must satisfy net.Error with
// Timeout()==false so code that type-switches on net.Error behaves as it would against a
// real socket.
func TestSentinelsAreNetErrors(t *testing.T) {
	for _, e := range []error{ErrReset, ErrBrokenPipe, ErrProtocol} {
		ne, ok := errors.AsType[net.Error](e)
		if !ok {
			t.Fatalf("%v does not implement net.Error", e)
		}
		if ne.Timeout() {
			t.Fatalf("%v reports Timeout()==true", e)
		}
		if temporaryReports(ne) {
			t.Fatalf("%v reports Temporary()==true", e)
		}
	}
	if errors.Is(ErrReset, ErrBrokenPipe) {
		t.Fatal("ErrReset must not match ErrBrokenPipe")
	}
	if !errors.Is(ErrRemoteClosed, net.ErrClosed) {
		t.Fatal("ErrRemoteClosed must also match net.ErrClosed so ordinary Accept loops terminate")
	}
	if errors.Is(ErrReset, io.EOF) {
		t.Fatal("ErrReset must not match io.EOF")
	}
}

// temporaryReports calls the deprecated net.Error.Temporary in one place, isolating the
// deprecation warning. Older code still type-switches on it, so the sentinels must
// answer it correctly.
func temporaryReports(ne net.Error) bool {
	type temporary interface{ Temporary() bool }
	if t, ok := ne.(temporary); ok {
		return t.Temporary()
	}
	return false
}

// TestDeadlineSettersMatchTCP is a DIFFERENTIAL test of net.Conn's deadline contract.
//
// A kernel socket's descriptor stays valid after the PEER closes or resets: setting a
// deadline still succeeds, and only the next Read/Write reports io.EOF or ECONNRESET.
// Only closing the descriptor OURSELVES makes the setters fail. Getting this backwards
// turns an ordinary "arm a deadline, then read" sequence into a spurious error whenever
// a reset happens to win the race.
func TestDeadlineSettersMatchTCP(t *testing.T) {
	cases := []struct {
		name string
		prep func(t *testing.T, a, b net.Conn)
	}{
		{"open conn", func(t *testing.T, a, b net.Conn) {}},
		{"after peer FIN", func(t *testing.T, a, b net.Conn) {
			if cw, ok := b.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			drain(t, a)
		}},
		{"after peer reset", func(t *testing.T, a, b net.Conn) {
			if tb, ok := b.(*net.TCPConn); ok {
				_ = tb.SetLinger(0)
				tb.Close()
			} else if rc, ok := b.(interface{ ResetClose() error }); ok {
				_ = rc.ResetClose()
			}
			drain(t, a)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var oracle, relay [3]bool
			t.Run("oracle", func(t *testing.T) {
				a, b := realPair(t)
				tc.prep(t, a, b)
				oracle = deadlineSetterResults(a)
			})
			t.Run("relay", func(t *testing.T) {
				a, b := relayPair(t)
				tc.prep(t, a, b)
				relay = deadlineSetterResults(a)
			})
			if oracle != relay {
				t.Fatalf("deadline setters succeeded %v on the relay, %v on real TCP "+
					"(read, write, both)", relay, oracle)
			}
			for i, ok := range oracle {
				if !ok {
					t.Fatalf("real TCP failed deadline setter %d on a conn we never closed", i)
				}
			}
		})
	}

	// The other half of the contract: once WE close, all three must fail.
	t.Run("after local close", func(t *testing.T) {
		for name, mk := range map[string]func(t *testing.T) (net.Conn, net.Conn){
			"oracle": realPair,
			"relay":  relayPair,
		} {
			a, _ := mk(t)
			a.Close()
			got := deadlineSetterResults(a)
			if got != [3]bool{false, false, false} {
				t.Fatalf("%s: deadline setters after our own Close succeeded %v, want all to fail", name, got)
			}
		}
	})
}

// deadlineSetterResults reports whether SetReadDeadline, SetWriteDeadline and SetDeadline
// each succeeded.
func deadlineSetterResults(c net.Conn) [3]bool {
	d := time.Now().Add(time.Hour)
	return [3]bool{
		c.SetReadDeadline(d) == nil,
		c.SetWriteDeadline(d) == nil,
		c.SetDeadline(d) == nil,
	}
}

// drain reads until a terminal condition so the peer's FIN or reset has definitely been
// observed before the deadline setters are exercised.
func drain(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	for {
		if _, err := c.Read(buf); err != nil {
			break
		}
	}
	_ = c.SetReadDeadline(time.Time{})
}
