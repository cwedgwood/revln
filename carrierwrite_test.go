// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// shapeCheckingConn checks every Write against the promise README makes to carrier
// authors: a Write is the preamble or one or more whole frames, and is no larger than
// maxCarrierWrite.
type shapeCheckingConn struct {
	net.Conn
	t        *testing.T
	mu       sync.Mutex
	preamble bool // the next Write may be the preamble
	writes   int
}

func (c *shapeCheckingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	first := c.preamble
	c.preamble = false
	c.mu.Unlock()
	if len(p) > maxCarrierWrite {
		c.t.Errorf("a single Write of %d bytes, above the promised %d", len(p), maxCarrierWrite)
	}
	if first && len(p) == preambleLen && readPreamble(bytes.NewReader(p)) == nil {
		return c.Conn.Write(p)
	}
	r := bytes.NewReader(p)
	for r.Len() > 0 {
		if _, _, _, err := readFrame(r); err != nil {
			c.t.Errorf("a Write of %d bytes is not whole frames: %v", len(p), err)
			break
		}
	}
	return c.Conn.Write(p)
}

// TestCarrierWritesAreWholeFrames runs a session with bulk data both ways, a reset and an
// orderly close, and checks every Write either side makes to the carrier.
func TestCarrierWritesAreWholeFrames(t *testing.T) {
	consumerEnd, boxEnd := tcpCarrier(t)
	consumer := &shapeCheckingConn{Conn: consumerEnd, t: t, preamble: true}
	box := &shapeCheckingConn{Conn: boxEnd, t: t, preamble: true}
	srv := &Server{Listen: LoopbackPolicy(0, 0), MaxTTL: time.Minute}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(context.Background(), box); boxEnd.Close() }()

	l, err := Listen(t.Context(), consumer, "tcp", "127.0.0.1:0", ListenOptions{ReceiveWindowMiB: 1})
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 3<<20+12345) // several windows, not a multiple of any frame size
	rand.Read(payload)

	for _, towardsBox := range []bool{false, true} {
		peer, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		src, dst := peer, c
		if towardsBox {
			src, dst = c, peer
		}
		go func() {
			_, _ = src.Write(payload)
			if hc, ok := src.(HalfCloser); ok {
				_ = hc.CloseWrite()
			} else {
				_ = src.(*net.TCPConn).CloseWrite()
			}
		}()
		got, err := io.ReadAll(dst)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("towardsBox=%v: relayed %d of %d bytes intact, err %v", towardsBox, len(got), len(payload), err)
		}
		c.Close()
		peer.Close()
	}

	// An abortive close as well, for its Reset frame.
	peer, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.(ResetCloser).ResetClose(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(peer)
	peer.Close()

	if err := l.Close(); err != nil {
		t.Fatalf("Listener.Close: %v", err)
	}
	if err := serveResultWithin(t, served, 10*time.Second); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if consumer.writes < 100 || box.writes < 100 {
		t.Fatalf("too few writes to mean anything: consumer %d, box %d", consumer.writes, box.writes)
	}
}

// TestEveryFrameFitsOneCarrierWrite: no frame either side sends can exceed the promised
// bound. Data is chunked to maxDataFrame; every other frame's payload is bounded far
// below it by the codec's own limits.
func TestEveryFrameFitsOneCarrierWrite(t *testing.T) {
	if maxCarrierWrite != 32777 {
		t.Fatalf("maxCarrierWrite = %d; README and the package doc promise 32777", maxCarrierWrite)
	}
	largestResponse := (&listenResponse{
		Code:    CodeAddrInUse,
		Message: string(make([]byte, maxMessageLen)),
		Network: string(make([]byte, maxNetworkLen)),
		Address: string(make([]byte, maxAddrLen)),
	}).encode()
	largestRequest := (&listenRequest{
		ReceiveWindowMiB: 1,
		Network:          string(make([]byte, maxNetworkLen)),
		Address:          string(make([]byte, maxAddrLen)),
	}).encode()
	for name, n := range map[string]int{
		"ListenResponse": len(largestResponse),
		"ListenRequest":  len(largestRequest),
		"reason":         maxResetReason,
		"Accept":         maxAddrLen,
		"Data":           maxDataFrame,
	} {
		if frameHdrLen+n > maxCarrierWrite {
			t.Errorf("the largest %s frame is %d bytes, above %d", name, frameHdrLen+n, maxCarrierWrite)
		}
	}
}
