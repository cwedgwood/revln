// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestCreditWireCompatibility(t *testing.T) {
	const consumerMiB, boxMiB = 3, 5
	for _, negotiated := range []bool{false, true} {
		t.Run(fmt.Sprintf("negotiated=%t", negotiated), func(t *testing.T) {
			consumerWindow, boxWindow := mib, mib
			if negotiated {
				consumerWindow, boxWindow = consumerMiB*mib, boxMiB*mib
			}
			t.Run("consumer", func(t *testing.T) {
				opts := ListenOptions{ReceiveWindowMiB: consumerMiB, CloseLinger: -1}
				l, peer, err := fakeBoxListen(t, opts, func(rq *listenRequest) []byte {
					if rq.ReceiveWindowMiB != consumerMiB {
						t.Errorf("consumer offer = %d MiB, want %d", rq.ReceiveWindowMiB, consumerMiB)
					}
					p := okResponse(rq)
					if negotiated {
						p = append(p, boxMiB)
					}
					return p // an older box ignores the offer and returns no additional byte
				})
				if err != nil {
					t.Fatal(err)
				}
				peer.mustSend(frameAccept, 1, nil)
				app, err := l.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer app.Close()
				exerciseCredit(t, peer, app, 1, consumerWindow, boxWindow)
			})

			t.Run("box", func(t *testing.T) {
				gate := &gatedListener{conns: make(chan net.Conn, 1), closed: make(chan struct{})}
				srv := &Server{
					Listen: func(context.Context, string, string) (net.Listener, error) {
						return gate, nil
					},
					ReceiveWindowMiB: boxMiB,
				}
				rq := &listenRequest{Network: "tcp", Address: "127.0.0.1:0"} // older consumer: no offer
				wantOffer := 0
				if negotiated {
					rq.ReceiveWindowMiB = consumerMiB
					wantOffer = boxMiB
				}
				peer, rs, _ := fakeConsumerServe(t, srv, rq)
				if rs.Code != CodeOK || rs.ReceiveWindowMiB != wantOffer {
					t.Fatalf("unexpected box response: %+v; want OK with offer %d", rs, wantOffer)
				}
				app, socket := net.Pipe()
				defer app.Close()
				defer socket.Close()
				gate.conns <- socket
				id, _ := peer.expect(frameAccept, 5*time.Second)
				exerciseCredit(t, peer, app, id, boxWindow, consumerWindow)
			})
		})
	}
}

func exerciseCredit(t *testing.T, peer *rawPeer, app net.Conn, id uint32, recvWindow, sendWindow int) {
	t.Helper()
	const wait = 5 * time.Second
	if err := app.SetDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	if err := peer.c.SetWriteDeadline(time.Now().Add(wait)); err != nil {
		t.Fatal(err)
	}
	frame := func(want byte) []byte {
		t.Helper()
		if err := peer.c.SetReadDeadline(time.Now().Add(wait)); err != nil {
			t.Fatal(err)
		}
		typ, gotID, p, err := peer.recv()
		if err != nil || typ != want || gotID != id {
			t.Fatalf("read (type %#x, id %d, bytes %d, err %v), want (type %#x, id %d)",
				typ, gotID, len(p), err, want, id)
		}
		return p
	}
	noFrame := func() {
		t.Helper()
		if err := peer.c.SetReadDeadline(time.Now().Add(40 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		typ, id, p, err := peer.recv()
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("unexpected frame at the limit: type %#x, id %d, bytes %d, err %v", typ, id, len(p), err)
		}
	}

	peer.mustSend(frameData, id, []byte("hello"))
	var received [5]byte
	if _, err := io.ReadFull(app, received[:]); err != nil || string(received[:]) != "hello" {
		t.Fatalf("application read %q, err %v", received, err)
	}
	if n := binary.BigEndian.Uint32(frame(frameWindowUpdate)); n != uint32(len(received)) {
		t.Fatalf("received %d bytes of credit for %d read bytes", n, len(received))
	}

	payload := bytes.Repeat([]byte{0x41}, 2*sendWindow+1)
	wrote := make(chan error, 1)
	go func() {
		_, err := app.Write(payload)
		wrote <- err
	}()
	drain := func(want int) {
		t.Helper()
		for offset := 0; offset < want; {
			p := frame(frameData)
			if len(p) == 0 || len(p) > want-offset || !bytes.Equal(p, payload[offset:offset+len(p)]) {
				t.Fatalf("expected at most %d more data bytes, got %d or invalid data", want-offset, len(p))
			}
			offset += len(p)
		}
	}
	drain(sendWindow)
	noFrame()
	peer.mustSend(frameWindowUpdate, id, binary.BigEndian.AppendUint32(nil, ^uint32(0)))
	drain(sendWindow) // even excessive credit can only reopen one full window
	noFrame()
	peer.mustSend(frameWindowUpdate, id, binary.BigEndian.AppendUint32(nil, 1))
	drain(1)
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, maxFrame)
	for range 2 * recvWindow / len(buf) {
		peer.mustSend(frameData, id, buf)
	}
	noFrame() // exactly two windows fit, even while the application is not reading
	peer.mustSend(frameData, id, buf[:1])
	frame(frameReset)
}

func TestCreditOptionBounds(t *testing.T) {
	for _, n := range []int{-1, 0, 1, 16, 17} {
		wantErr := n < 0 || n > 16
		if err := (&ListenOptions{ReceiveWindowMiB: n}).validate(); (err != nil) != wantErr {
			t.Errorf("ListenOptions credit %d: unexpected validation result %v", n, err)
		}
		if err := (&Server{ReceiveWindowMiB: n}).Validate(); (err != nil) != wantErr {
			t.Errorf("Server credit %d: unexpected validation result %v", n, err)
		}
	}
}

func TestCreditThroughputWithLatency(t *testing.T) {
	const oneWay = 30 * time.Millisecond
	const sizeMiB = 16
	for _, towardsBox := range []bool{false, true} {
		t.Run(fmt.Sprintf("towardsBox=%t", towardsBox), func(t *testing.T) {
			measure := func(windowMiB int) (duration time.Duration) {
				synctest.Test(t, func(t *testing.T) {
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					client, consumerLink := net.Pipe()
					box, boxLink := net.Pipe()
					defer client.Close()
					defer box.Close()
					defer consumerLink.Close()
					defer boxLink.Close()
					go propagateCreditTraffic(ctx, boxLink, consumerLink, oneWay)
					go propagateCreditTraffic(ctx, consumerLink, boxLink, oneWay)

					gate := &gatedListener{conns: make(chan net.Conn, 1), closed: make(chan struct{})}
					srv := Server{
						Listen: func(context.Context, string, string) (net.Listener, error) {
							return gate, nil
						},
						ReceiveWindowMiB: windowMiB,
					}
					go func() {
						_ = srv.Serve(ctx, box)
						box.Close()
					}()
					l, err := Listen(ctx, client, "tcp", "127.0.0.1:0",
						ListenOptions{ReceiveWindowMiB: windowMiB, CloseLinger: -1})
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
					app, socket := net.Pipe()
					defer app.Close()
					defer socket.Close()
					gate.conns <- socket
					c, err := l.Accept()
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					src, dst := app, c
					if towardsBox {
						src, dst = c, app
					}
					wrote := make(chan error, 1)
					start := time.Now()
					go func() {
						_, err := src.Write(make([]byte, sizeMiB*mib))
						wrote <- err
					}()
					if _, err := io.CopyN(io.Discard, dst, sizeMiB*mib); err != nil {
						t.Fatal(err)
					}
					duration = time.Since(start)
					if err := <-wrote; err != nil {
						t.Fatal(err)
					}
				})
				return duration
			}
			narrow, wide := measure(1), measure(8)
			t.Logf("1 MiB: %.1f MiB/s; 8 MiB: %.1f MiB/s (simulated 60 ms RTT)",
				sizeMiB/narrow.Seconds(), sizeMiB/wide.Seconds())
			if wide <= 0 || 3*wide >= narrow {
				t.Fatalf("want >3x throughput from larger credit, got durations %v vs %v", narrow, wide)
			}
		})
	}
}

// Each read enters the link independently; queued chunks can be in flight together
// instead of introducing a round trip for every Write or revln frame.
func propagateCreditTraffic(ctx context.Context, dst, src net.Conn, delay time.Duration) {
	type chunk struct {
		arrival time.Time
		data    []byte
	}
	inFlight := make(chan chunk, 1024)
	go func() {
		defer close(inFlight)
		buf := make([]byte, 64<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				select {
				case inFlight <- chunk{time.Now().Add(delay), bytes.Clone(buf[:n])}:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for c := range inFlight {
		if wait := time.Until(c.arrival); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
		if _, err := dst.Write(c.data); err != nil {
			return
		}
	}
}
func TestCreditAdvertisementBounds(t *testing.T) {
	for _, n := range []byte{0, 1, 16, 17, 31} {
		q := rqBytes()
		q[4] = n << 1
		rq, err := decodeListenRequest(q)
		if n > 16 {
			if !errors.Is(err, ErrProtocol) {
				t.Errorf("request credit %d: got %v, want ErrProtocol", n, err)
			}
		} else if err != nil || rq.ReceiveWindowMiB != int(n) {
			t.Errorf("request credit %d: decoded %+v, %v", n, rq, err)
		}
	}
	for _, testcase := range []struct {
		name string
		code ErrorCode
		tail []byte
		ok   bool
	}{
		{"min", CodeOK, []byte{1}, true},
		{"max", CodeOK, []byte{16}, true},
		{"zero", CodeOK, []byte{0}, false},
		{"too large", CodeOK, []byte{17}, false},
		{"max byte", CodeOK, []byte{255}, false},
		{"trailing garbage", CodeOK, []byte{8, 0}, false},
		{"refusal with offer", CodeDenied, []byte{8}, false},
	} {
		t.Run(testcase.name, func(t *testing.T) {
			p := (&listenResponse{Code: testcase.code, Network: "tcp", Address: "127.0.0.1:1"}).encode()
			rs, err := decodeListenResponse(append(p, testcase.tail...))
			if testcase.ok {
				if err != nil || rs.ReceiveWindowMiB != int(testcase.tail[0]) {
					t.Fatalf("decoded %+v, %v", rs, err)
				}
			} else if !errors.Is(err, ErrProtocol) {
				t.Fatalf("decode = %v, want ErrProtocol", err)
			}
		})
	}
}
