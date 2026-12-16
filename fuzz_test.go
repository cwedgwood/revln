// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"bytes"
	"testing"
	"unicode/utf8"
)

// Fuzz targets for the parsing surface a hostile peer controls. They are deterministic:
// no goroutines, no I/O, no timing. Each asserts that parsing either fails cleanly or
// produces a value that survives a round trip within the declared bounds — never a
// panic, never an unbounded allocation.

// FuzzReadFrame drives the frame decoder with arbitrary bytes. readFrame must either
// error or return a frame whose payload is within maxFrame, and checkFrame must classify
// it without panicking.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{frameData, 0, 0, 0, 1, 0, 0, 0, 3, 'a', 'b', 'c'})
	f.Add([]byte{frameFin, 0, 0, 0, 1, 0, 0, 0, 0})
	f.Add([]byte{frameWindowUpdate, 0, 0, 0, 1, 0, 0, 0, 4, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{frameReset, 0, 0, 0, 1, 0, 0, 0, 1, 'x'})
	f.Add([]byte{frameData, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff})
	f.Add(append([]byte{frameListenRequest, 0, 0, 0, 0, 0, 0, 0, 12},
		(&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "1.2.3.4:5"}).encode()...))

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		for {
			typ, id, payload, err := readFrame(r)
			if err != nil {
				return
			}
			if len(payload) > maxFrame {
				t.Fatalf("readFrame returned a %d-byte payload, above maxFrame %d", len(payload), maxFrame)
			}
			if cerr := checkFrame(typ, id, payload); cerr != nil {
				return // out-of-spec frames are rejected, which is the whole point
			}
			// A frame that PASSES checkFrame must satisfy the structural invariants the
			// rest of the code relies on without re-checking them.
			switch typ {
			case frameFin, frameAck, frameStopSending, frameCloseListener, frameCloseSession, frameSessionClosed:
				if len(payload) != 0 {
					t.Fatalf("checkFrame accepted 0x%02x with a %d-byte payload", typ, len(payload))
				}
			case frameWindowUpdate:
				if _, ok := parseWindowUpdate(payload); !ok {
					t.Fatalf("checkFrame accepted a WindowUpdate that parseWindowUpdate rejects")
				}
			case frameReset, frameListenerClosed:
				if len(payload) > maxResetReason {
					t.Fatalf("checkFrame accepted an oversized reason (%d bytes)", len(payload))
				}
				if !utf8.Valid(payload) {
					t.Fatalf("checkFrame accepted a reason that is not valid UTF-8")
				}
			case frameAccept:
				if len(payload) > maxAddrLen {
					t.Fatalf("checkFrame accepted an oversized Accept address (%d bytes)", len(payload))
				}
				if !utf8.Valid(payload) {
					t.Fatalf("checkFrame accepted an Accept address that is not valid UTF-8")
				}
			}
			if typ == frameListenRequest || frameListenResponse == typ {
				if id != controlConnID {
					t.Fatalf("checkFrame accepted control frame 0x%02x on connID %d", typ, id)
				}
			}
		}
	})
}

// FuzzDecodeListenRequest drives the consumer-controlled control payload. A decode must
// either fail or round-trip exactly, with every field inside its declared bound.
func FuzzDecodeListenRequest(f *testing.F) {
	f.Add((&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:0"}).encode())
	f.Add((&listenRequest{ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp6", Address: "[::1]:8080", TTLSeconds: 60, Once: true}).encode())
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 0, 1, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		rq, err := decodeListenRequest(data)
		if err != nil {
			return
		}
		if rq == nil {
			t.Fatal("decodeListenRequest returned a nil request and a nil error")
		}
		if len(rq.Network) > maxNetworkLen {
			t.Fatalf("decoded network is %d bytes, above maxNetworkLen %d", len(rq.Network), maxNetworkLen)
		}
		if len(rq.Address) > maxAddrLen {
			t.Fatalf("decoded address is %d bytes, above maxAddrLen %d", len(rq.Address), maxAddrLen)
		}
		if !utf8.ValidString(rq.Network) || !utf8.ValidString(rq.Address) {
			t.Fatalf("decodeListenRequest accepted a field that is not valid UTF-8")
		}
		again, err := decodeListenRequest(rq.encode())
		if err != nil {
			t.Fatalf("re-encoding a decoded request produced an undecodable payload: %v", err)
		}
		if *again != *rq {
			t.Fatalf("round trip changed the request: %+v != %+v", again, rq)
		}
	})
}

// FuzzDecodeListenResponse drives the box-controlled control payload — the bytes a
// consumer parses before it trusts anything.
func FuzzDecodeListenResponse(f *testing.F) {
	f.Add((&listenResponse{Code: CodeOK, ReceiveWindowMiB: DefaultReceiveWindowMiB, Network: "tcp", Address: "127.0.0.1:1234"}).encode())
	f.Add((&listenResponse{Code: CodeDenied, Message: "nope"}).encode())
	f.Add([]byte{})
	f.Add([]byte{0})
	f.Add([]byte{0, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, data []byte) {
		rs, err := decodeListenResponse(data)
		if err != nil {
			return
		}
		if rs == nil {
			t.Fatal("decodeListenResponse returned a nil response and a nil error")
		}
		if len(rs.Message) > maxMessageLen {
			t.Fatalf("decoded message is %d bytes, above maxMessageLen %d", len(rs.Message), maxMessageLen)
		}
		if len(rs.Network) > maxNetworkLen {
			t.Fatalf("decoded network is %d bytes, above maxNetworkLen %d", len(rs.Network), maxNetworkLen)
		}
		if len(rs.Address) > maxAddrLen {
			t.Fatalf("decoded address is %d bytes, above maxAddrLen %d", len(rs.Address), maxAddrLen)
		}
		if !utf8.ValidString(rs.Message) || !utf8.ValidString(rs.Network) || !utf8.ValidString(rs.Address) {
			t.Fatalf("decodeListenResponse accepted a field that is not valid UTF-8")
		}
		again, err := decodeListenResponse(rs.encode())
		if err != nil {
			t.Fatalf("re-encoding a decoded response produced an undecodable payload: %v", err)
		}
		if *again != *rs {
			t.Fatalf("round trip changed the response: %+v != %+v", again, rs)
		}
	})
}

// FuzzReadPreamble drives the self-identifying handshake bytes: only the exact magic and
// version may be accepted.
func FuzzReadPreamble(f *testing.F) {
	var good bytes.Buffer
	if err := writePreamble(&good); err != nil {
		f.Fatalf("writePreamble: %v", err)
	}
	f.Add(good.Bytes())
	f.Add([]byte("REVLN\x00\x00\x01"))
	f.Add([]byte("HTTP/1.1"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		err := readPreamble(bytes.NewReader(data))
		if err == nil && !bytes.Equal(data[:min(len(data), preambleLen)], good.Bytes()) {
			t.Fatalf("readPreamble accepted %q, which is not the canonical preamble", data)
		}
	})
}
