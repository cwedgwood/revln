// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

// This file implements the native wire protocol (v4), shared by the box side
// (server.go) and consumer side (listen.go). It is self-identifying and versioned
// independently of any carrier; see PROTOCOL.md for the normative specification.
//
// A session runs over one already-established, ordered, reliable, 8-bit-clean carrier
// (any net.Conn). It opens with a fixed preamble in each direction, then a control
// exchange that carries the remote listen request and its result, then a frame mux that
// carries many virtual connections by connID:
//
//	preamble = | magic:6 "REVLN\x00" | version:2 (BE) |
//	frame    = | type:1 | connID:4 (BE) | length:4 (BE) | payload:length |
//
// connID 0 is reserved for session control (ListenRequest, ListenResponse,
// CloseListener, ListenerClosed) and never carries data. Data connections use
// connID >= 1.

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"unicode/utf8"
)

// ProtocolVersion is the native revln wire-protocol version implemented by this
// package. Both peers send it in the preamble; a mismatch fails the handshake with a
// *VersionError before any framing is attempted, so a stale binary on either end
// cannot silently mis-parse frames. Bump on any incompatible wire change.
const ProtocolVersion uint16 = 4

// protoMagic makes the native protocol self-identifying: a peer that is not speaking
// revln (an HTTP server, a TLS record, a proxy error page) is rejected immediately
// rather than being mis-framed.
const protoMagic = "REVLN\x00"

const preambleLen = len(protoMagic) + 2

// Frame types (wire protocol v4). The set reproduces TCP's observable connection
// lifecycle over one multiplexed carrier, plus control frames that make the listen
// request, its result, listener shutdown, and clean session drain expressible natively.
//
// Direction column: C = consumer (the side that calls Listen), B = box (the side that
// runs Server.Serve and owns the real net.Listener).
const (
	frameAccept       byte = 0x01 // B->C  connID>0  new inbound connection; payload = peer address (UTF-8, <= maxAddrLen)
	frameData         byte = 0x02 // both  connID>0  opaque bytes (consumes send window)
	frameFin          byte = 0x03 // both  connID>0  write-half close (SHUT_WR); payload MUST be empty
	frameAck          byte = 0x04 // B->C  connID>0  our write half + FIN was delivered to the box-side peer; payload MUST be empty
	frameStopSending  byte = 0x05 // both  connID>0  read-half close (SHUT_RD); peer's writes fail with EPIPE; payload MUST be empty
	frameReset        byte = 0x06 // both  connID>0  abortive close (RST); payload MAY be a UTF-8 reason (<= maxResetReason)
	frameWindowUpdate byte = 0x07 // both  connID>0  payload = credit:uint32 (BE) of freed receive buffer

	frameListenRequest  byte = 0x08 // C->B  connID==0  TTL, flags, receive window, requested network+address
	frameListenResponse byte = 0x09 // B->C  connID==0  result code, receive window, message, actual bound network+address
	frameCloseListener  byte = 0x0A // C->B  connID==0  stop accepting and release the bound address; payload MUST be empty
	frameListenerClosed byte = 0x0B // B->C  connID==0  the remote listener is no longer accepting; payload MAY be a UTF-8 reason
	frameCloseSession   byte = 0x0C // C->B  connID==0  listener is closed and all handed-out conns settled; payload MUST be empty
	frameSessionClosed  byte = 0x0D // B->C  connID==0  clean session shutdown acknowledged; payload MUST be empty
)

// controlConnID is the reserved session/control connection id. It carries only the
// 0x08..0x0D control frames and never carries application bytes.
const controlConnID uint32 = 0

// maxFrame bounds a single frame's payload so a malformed or hostile length cannot make
// the peer allocate unbounded memory. Data is re-chunked to fit; callers never see this
// boundary as anything but a normal short read.
const maxFrame = 1 << 20 // 1 MiB

// maxDataFrame bounds the Data frames we send. A frame holds the shared carrier until it is
// written, so a full maxFrame from one connection would keep every other connection's
// frames waiting for all of it on a slow carrier. Peers may still send up to maxFrame.
const maxDataFrame = 32 << 10

// maxCarrierWrite is the largest single Write that Listen and Serve make to a carrier: a
// full Data frame. Every other frame is far smaller. README and the package doc promise
// this bound to carrier authors, so changing it changes a documented guarantee.
const maxCarrierWrite = frameHdrLen + maxDataFrame

const (
	mib                 = 1 << 20
	maxSendQueue        = mib
	minReceiveWindowMiB = 1
	maxReceiveWindowMiB = 16
	// DefaultReceiveWindowMiB is the per-connection receive window advertised when
	// ReceiveWindowMiB is zero.
	DefaultReceiveWindowMiB = 8
)

// creditWindows are fixed for the session and applied independently to each stream.
type creditWindows struct {
	recv int // our advertised receive window, in bytes
	send int // the peer's advertised receive window, in bytes
}

func sessionWindows(localMiB, peerMiB uint8) creditWindows {
	return creditWindows{recv: int(localMiB) * mib, send: int(peerMiB) * mib}
}

// receiveWindowMiB resolves a validated configuration value to the advertised window.
func receiveWindowMiB(configured int) uint8 {
	return uint8(cmp.Or(configured, DefaultReceiveWindowMiB))
}

func validWindowMiB(n uint8) bool {
	return n >= minReceiveWindowMiB && n <= maxReceiveWindowMiB
}

func addCredit(remaining, limit int, credit uint32) int {
	// Clamp before converting an untrusted uint32 to int on 32-bit platforms.
	return min(limit, remaining+int(min(credit, uint32(limit))))
}

func validateReceiveWindowMiB(n int) error {
	if n < 0 || n > maxReceiveWindowMiB {
		return fmt.Errorf("revln: ReceiveWindowMiB must be 0 (default) or %d..%d (got %d)",
			minReceiveWindowMiB, maxReceiveWindowMiB, n)
	}
	return nil
}

// maxResetReason bounds the OPTIONAL UTF-8 reason a Reset frame may carry. Reset and
// ListenerClosed MAY carry a bounded reason; Fin, Ack, StopSending, CloseListener,
// CloseSession and SessionClosed MUST carry none.
const maxResetReason = 256

// maxAddrLen bounds a peer-supplied address string (the Accept payload, and the network
// and address strings inside the control frames). A well-behaved peer sends a short
// host:port; the cap keeps a hostile peer from pinning a large backing array behind a
// stored string.
const maxAddrLen = 256

// maxNetworkLen bounds a peer-supplied network name ("tcp", "tcp4", "unix", ...).
const maxNetworkLen = 32

const frameHdrLen = 9 // type(1) + connID(4) + length(4)

// --- preamble ---------------------------------------------------------------

// ErrNotRevln is returned when the peer's opening bytes are not a revln preamble — the
// carrier is connected to something that does not speak this protocol at all.
var ErrNotRevln = errors.New("revln: peer did not send a revln preamble")

// VersionError reports a native protocol version mismatch. It is returned by both
// Listen and Server.Serve, before any frame is exchanged.
type VersionError struct {
	// Local is the version this build speaks (ProtocolVersion).
	Local uint16
	// Remote is the version the peer announced.
	Remote uint16
}

// Error implements error, reporting BOTH versions so the mismatch is actionable: you
// learn which side needs upgrading without reading logs on the other machine.
func (e *VersionError) Error() string {
	return fmt.Sprintf("revln: protocol version mismatch: local v%d, remote v%d", e.Local, e.Remote)
}

// writePreamble emits the self-identifying magic + version.
func writePreamble(w io.Writer) error {
	var b [preambleLen]byte
	copy(b[:], protoMagic)
	binary.BigEndian.PutUint16(b[len(protoMagic):], ProtocolVersion)
	_, err := w.Write(b[:])
	return err
}

// readPreamble reads the peer's magic + version and validates both. A wrong magic is
// ErrNotRevln; a wrong version is a *VersionError.
func readPreamble(r io.Reader) error {
	var b [preambleLen]byte
	// The magic is checked before waiting for the version, so a peer that is not revln
	// is identified by its first six bytes alone.
	if _, err := io.ReadFull(r, b[:len(protoMagic)]); err != nil {
		return err
	}
	if string(b[:len(protoMagic)]) != protoMagic {
		return ErrNotRevln
	}
	if _, err := io.ReadFull(r, b[len(protoMagic):]); err != nil {
		return err
	}
	if v := binary.BigEndian.Uint16(b[len(protoMagic):]); v != ProtocolVersion {
		return &VersionError{Local: ProtocolVersion, Remote: v}
	}
	return nil
}

// --- control payloads -------------------------------------------------------

// listenRequest is the consumer's remote-listen request, carried on connID 0.
//
//	ttlSeconds:uint32 | flags:uint8 | receiveWindowMiB:uint8 | network(str16) | address(str16)
type listenRequest struct {
	Network          string
	Address          string
	TTLSeconds       uint32
	Once             bool
	ReceiveWindowMiB uint8
}

const flagOnce uint8 = 1 << 0

const listenRequestFixedLen = 4 + 1 + 1

func (rq *listenRequest) encode() []byte {
	b := make([]byte, 0, listenRequestFixedLen+2+len(rq.Network)+2+len(rq.Address))
	b = binary.BigEndian.AppendUint32(b, rq.TTLSeconds)
	var flags uint8
	if rq.Once {
		flags |= flagOnce
	}
	b = append(b, flags, rq.ReceiveWindowMiB)
	b = appendString16(b, rq.Network)
	b = appendString16(b, rq.Address)
	return b
}

func decodeListenRequest(p []byte) (*listenRequest, error) {
	if len(p) < listenRequestFixedLen {
		return nil, fmt.Errorf("revln: short ListenRequest (%d bytes)", len(p))
	}
	rq := &listenRequest{
		TTLSeconds:       binary.BigEndian.Uint32(p[0:4]),
		Once:             p[4]&flagOnce != 0,
		ReceiveWindowMiB: p[5],
	}
	if !validWindowMiB(rq.ReceiveWindowMiB) {
		return nil, fmt.Errorf("revln: ListenRequest receive window %d MiB outside %d..%d: %w",
			rq.ReceiveWindowMiB, minReceiveWindowMiB, maxReceiveWindowMiB, ErrProtocol)
	}
	rest := p[listenRequestFixedLen:]
	var err error
	if rq.Network, rest, err = takeString16(rest, maxNetworkLen); err != nil {
		return nil, fmt.Errorf("revln: ListenRequest network: %w", err)
	}
	if rq.Address, rest, err = takeString16(rest, maxAddrLen); err != nil {
		return nil, fmt.Errorf("revln: ListenRequest address: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("revln: ListenRequest has %d trailing bytes", len(rest))
	}
	if !utf8.ValidString(rq.Network) {
		return nil, errors.New("revln: ListenRequest network is not valid UTF-8")
	}
	if !utf8.ValidString(rq.Address) {
		return nil, errors.New("revln: ListenRequest address is not valid UTF-8")
	}
	return rq, nil
}

// listenResponse is the box's answer, carried on connID 0.
//
//	code:uint8 | receiveWindowMiB:uint8 | message(str16) | network(str16) | address(str16)
//
// On success code is CodeOK, receiveWindowMiB is the box's receive window, message is
// empty, and network/address are the ACTUAL bound values (so a requested port 0 comes back
// as the real ephemeral port). A refusal carries a zero window: no session follows it.
type listenResponse struct {
	Code             ErrorCode
	ReceiveWindowMiB uint8
	Message          string
	Network          string
	Address          string

	// addr is the parsed form of Network/Address, filled in by the consumer's handshake
	// after validation. It is not part of the wire encoding.
	addr net.Addr
}

const listenResponseFixedLen = 1 + 1

func (rs *listenResponse) encode() []byte {
	b := make([]byte, 0, listenResponseFixedLen+6+len(rs.Message)+len(rs.Network)+len(rs.Address))
	b = append(b, byte(rs.Code), rs.ReceiveWindowMiB)
	b = appendString16(b, rs.Message)
	b = appendString16(b, rs.Network)
	b = appendString16(b, rs.Address)
	return b
}

// maxMessageLen bounds the diagnostic text a peer may attach to a ListenResponse. The
// optional ListenerClosed and Reset reasons are bounded separately, by maxResetReason.
const maxMessageLen = 512

func decodeListenResponse(p []byte) (*listenResponse, error) {
	if len(p) < listenResponseFixedLen {
		return nil, fmt.Errorf("revln: short ListenResponse (%d bytes)", len(p))
	}
	rs := &listenResponse{Code: ErrorCode(p[0]), ReceiveWindowMiB: p[1]}
	switch {
	case rs.Code == CodeOK && !validWindowMiB(rs.ReceiveWindowMiB):
		return nil, fmt.Errorf("revln: ListenResponse receive window %d MiB outside %d..%d: %w",
			rs.ReceiveWindowMiB, minReceiveWindowMiB, maxReceiveWindowMiB, ErrProtocol)
	case rs.Code != CodeOK && rs.ReceiveWindowMiB != 0:
		return nil, fmt.Errorf("revln: ListenResponse refusal carries a receive window: %w", ErrProtocol)
	}
	rest := p[listenResponseFixedLen:]
	var err error
	if rs.Message, rest, err = takeString16(rest, maxMessageLen); err != nil {
		return nil, fmt.Errorf("revln: ListenResponse message: %w", err)
	}
	if rs.Network, rest, err = takeString16(rest, maxNetworkLen); err != nil {
		return nil, fmt.Errorf("revln: ListenResponse network: %w", err)
	}
	if rs.Address, rest, err = takeString16(rest, maxAddrLen); err != nil {
		return nil, fmt.Errorf("revln: ListenResponse address: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("revln: ListenResponse has %d trailing bytes: %w", len(rest), ErrProtocol)
	}
	// Every textual field is normatively UTF-8 (PROTOCOL.md §4.2). Validating on decode
	// means a diagnostic message or a bound address is never handed to an application, a
	// log, or an error string as arbitrary bytes.
	if !utf8.ValidString(rs.Message) {
		return nil, errors.New("revln: ListenResponse message is not valid UTF-8")
	}
	if !utf8.ValidString(rs.Network) {
		return nil, errors.New("revln: ListenResponse network is not valid UTF-8")
	}
	if !utf8.ValidString(rs.Address) {
		return nil, errors.New("revln: ListenResponse address is not valid UTF-8")
	}
	return rs, nil
}

func appendString16(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...)
}

// takeString16 decodes one length-prefixed string, rejecting a length beyond max so a
// hostile control frame cannot smuggle an oversized field past the frame bound.
func takeString16(b []byte, max int) (s string, rest []byte, err error) {
	if len(b) < 2 {
		return "", nil, errors.New("truncated length prefix")
	}
	n := int(binary.BigEndian.Uint16(b[0:2]))
	b = b[2:]
	if n > max {
		return "", nil, fmt.Errorf("length %d exceeds max %d", n, max)
	}
	if len(b) < n {
		return "", nil, fmt.Errorf("truncated value (want %d, have %d)", n, len(b))
	}
	return string(b[:n]), b[n:], nil
}

// --- framing ----------------------------------------------------------------

// chanWriter serializes all frame writes to one shared carrier. Many goroutines write
// to the single carrier (per-connection senders/pumps plus the control path), so the
// header+payload of a frame must not interleave with another frame. A mutex does the
// serialization. Write deadlines are NOT handled here: they live in each conn's bounded
// outbound queue so a deadline bounds the enqueue and never corrupts the shared framing;
// teardown unblocks a stuck writer by setting a write deadline on the carrier directly.
//
// Each frame reaches the carrier in a single Write. Carriers that wrap every Write in a
// unit of their own, such as a WebSocket message or a TLS record, then carry one frame
// per unit rather than a header and its payload separately.
type chanWriter struct {
	w   io.Writer
	mu  sync.Mutex
	buf []byte // the frame being written; reused across frames, guarded by mu
}

func newChanWriter(w io.Writer) *chanWriter {
	return &chanWriter{w: w}
}

// writeFrame serializes one frame to the shared carrier.
func (cw *chanWriter) writeFrame(typ byte, connID uint32, payload []byte) error {
	if len(payload) > maxFrame {
		return fmt.Errorf("revln: frame payload %d exceeds max %d", len(payload), maxFrame)
	}
	cw.mu.Lock()
	defer cw.mu.Unlock()

	frame := cw.buf[:0]
	if need := frameHdrLen + len(payload); cap(frame) < need {
		frame = make([]byte, 0, need) // exactly: append's growth would overshoot the cap below
	}
	frame = append(frame, typ)
	frame = binary.BigEndian.AppendUint32(frame, connID)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(payload)))
	frame = append(frame, payload...)
	// Keep the buffer for the next frame, unless an unusually large frame grew it: a
	// session must not pin a full maxFrame for the rest of its life.
	if cap(frame) <= frameHdrLen+maxDataFrame {
		cw.buf = frame
	}
	_, err := cw.w.Write(frame)
	return err
}

// writeData sends bytes for connID as one or more DATA frames, each <= maxDataFrame. It
// returns the number of payload bytes actually committed to the wire before any error,
// so a caller can honor the net.Conn contract (Write returns bytes written).
func (cw *chanWriter) writeData(connID uint32, b []byte) (int, error) {
	committed := 0
	for len(b) > 0 {
		n := min(len(b), maxDataFrame)
		if err := cw.writeFrame(frameData, connID, b[:n]); err != nil {
			return committed, err
		}
		committed += n
		b = b[n:]
	}
	return committed, nil
}

// writeWindowUpdate sends a flow-control credit for connID: the peer may transmit
// `credit` more bytes of Data. A zero credit is never sent (nothing to grant).
func (cw *chanWriter) writeWindowUpdate(connID uint32, credit uint32) error {
	if credit == 0 {
		return nil
	}
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], credit)
	return cw.writeFrame(frameWindowUpdate, connID, p[:])
}

// parseWindowUpdate decodes a WindowUpdate payload into a credit. A malformed payload
// (wrong length) yields ok=false so the caller can treat it as a protocol error.
func parseWindowUpdate(payload []byte) (credit uint32, ok bool) {
	if len(payload) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(payload), true
}

// readFrame reads exactly one frame from r. It blocks until a full frame is available
// or r errors/EOFs. The payload length is bounded by maxFrame; per-type structural rules
// are enforced by checkFrame.
func readFrame(r io.Reader) (typ byte, connID uint32, payload []byte, err error) {
	var hdr [frameHdrLen]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	typ = hdr[0]
	connID = binary.BigEndian.Uint32(hdr[1:5])
	n := binary.BigEndian.Uint32(hdr[5:9])
	if n > maxFrame {
		err = fmt.Errorf("revln: frame length %d exceeds max %d", n, maxFrame)
		return
	}
	if n > 0 {
		payload = make([]byte, n)
		_, err = io.ReadFull(r, payload)
	}
	return
}

// checkFrame enforces the v4 structural rules that are independent of direction: which
// frame types may appear on the control connID, which must appear on a data connID, and
// the per-type payload constraints (empty, bounded reason, fixed width). It does NOT
// enforce direction — each side additionally rejects the types its peer must never send.
//
// Extension policy (strict): every unknown type is a protocol violation. There is
// no "ignore unknown frames" rule, because a frame the receiver cannot interpret may
// carry state the sender assumes was applied. A future version must be signalled in the
// preamble, not smuggled in as a new type.
func checkFrame(typ byte, connID uint32, payload []byte) error {
	control := connID == controlConnID
	switch typ {
	case frameListenRequest, frameListenResponse, frameCloseListener, frameListenerClosed, frameCloseSession, frameSessionClosed:
		if !control {
			return fmt.Errorf("revln: control frame 0x%02x on data connID %d", typ, connID)
		}
	case frameAccept, frameData, frameFin, frameAck, frameStopSending, frameReset, frameWindowUpdate:
		if control {
			return fmt.Errorf("revln: data frame 0x%02x on reserved control connID 0", typ)
		}
	default:
		return fmt.Errorf("revln: unknown frame type 0x%02x", typ)
	}
	switch typ {
	case frameFin, frameAck, frameStopSending, frameCloseListener, frameCloseSession, frameSessionClosed:
		if len(payload) != 0 {
			return fmt.Errorf("revln: frame 0x%02x must carry no payload (got %d bytes)", typ, len(payload))
		}
	case frameReset, frameListenerClosed:
		if len(payload) > maxResetReason {
			return fmt.Errorf("revln: frame 0x%02x reason %d bytes exceeds max %d", typ, len(payload), maxResetReason)
		}
		if !utf8.Valid(payload) {
			return fmt.Errorf("revln: frame 0x%02x reason is not valid UTF-8", typ)
		}
	case frameWindowUpdate:
		if len(payload) != 4 {
			return fmt.Errorf("revln: WindowUpdate payload must be 4 bytes (got %d)", len(payload))
		}
	case frameAccept:
		if len(payload) > maxAddrLen {
			return fmt.Errorf("revln: Accept address %d bytes exceeds max %d", len(payload), maxAddrLen)
		}
		if !utf8.Valid(payload) {
			return errors.New("revln: Accept address is not valid UTF-8")
		}
	}
	return nil
}

// capReason returns a bounded copy of an optional UTF-8 reason payload so a hostile
// peer's payload cannot pin a large backing array behind a stored string.
func capReason(b []byte) string {
	if len(b) > maxResetReason {
		b = b[:maxResetReason]
	}
	return string(b)
}
