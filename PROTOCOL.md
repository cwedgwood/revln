<!--
Copyright (C) 2026 cwedgwood
SPDX-License-Identifier: Apache-2.0
-->

# revln native wire protocol — version 4 (normative)

This document specifies the **native** revln protocol. It is self-identifying and
versioned **independently of any carrier**: nothing here depends on HTTP, and an
implementation that speaks only this document interoperates.

Key words **MUST**, **MUST NOT**, **SHOULD**, **MAY** are to be interpreted as in
RFC 2119.

## 1. Roles and carrier

Two roles:

- **Consumer** — the side that calls `Listen`. It can only make outbound connections.
- **Box** — the side that runs `Server.Serve`. It can bind addresses.

A **session** runs over exactly one **carrier**: an already-established, connected,
ordered, reliable, 8-bit-clean, bidirectional byte stream. Establishing the carrier is
out of scope, as are **authentication** and **confidentiality**: they are carrier
responsibilities, and this protocol provides neither.

Both peers **MUST** treat the carrier as untrusted input at every step.

Neither peer's frame-demultiplexing read loop may perform a **synchronous write** to the
carrier it is reading. The carrier is one bidirectional stream shared by both peers, so
a read loop that blocks in a write stops draining, and a peer blocked in the
mirror-image write never drains either — a deadlock over any carrier whose buffering is
smaller than the frames in flight. An implementation **MUST** therefore emit
read-loop-triggered frames (a `Reset` refusing an inbound connection, `ListenerClosed`,
`CloseSession`, `SessionClosed`) through a separate, non-blocking path, and **MUST**
bound that path rather than growing it without limit.

This specification places no requirement on the carrier beyond an ordered, reliable,
8-bit-clean byte stream. An *implementation* may impose more; this one requires
functional read/write deadlines, because it uses them to release blocked I/O during
cancellation and teardown.

## 2. Preamble

Immediately after the carrier is established, **each** peer **MUST** send, before any
frame:

```
preamble = | magic:6 | version:2 (big-endian) |
magic    = "REVLN\x00"            (0x52 0x45 0x56 0x4C 0x4E 0x00)
version  = 4
```

- The consumer **MUST** send its preamble first.
- The box **MUST** read and validate the consumer's preamble before sending its own, and
  **MUST** then send its own without waiting for anything further.
- The consumer **MUST NOT** send the ListenRequest until it has read and validated the
  box's preamble. A box of another version is thereby identified before it is sent
  anything it cannot parse, and because each step waits only for the one before it,
  the exchange needs no buffering in the carrier.
- A peer whose first 6 bytes are not `magic` **MUST** be rejected as "not revln"; the
  receiver **MUST NOT** attempt to parse further bytes as frames.
- A `version` other than 4 **MUST** cause the handshake to fail. The box **SHOULD**
  still send its own preamble (so the consumer can learn the box's version) and
  **SHOULD** then close, after discarding further input without parsing it until the
  consumer closes the carrier or a bound is reached. Closing earlier can cut off a
  consumer that is still writing its request and has not yet read the preamble.

There is no in-band version negotiation and no fallback: peers of different versions
refuse each other here, before any frame is parsed. A future incompatible version is
signalled by this field, not by adding frame types (see §7).

## 3. Frames

After the preamble, the carrier carries only frames:

```
frame = | type:1 | connID:4 (big-endian) | length:4 (big-endian) | payload:length |
```

- `length` **MUST NOT** exceed `1048576` (1 MiB, `maxFrame`). A receiver **MUST** reject
  a larger declared length **before** allocating.
- A sender **SHOULD** keep `Data` payloads well below that limit: a frame holds the shared
  carrier until it is written, so large frames delay every other connection on a slow
  carrier. This implementation sends at most 32 KiB per `Data` frame.
- `connID` `0` is **RESERVED** for session control. It **MUST NOT** carry application
  bytes.
- Data connections use `connID >= 1`. The box assigns them, and they are **CONCURRENTLY
  UNIQUE**: an id **MUST NOT** be assigned while a connection already using it is live.
  Ids of fully settled connections **MAY** be reused, which is what makes a 2^32 wrap
  survivable. Because the carrier is ordered, every frame for a settled connection has
  already been delivered before its id can be handed out again, so reuse is
  unambiguous. A box that cannot satisfy the uniqueness rule for a wrapped id **MUST**
  refuse the new connection rather than relay it.

### 3.1 Frame types

| type   | name           | direction    | connID | payload |
|--------|----------------|--------------|--------|---------|
| `0x01` | Accept         | box → consumer | `>0` | peer address, valid UTF-8, ≤ 256 bytes; **MAY** be empty |
| `0x02` | Data           | both         | `>0`   | opaque application bytes |
| `0x03` | Fin            | both         | `>0`   | **MUST** be empty |
| `0x04` | Ack            | box → consumer | `>0` | **MUST** be empty |
| `0x05` | StopSending    | both         | `>0`   | **MUST** be empty |
| `0x06` | Reset          | both         | `>0`   | **MAY** be a valid-UTF-8 reason, ≤ 256 bytes |
| `0x07` | WindowUpdate   | both         | `>0`   | `credit:4` (big-endian), **MUST** be exactly 4 bytes |
| `0x08` | ListenRequest  | consumer → box | `0`  | §4.1 |
| `0x09` | ListenResponse | box → consumer | `0`  | §4.2 |
| `0x0A` | CloseListener  | consumer → box | `0`  | **MUST** be empty |
| `0x0B` | ListenerClosed | box → consumer | `0`  | **MAY** be a valid-UTF-8 reason, ≤ 256 bytes |
| `0x0C` | CloseSession   | consumer → box | `0`  | **MUST** be empty |
| `0x0D` | SessionClosed  | box → consumer | `0`  | **MUST** be empty |

**Reset's optional payload is normative and unambiguous.** A Reset **MAY** carry a
reason of at most 256 bytes of valid UTF-8; a receiver **MUST** accept it and **MUST
NOT** treat its presence as an error, and **MUST** reject a reason that is not valid
UTF-8. Receivers **MAY** ignore the reason entirely (this implementation does, beyond
bounding and validating it). `Fin`, `Ack`, `StopSending`, `CloseListener`,
`CloseSession` and `SessionClosed` carry no payload and a receiver **MUST** reject one
that does.

### 3.2 Structural validation

A receiver **MUST** reject, as a fatal protocol violation that ends the session:

- any control frame (`0x08`–`0x0D`) on a `connID != 0`;
- any data frame (`0x01`–`0x07`) on `connID == 0`;
- a payload that violates the per-type rule in the table above;
- any normatively textual field that is not valid UTF-8;
- a frame type its peer is not permitted to send in that direction;
- **any** unknown type (see §7).

"Ends the session" means: stop processing frames, tear the session down, and surface a
protocol-violation error to the application.

## 4. Session establishment

### 4.1 ListenRequest (`0x08`)

```
| ttlSeconds:4 (BE) | flags:1 | receiveWindowMiB:1 | networkLen:2 (BE) | network | addressLen:2 (BE) | address |
```

- `ttlSeconds` — requested session lifetime; `0` means "the box's default".
- `flags` — bit 0 (`0x01`) = **Once**. Bits 1–7 are reserved, **MUST** be zero on send
  and **MUST** be ignored on receive.
- `receiveWindowMiB` — the consumer's receive window per connection, in MiB (§5.1).
  It **MUST** be in `1`–`16`; the box **MUST** reject any other value as a protocol
  violation before binding.
- `network` — a `net.Listen`-style network name, ≤ 32 bytes, valid UTF-8, **MUST NOT**
  be empty.
- `address` — a `net.Listen`-style address, ≤ 256 bytes, valid UTF-8. A zero port
  requests an ephemeral one.

The payload **MUST NOT** contain trailing bytes.

The consumer **MUST** send exactly one ListenRequest, as its first frame. A second one
is a protocol violation.

### 4.2 ListenResponse (`0x09`)

```
| code:1 | receiveWindowMiB:1 | messageLen:2 (BE) | message | networkLen:2 (BE) | network | addressLen:2 (BE) | address |
```

| code | meaning |
|------|---------|
| `0`  | OK — the address was bound |
| `1`  | address in use (retryable with a different address) |
| `2`  | denied by the box's policy |
| `3`  | bind failed for another reason |
| `4`  | unsupported network |
| `5`  | internal box error |

- `message` — diagnostic text, ≤ 512 bytes, valid UTF-8.
- `network` and `address` are valid UTF-8, ≤ 32 and ≤ 256 bytes respectively.
- A code outside the table is **undefined**. A consumer **MUST** reject it as a protocol
  violation rather than treat it as an unclassified refusal.
- On `code == 0`, `network` and `address` **MUST** be the network and address the box
  **ACTUALLY** bound, so a requested ephemeral port comes back resolved. Neither
  **MAY** be empty, and the box **MUST NOT** truncate either to fit the bound: if the
  real bound identity does not fit, the box **MUST** release it and answer `code == 5`
  (internal error) instead of reporting a different address.
- A consumer **MUST** reject an OK response whose `network` or `address` is empty, and
  **MUST NOT** substitute what it requested for a missing or malformed value. For a
  network whose address syntax it models, it **MUST** reject a malformed address rather
  than publish a listener whose reported endpoint is unusable.
- `receiveWindowMiB` — on `code == 0`, the box's receive window per connection, in MiB
  (§5.1), chosen independently of the consumer's and **MUST** be in `1`–`16`. On
  `code != 0` it **MUST** be `0`. A consumer **MUST** reject any other value as a
  protocol violation.
- On `code != 0`, the box **MUST** end the session; the consumer **MUST NOT** send
  further frames.

The payload **MUST NOT** contain trailing bytes.

The box **MUST** send exactly one ListenResponse, as its first frame.

### 4.3 Fail-closed

If the box has no listen policy configured, it **MUST** answer `code == 2` (denied) and
**MUST NOT** bind anything. There is no default policy.

## 5. Connection lifecycle

Each data `connID` reproduces a TCP connection's observable lifecycle.

| event | frame |
|-------|-------|
| the box accepted an inbound connection | `Accept` (payload = its peer address) |
| ordered application bytes | `Data` |
| write-half close (`SHUT_WR`) | `Fin` |
| read-half close (`SHUT_RD`) | `StopSending` |
| abortive close (RST) | `Reset` |
| flow-control credit | `WindowUpdate` |
| the box delivered our write half + FIN to its peer | `Ack` |

Rules:

- After sending `Fin` for a `connID`, a peer **MUST NOT** send further `Data` on it.
- After receiving `StopSending`, a peer **MUST NOT** send further `Data`; its
  application-level writes fail with a broken-pipe error.
- After sending or receiving `Reset`, a peer **MUST NOT** send anything further for that
  `connID` except that an in-flight `Reset` is tolerated.
- Bytes received **before** an ordered `Reset` **MUST** still be delivered to the
  application before the reset is reported. (This is friendlier than a kernel socket,
  which discards the receive buffer on RST; it is deliberate and is the only intentional
  divergence in the read path.)
- For **every** `Fin` the consumer sends, the box **MUST** eventually send exactly one
  of `Ack`, `StopSending` or `Reset` for that `connID`. This is what lets the consumer
  settle a connection instead of waiting forever.
- The box **MUST NOT** send `Ack` unless it genuinely half-closed its socket's write
  side after writing every received byte. If it cannot (the socket has no half-close, or
  the half-close failed), it **MUST** send `Reset` instead.

### 5.1 Flow control

Each direction of each `connID` has an independent credit window. The initial window is
**implicit** — no `WindowUpdate` is needed to open it. In each direction, the initial
credit and the credit limit are the **receiver's** advertised `receiveWindowMiB` times
`1048576` bytes: the consumer's from the ListenRequest for box → consumer data, the box's
from the ListenResponse for consumer → box data. The two values need not match, are
fixed for the life of the session, and apply separately to every connection.

A sender therefore has at most **one** window of uncredited `Data` outstanding per
connection, and pauses there until a `WindowUpdate` arrives.

- A sender **MUST NOT** send a `Data` payload larger than its remaining credit, and
  **MUST** deduct the payload length from that credit.
- A receiver sends `WindowUpdate` with the number of bytes it has freed. A sender
  **MUST** clamp a received credit to the peer's receive window before applying it
  and **MUST** clamp the running total to that same limit.
- A `WindowUpdate` with credit `0` **MUST NOT** be sent.
- A receiver **MUST** enforce a hard cap of twice its receive window in **retained** bytes per
  `connID` and **MUST** `Reset` the
  connection rather than retain beyond it. The second window is receiver-side slack for
  credit races, not a send allowance: a conforming sender never exceeds one window.
  "Retained" counts every received byte the
  receiver still holds, including bytes it has taken out of its queue for a write that
  has not yet completed — accounting only the queue would let a blocked write hide
  retained data and admit a further window behind it.

Because every connection has its own window, a stalled connection backpressures only
itself: the shared demultiplexer never blocks, so there is no head-of-line blocking
*between* connections. See README for the failure modes that *are* shared.

## 6. Listener lifecycle

- **`CloseListener` (consumer → box)** — stop accepting and release the bound address.
  Connections already relayed **MUST** keep working. The box **SHOULD** answer with
  `ListenerClosed`.
- **`ListenerClosed` (box → consumer)** — the box is no longer accepting: because the
  consumer asked, because `Once` took its single connection, or because the host's
  policy closed the listener. Existing connections are unaffected.
- **Session end** — closing the carrier ends the session and **MUST** be treated by the
  peer as an abort of every live connection. A TTL expiry is a session end.
- **`CloseSession` (consumer → box)** — sent after every connection handed to the
  consumer application has settled. It **IMPLIES** `CloseListener`: a consumer **MAY**
  send it without a preceding `CloseListener`, and a box that receives it **MUST**
  release the bound address and stop accepting exactly as if `CloseListener` had
  arrived first. (The consumer implementation in this repository does precisely that
  when it has no handed-out connections to drain, so the common case costs one control
  frame rather than two.) The box **MUST** wait for all corresponding box-side
  connections to settle, then answer `SessionClosed`.
- **`SessionClosed` (box → consumer)** — confirms a clean, fully drained session. The
  consumer may close the carrier after receiving it without turning unread terminal
  frames into a transport reset.
- **Clean end vs. abrupt end** — a session ends CLEANLY only once the `CloseSession` /
  `SessionClosed` exchange has completed; either side may then close the carrier. A
  carrier end-of-stream at any other point — with the listener still bound, or a
  relayed connection still live — is a session FAILURE, and a box **MUST NOT** report
  it as a clean shutdown.

A consumer that has closed its listener **SHOULD** keep the carrier open until the
connections it already handed to its application have finished, then close it. This is
what makes an orderly application shutdown (e.g. `http.Server.Shutdown`) possible.

## 7. Extension policy

Version 4 is deliberately **strict and closed**:

- Every unknown frame type **MUST** be rejected as a protocol violation. There is **no**
  "ignore unknown frames" rule, because a frame the receiver cannot interpret may carry
  state the sender assumes was applied — silently dropping it produces divergent views of
  the same connection.
- All type values other than `0x01`–`0x0D` are **reserved**. `0x0E`–`0x7F` are reserved
  for future core revisions; `0x80`–`0xFF` are reserved and **MUST NOT** be used for
  private experiments on a session that claims version 4.
- The undefined bits in `ListenRequest.flags` are reserved, **MUST** be sent as zero,
  and **MUST** be ignored on receipt. They are for hints a box may safely ignore; they
  **MUST NOT** change the meaning of any other field.
- An incompatible change to frame types, fields or semantics requires a new `version`
  in the preamble.

## 8. Bounds summary

An implementation **MUST** enforce all of these before allocating:

| bound | value |
|-------|-------|
| frame payload (`maxFrame`) | 1 MiB |
| per-connection receive window, per direction | 1–16 MiB, advertised by the receiver |
| retained inbound bytes per connection, per receiver | twice its own receive window (2–32 MiB) |
| per-connection send queue, including bytes in a carrier write | 1 MiB |
| Reset / ListenerClosed reason | 256 bytes |
| Accept address, ListenRequest/Response address | 256 bytes |
| network name | 32 bytes |
| ListenResponse message | 512 bytes |

The accept backlog, the per-session connection ceiling, and the session TTL are policy,
not wire format; both peers **SHOULD** bound all three.
