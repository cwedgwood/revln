<!--
Copyright (C) 2026 cwedgwood
SPDX-License-Identifier: Apache-2.0
-->

# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities privately via GitHub's **Report a vulnerability**
button on the repository's Security tab (GitHub Security Advisories). Please do **not**
open a public issue for an unfixed vulnerability.

Private vulnerability reporting must be **enabled** on the repository for that button to
appear (Settings → Security → Private vulnerability reporting). If it is not available
to you, open a public issue that contains **no** sensitive detail — no reproduction, no
exploit, no affected-deployment specifics — asking only for a private channel, and wait
for one to be provided.

Include, where you can: the affected version or commit, whether the consumer or the box
side is affected, a minimal reproduction, and the impact you believe it has.

Expect an acknowledgement within a few days. This is a small, unfunded project — there is
no paid triage rotation and no bug bounty. A fix will be released as promptly as is
practical, and an advisory published once it is available.

## Supported versions

The project is **pre-release** and untagged. Only the tip of the default branch is
supported. Pin a commit.

## Threat model

Understand what revln does and does not defend against before deploying it.

### What revln is

A relay that lets a **consumer** which can only dial out ask a **box** to bind an address
on the box's side and relay every connection accepted there back over one carrier.

### What revln does NOT provide

- **No authentication.** The core (`revln.Listen`, `revln.Server.Serve`) authenticates
  nothing. Whoever hands `Server.Serve` a carrier has already decided that peer is
  allowed to drive the box.
- **No confidentiality or integrity.** The native protocol adds no encryption and no
  authentication tags. Everything after the preamble — the listen request, the bound
  address, every relayed byte — is in the clear on the carrier.

Both are **carrier responsibilities**, deliberately. Use a `*tls.Conn`, an `https://`
endpoint from `github.com/cwedgwood/revln/http`, or a network you already trust. The
carrier must also implement functional deadlines; see README, "The carrier contract".

Examples call that package `revhttp`, using:

```go
import revhttp "github.com/cwedgwood/revln/http"
```

### Trust boundaries

- **A box trusts its host's `ListenFunc`, and nothing else.** The consumer's requested
  network and address are untrusted input; the policy decides. A nil policy binds
  nothing.
- **Both peers treat the carrier as hostile input.** Every length, every frame type,
  every connection id and every control field is bounded and validated before allocation.
  Fuzz targets cover the frame decoder, both control payloads, and the preamble.
- **The relayed bytes are never inspected.** revln is an 8-bit-clean pipe; it makes no
  claim about what flows through it.

### Deployment requirements

1. **Authenticate the carrier.** Mounting `revhttp.NewHandler` without middleware
   creates an open relay: anyone who can reach the endpoint can make the box bind
   whatever its policy permits and relay bytes to and from it.
2. **Encrypt the carrier** whenever the network between consumer and box is not trusted.
3. **Keep the policy tight.** Prefer `revln.LoopbackPolicy` with an explicit, narrow port
   range. Never write a policy that binds `0.0.0.0`.
4. **Keep the bounds finite.** `Server.MaxTTL` (default 30 minutes) and `Server.MaxConns`
   (default 256) exist so a vanished consumer cannot hold a port or leak resources
   forever. Setting either negative opts out deliberately.
5. **Do not expose the box endpoint to an untrusted network** even with authentication,
   if you can avoid it.

### Known, accepted limitations

These are documented rather than fixed, and are not treated as vulnerabilities:

- **Close-time delivery is bounded best-effort.** If the box's delivery `Ack` does not
  arrive within `CloseLinger`, `Close` returns `ErrFlushTimeout` and the last bytes can be
  lost. See README, "Differences from a kernel `net.Conn`/`net.Listener`".
- **The carrier is a shared failure domain.** Its loss aborts every connection in the
  session at once, and a wedged carrier can stall a connection until `Listener.Close` or
  the session TTL.
- **No rate limiting.** An authenticated consumer can open connections up to `MaxConns`
  as fast as it likes. Rate limiting belongs in the carrier's middleware.
- **Plan 9 is unsupported** (no numeric errno table to map the error taxonomy onto).
