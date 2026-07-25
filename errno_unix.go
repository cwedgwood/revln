// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

//go:build !plan9 && !windows

package revln

import "syscall"

// The error sentinels stand in for real socket errnos, so code written against kernel
// sockets keeps working over a relayed conn:
//
//	errors.Is(err, syscall.ECONNRESET)  matches ErrReset
//	errors.Is(err, syscall.EPIPE)       matches ErrBrokenPipe
//	errors.Is(err, syscall.EADDRINUSE)  matches a *ListenError with CodeAddrInUse
//
// Plan 9 has no numeric errno table in package syscall (its errors are strings), so the
// plan9 build supplies empty lists and only identity matching applies. See README's
// "Supported platforms".
var (
	errnoReset      = []error{syscall.ECONNRESET}
	errnoBrokenPipe = []error{syscall.EPIPE}
	errnoAddrInUse  = []error{syscall.EADDRINUSE}
)

// Errnos that genuinely mean "this machine has no IPv6 loopback / stack", as opposed to
// "the address is taken" or "you are not permitted". Only these justify BindLoopback
// silently downgrading to a v4-only bind. (Kernels with IPv6 aggressively stripped can
// surface EPROTONOSUPPORT rather than EAFNOSUPPORT.)
var (
	errAddrNotAvail   error = syscall.EADDRNOTAVAIL
	errAFNoSupport    error = syscall.EAFNOSUPPORT
	errProtoNoSupport error = syscall.EPROTONOSUPPORT
)
