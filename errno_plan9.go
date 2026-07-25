// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

//go:build plan9

package revln

// Plan 9's syscall package models errors as strings, not a numeric errno table, so
// there is no portable ECONNRESET/EPIPE/EADDRINUSE value to map onto. Rather than
// matching error strings — which is fragile and locale/kernel dependent — the sentinels
// match by identity only on plan9. Plan 9 is not a supported platform for revln; this
// file exists so the package still compiles there.
var (
	errnoReset      []error
	errnoBrokenPipe []error
	errnoAddrInUse  []error
)

// Plan 9 has no numeric errno table, so BindLoopback never downgrades to a v4-only bind
// there: any IPv6 failure fails the whole bind, which is the safe direction.
var (
	errAddrNotAvail   error = errUnmatchable{}
	errAFNoSupport    error = errUnmatchable{}
	errProtoNoSupport error = errUnmatchable{}
)

// errUnmatchable never equals any real error, so errors.Is against it is always false.
type errUnmatchable struct{}

func (errUnmatchable) Error() string { return "revln: unmatchable errno placeholder" }
