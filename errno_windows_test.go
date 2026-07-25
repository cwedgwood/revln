// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package revln

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestWindowsSocketErrnoMappings(t *testing.T) {
	for _, errno := range []error{
		syscall.WSAECONNRESET,
		syscall.WSAECONNABORTED,
		syscall.ERROR_NETNAME_DELETED,
	} {
		err := fmt.Errorf("wrapped: %w", errno)
		if got := classify(err); got != outReset {
			t.Errorf("classify(%v) = %v, want reset", errno, got)
		}
		if !errors.Is(ErrReset, errno) {
			t.Errorf("ErrReset does not match %v", errno)
		}
	}

	if got := classify(wsaEShutdown); got != outBrokenPipe {
		t.Errorf("classify(WSAESHUTDOWN) = %v, want brokenpipe", got)
	}
	if !errors.Is(ErrBrokenPipe, wsaEShutdown) {
		t.Error("ErrBrokenPipe does not match WSAESHUTDOWN")
	}

	err := normalizeAddrInUse(fmt.Errorf("bind: %w", wsaEAddrInUse))
	if !errors.Is(err, ErrAddrInUse) {
		t.Errorf("normalized WSAEADDRINUSE does not match ErrAddrInUse: %v", err)
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Errorf("normalized WSAEADDRINUSE does not match portable EADDRINUSE: %v", err)
	}
}
