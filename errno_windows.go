// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package revln

import "syscall"

// Windows' syscall.E* socket constants are invented POSIX-style values used by os;
// Winsock operations return WSA errors instead. Keep both sets so callers can use the
// portable syscall names while real Windows network errors are classified correctly.
const (
	wsaEProtoNoSupport syscall.Errno = 10043
	wsaEAFNoSupport    syscall.Errno = 10047
	wsaEAddrInUse      syscall.Errno = 10048
	wsaEAddrNotAvail   syscall.Errno = 10049
	wsaEShutdown       syscall.Errno = 10058
)

var (
	errnoReset = []error{
		syscall.ECONNRESET,
		syscall.ECONNABORTED,
		syscall.WSAECONNRESET,
		syscall.WSAECONNABORTED,
		syscall.ERROR_NETNAME_DELETED,
	}
	errnoBrokenPipe = []error{
		syscall.EPIPE,
		syscall.ERROR_BROKEN_PIPE,
		wsaEShutdown,
	}
	errnoAddrInUse = []error{
		syscall.EADDRINUSE,
		wsaEAddrInUse,
	}
)

var (
	errAddrNotAvail   error = wsaEAddrNotAvail
	errAFNoSupport    error = wsaEAFNoSupport
	errProtoNoSupport error = wsaEProtoNoSupport
)
