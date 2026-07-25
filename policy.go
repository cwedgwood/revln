// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
)

// LoopbackPolicy returns a ListenFunc that binds LOOPBACK ONLY — never 0.0.0.0, never a
// routable interface — restricted to TCP ports in [portLo, portHi]. It is the safe
// default policy when remote clients must reach services through the box's loopback
// interface, and it fails closed on anything it does not explicitly permit.
//
// Rules:
//
//   - network must be "tcp", "tcp4" or "tcp6"; anything else is refused with
//     CodeUnsupportedNetwork.
//   - the host part must be empty, "localhost", or a loopback IP. An empty host is
//     treated as 127.0.0.1, NOT as "all interfaces" — the difference matters.
//   - the port must be inside [portLo, portHi]. A requested port 0 selects a free port
//     inside that range. portLo == portHi == 0 means "any port", in which case the OS
//     chooses an ephemeral port directly.
//
// A permitted bind covers both 127.0.0.1 and [::1] (see BindLoopback) because Windows
// resolves "localhost" to ::1 first; binding v4 only while another process holds ::1
// would silently misdeliver inbound connections to that process.
func LoopbackPolicy(portLo, portHi int) ListenFunc {
	return func(ctx context.Context, network, address string) (net.Listener, error) {
		if portLo < 0 || portHi < 0 || portLo > 65535 || portHi > 65535 ||
			(portLo == 0) != (portHi == 0) || portLo > portHi {
			return nil, &ErrListen{
				Code:    CodeDenied,
				Message: fmt.Sprintf("box has invalid loopback port range %d-%d", portLo, portHi),
			}
		}
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, &ErrListen{
				Code:    CodeUnsupportedNetwork,
				Message: fmt.Sprintf("network %q not supported (loopback policy allows tcp, tcp4, tcp6)", network),
			}
		}
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return nil, &ErrListen{Code: CodeDenied, Message: fmt.Sprintf("address %q is not host:port", address), Err: err}
		}
		if !isLoopbackHost(host) {
			return nil, &ErrListen{
				Code:    CodeDenied,
				Message: fmt.Sprintf("host %q is not loopback (this box binds loopback only)", host),
			}
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 0 || port > 65535 {
			return nil, &ErrListen{Code: CodeDenied, Message: fmt.Sprintf("port %q is not 0..65535", portStr)}
		}
		anyPort := portLo == 0 && portHi == 0
		switch {
		case anyPort:
			// any port, including an ephemeral one
		case port == 0:
			for candidate := portLo; candidate <= portHi; candidate++ {
				ln, err := BindLoopback(network, net.JoinHostPort("127.0.0.1", strconv.Itoa(candidate)))
				if err == nil {
					return ln, nil
				}
				inUse := false
				for _, errno := range errnoAddrInUse {
					inUse = inUse || errors.Is(err, errno)
				}
				if !inUse {
					return nil, err
				}
			}
			return nil, &ErrListen{
				Code:    CodeAddrInUse,
				Message: fmt.Sprintf("no free loopback port in allowed range %d-%d", portLo, portHi),
			}
		case port < portLo || port > portHi:
			return nil, &ErrListen{
				Code:    CodeDenied,
				Message: fmt.Sprintf("port %d outside allowed range %d-%d", port, portLo, portHi),
			}
		}
		return BindLoopback(network, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}
}

// isLoopbackHost reports whether a listen host refers to loopback. An EMPTY host is
// treated as loopback (127.0.0.1) rather than "all interfaces" — the policy never
// widens a request.
func isLoopbackHost(host string) bool {
	switch host {
	case "", "localhost":
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// BindLoopback binds the given TCP address on loopback, covering BOTH 127.0.0.1 and
// [::1], and returns them as one net.Listener whose Accept fans in from both.
//
// network must be "tcp", "tcp4" or "tcp6"; anything else is refused with a
// *[ErrListen] carrying [CodeUnsupportedNetwork]. This is deliberate: the whole point of
// the function is a loopback TCP bind, and silently treating "udp" or a typo as TCP
// would bind something the caller did not ask for.
//
// The v6 bind is tolerated as "v4 only" ONLY when IPv6 loopback genuinely is not
// available (EADDRNOTAVAIL / EAFNOSUPPORT / EPROTONOSUPPORT). ANY other v6 failure —
// address in use, permission, resource exhaustion — fails the whole bind and releases
// v4. This matters because Windows resolves "localhost" to ::1 first: binding v4-only
// while another process holds ::1 (or while the v6 bind fails for a reason that does not
// mean "no IPv6") could silently misdeliver inbound connections to that other process.
//
// A port of 0 works: v4 is bound first, its ephemeral port is read back, and v6 is bound
// to the SAME port so both families answer on one address. Addr reports the v4 address.
// An address-in-use error unwraps to syscall.EADDRINUSE.
func BindLoopback(network, address string) (net.Listener, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, &ErrListen{
			Code:    CodeUnsupportedNetwork,
			Message: fmt.Sprintf("network %q not supported (BindLoopback binds tcp, tcp4, tcp6)", network),
		}
	}
	_, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("revln: BindLoopback address %q: %w", address, err)
	}
	v4net, v6net := "tcp4", "tcp6"
	if network == "tcp6" {
		// Explicit v6-only request: bind [::1] alone.
		ln, err := net.Listen("tcp6", net.JoinHostPort("::1", portStr))
		if err != nil {
			return nil, err
		}
		return newFanIn(ln, nil), nil
	}
	v4, err := net.Listen(v4net, net.JoinHostPort("127.0.0.1", portStr))
	if err != nil {
		return nil, normalizeAddrInUse(err)
	}
	if network == "tcp4" {
		return newFanIn(v4, nil), nil
	}
	// Bind v6 to the port v4 actually got, so a requested port 0 still yields ONE address
	// answered by both families.
	boundPort := portStr
	if ta, ok := v4.Addr().(*net.TCPAddr); ok {
		boundPort = strconv.Itoa(ta.Port)
	}
	v6, err6 := net.Listen(v6net, net.JoinHostPort("::1", boundPort))
	switch {
	case err6 == nil:
		return newFanIn(v4, []net.Listener{v6}), nil
	case errors.Is(err6, errAddrNotAvail) || errors.Is(err6, errAFNoSupport) || errors.Is(err6, errProtoNoSupport):
		// Genuine "no IPv6 loopback / stack" — tolerate and serve v4 only.
		return newFanIn(v4, nil), nil
	default:
		// EADDRINUSE (::1 held by another process -> misdelivery risk) or any other failure
		// (permission, resource exhaustion): refuse rather than silently downgrade.
		v4.Close()
		return nil, normalizeAddrInUse(err6)
	}
}

func newFanIn(primary net.Listener, extra []net.Listener) net.Listener {
	all := append([]net.Listener{primary}, extra...)
	f := &fanInListener{
		primary:  primary,
		all:      all,
		accepted: make(chan net.Conn),
		errs:     make(chan error, len(all)),
		done:     make(chan struct{}),
	}
	for _, ln := range all {
		f.wg.Go(func() { f.acceptInto(ln) })
	}
	return f
}

// fanInListener presents several real listeners (127.0.0.1 and [::1]) as ONE
// net.Listener. Addr reports the primary (v4) address; Close closes all of them and
// unblocks Accept.
type fanInListener struct {
	primary  net.Listener
	all      []net.Listener
	accepted chan net.Conn
	errs     chan error
	done     chan struct{}
	wg       sync.WaitGroup
	once     sync.Once
}

func (f *fanInListener) acceptInto(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case f.errs <- err:
			case <-f.done:
			}
			return
		}
		select {
		case f.accepted <- c:
		case <-f.done:
			c.Close()
			return
		}
	}
}

func (f *fanInListener) Accept() (net.Conn, error) {
	select {
	case c := <-f.accepted:
		return c, nil
	case err := <-f.errs:
		_ = f.Close()
		return nil, err
	case <-f.done:
		// Drain a connection that raced the close rather than dropping it silently.
		select {
		case c := <-f.accepted:
			return c, nil
		default:
		}
		return nil, &net.OpError{Op: "accept", Net: f.primary.Addr().Network(), Addr: f.primary.Addr(), Err: net.ErrClosed}
	}
}

func (f *fanInListener) Close() error {
	var err error
	f.once.Do(func() {
		close(f.done)
		for _, ln := range f.all {
			if cerr := ln.Close(); cerr != nil && err == nil {
				err = cerr
			}
		}
		f.wg.Wait()
		// Drain and drop anything already handed over but never accepted.
		for {
			select {
			case c := <-f.accepted:
				c.Close()
			default:
				return
			}
		}
	})
	return err
}

func (f *fanInListener) Addr() net.Addr { return f.primary.Addr() }
