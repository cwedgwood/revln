// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package http_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwedgwood/revln"
	revhttp "github.com/cwedgwood/revln/http"
)

// TestHTTPSNegotiatesHTTP11AgainstAnHTTP2Server is the ALPN regression.
//
// What this package writes immediately after the TLS handshake is a RAW HTTP/1.1
// Upgrade request. If the caller's TLSConfig were passed through unchanged, an
// HTTP/2-capable endpoint could negotiate "h2" and then receive HTTP/1.1 request bytes
// on an HTTP/2 connection. The built-in https path therefore forces NextProtos to
// http/1.1 regardless of what the caller configured.
//
// The server here offers h2 first and would happily choose it.
func TestHTTPSNegotiatesHTTP11AgainstAnHTTP2Server(t *testing.T) {
	h, err := revhttp.NewHandler(defaultBoxServer(), revhttp.HandlerOptions{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle(revhttp.DefaultPath, h)

	// Record what the CLIENT offers in its ALPN extension. That is the property under
	// test: the built-in https path must offer http/1.1 and nothing else, whatever the
	// caller's TLSConfig said.
	offered := make(chan []string, 4)
	ts := httptest.NewUnstartedServer(mux)
	ts.EnableHTTP2 = true
	ts.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		// h2 FIRST: a client that offers it would be put on HTTP/2, and the raw HTTP/1.1
		// Upgrade request written straight afterwards would be nonsense.
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case offered <- append([]string(nil), hello.SupportedProtos...):
			default:
			}
			return nil, nil
		},
	}
	ts.StartTLS()
	defer ts.Close()

	pool := ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	ln, err := revhttp.Listen(t.Context(), ts.URL+revhttp.DefaultPath, "tcp", "127.0.0.1:0",
		revhttp.ListenOptions{
			// Deliberately hostile configuration: the caller asks for h2. It must be
			// overridden, not honored.
			TLSConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2"}},
		})
	if err != nil {
		t.Fatalf("Listen over an HTTP/2-enabled TLS endpoint: %v", err)
	}
	defer ln.Close()

	// The upgrade succeeded, which already proves HTTP/1.1 was in force. Confirm the
	// mechanism directly: the client offered http/1.1 and ONLY http/1.1, so the server had
	// no opportunity to choose h2 in the first place.
	select {
	case protos := <-offered:
		if len(protos) != 1 || protos[0] != "http/1.1" {
			t.Fatalf("the client offered ALPN %q, want exactly [http/1.1]", protos)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server never saw a ClientHello")
	}

	// And the relay actually works over it.
	dialed, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial the bound address: %v", err)
	}
	defer dialed.Close()
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer accepted.Close()
	if _, err := dialed.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(accepted, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != "ping" {
		t.Fatalf("relayed %q, want \"ping\"", got)
	}
}

// TestUpgradeResponseHeadersAreBounded: net/http bounds request headers on the SERVER
// side but places no limit on a client reading a response. A hostile endpoint that
// streams headers forever must not grow the client without bound.
func TestUpgradeResponseHeadersAreBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	defer ln.Close()

	sent := make(chan int64, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			sent <- 0
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for { // consume the request
			line, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(line) == "" {
				break
			}
		}

		var n int64
		if _, err := io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\n"); err != nil {
			sent <- n
			return
		}
		// Then never stop sending headers.
		filler := "X-Filler: " + strings.Repeat("A", 1024) + "\r\n"
		for {
			m, err := io.WriteString(c, filler)
			n += int64(m)
			if err != nil {
				break
			}
			if n > 32<<20 { // a runaway client would still be reading
				break
			}
		}
		sent <- n
	}()

	done := make(chan error, 1)
	go func() {
		l, err := revhttp.Listen(t.Context(), "http://"+ln.Addr().String()+revhttp.DefaultPath,
			"tcp", "127.0.0.1:0", revhttp.ListenOptions{HandshakeTimeout: 20 * time.Second})
		if l != nil {
			l.Close()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Listen accepted an unbounded upgrade response header block")
		}
		if !strings.Contains(err.Error(), "exceed") {
			t.Fatalf("Listen = %v, want a header-size error", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Listen never gave up on an unbounded header block")
	}

	select {
	case n := <-sent:
		if n > 8<<20 {
			t.Fatalf("the client consumed %d header bytes before giving up", n)
		}
	case <-time.After(10 * time.Second):
	}
}

func TestRejectedUpgradeBodyIsNotDrainedPastDiagnosticLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(line) == "" {
				break
			}
		}
		fmt.Fprintf(c, "HTTP/1.1 413 Payload Too Large\r\nContent-Length: %d\r\n\r\n",
			1<<30)
		_, _ = c.Write(bytes.Repeat([]byte("x"), 4096))
		// Do not send the remaining advertised body. The client must return after its
		// bounded diagnostic read rather than letting Body.Close drain indefinitely.
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Read(make([]byte, 1))
	}()

	start := time.Now()
	_, err = revhttp.Listen(t.Context(), "http://"+ln.Addr().String()+revhttp.DefaultPath,
		"tcp", "127.0.0.1:0", revhttp.ListenOptions{HandshakeTimeout: 10 * time.Second})
	if err == nil {
		t.Fatal("Listen accepted a rejected upgrade")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Listen spent %s draining a rejected response body", elapsed)
	}
}

// TestUpgradeKeepsBufferedPostUpgradeBytes: the header bound must not cost us bytes that
// arrive with the 101. They are buffered in the same reader and have to reach the native
// handshake intact. A hand-rolled box sends its revln preamble in the same write as the
// 101 over net.Pipe, which delivers a whole write to a large enough read, so the preamble
// is certainly buffered by the time the 101 has been parsed.
func TestUpgradeKeepsBufferedPostUpgradeBytes(t *testing.T) {
	client, box := net.Pipe()
	defer client.Close()
	release := make(chan struct{})
	releaseBox := sync.OnceFunc(func() { close(release) })
	defer releaseBox() // never leave the fake box parked, even on a failed assertion
	boxDone := make(chan error, 1)
	go func() {
		boxDone <- func() error {
			defer box.Close()
			_ = box.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(box)
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return err
				}
				if line == "\r\n" {
					break
				}
			}
			if _, err := io.WriteString(box, "HTTP/1.1 101 Switching Protocols\r\n"+
				"Upgrade: "+revhttp.UpgradeProtocol+"\r\nConnection: Upgrade\r\n\r\n"+
				"REVLN\x00\x00\x04"); err != nil {
				return err
			}
			// Consumer preamble, then the ListenRequest frame header and payload.
			if _, err := io.ReadFull(br, make([]byte, 8)); err != nil {
				return err
			}
			hdr := make([]byte, 9)
			if _, err := io.ReadFull(br, hdr); err != nil {
				return err
			}
			n := binary.BigEndian.Uint32(hdr[5:9])
			if hdr[0] != 0x08 || n > 1<<20 {
				return fmt.Errorf("unexpected ListenRequest frame header %x", hdr)
			}
			if _, err := io.ReadFull(br, make([]byte, int(n))); err != nil {
				return err
			}
			// ListenResponse: OK, 8 MiB window, no message, bound "tcp" "127.0.0.1:4242".
			payload := append([]byte{0, 8, 0, 0, 0, 3, 't', 'c', 'p', 0, 14}, "127.0.0.1:4242"...)
			frame := append([]byte{0x09, 0, 0, 0, 0, 0, 0, 0, byte(len(payload))}, payload...)
			if _, err := box.Write(frame); err != nil {
				return err
			}
			<-release // then closing the carrier ends the session
			return nil
		}()
	}()

	l, err := revhttp.Listen(t.Context(), "http://box.invalid"+revhttp.DefaultPath, "tcp", "127.0.0.1:0",
		revhttp.ListenOptions{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return client, nil },
			Session:     revln.ListenOptions{CloseLinger: -1},
		})
	if err != nil {
		t.Fatalf("Listen with the box preamble buffered behind the 101: %v", err)
	}
	if got := l.Addr().String(); got != "127.0.0.1:4242" {
		t.Fatalf("bound address %q, want the box's 127.0.0.1:4242", got)
	}
	releaseBox()
	l.Close()
	if err := <-boxDone; err != nil {
		t.Fatalf("hand-rolled box: %v", err)
	}
}

// TestCustomDialContextIsUsedVerbatimForHTTPS documents (and pins) the ownership rule: a
// caller-supplied DialContext owns the transport completely. An https endpoint does NOT
// wrap it in TLS, so a plain dialer really does speak cleartext — which is why the
// contract says what it returns must already be an appropriate HTTP/1.1 transport.
func TestCustomDialContextIsUsedVerbatimForHTTPS(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)
	plainAddr := strings.TrimPrefix(strings.TrimSuffix(endpoint, revhttp.DefaultPath), "http://")

	var dialedWith string
	ln, err := revhttp.Listen(t.Context(), "https://box.invalid"+revhttp.DefaultPath, "tcp", "127.0.0.1:0",
		revhttp.ListenOptions{
			// TLSConfig is ignored entirely when DialContext is set.
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialedWith = addr
				var d net.Dialer
				return d.DialContext(ctx, network, plainAddr)
			},
		})
	if err != nil {
		t.Fatalf("Listen with a custom DialContext over an https endpoint: %v", err)
	}
	defer ln.Close()
	if dialedWith != "box.invalid:443" {
		t.Fatalf("DialContext was asked for %q, want the endpoint's host:port", dialedWith)
	}
}

// TestValidateHeaderIsTheAuthoritativeList: README points at ValidateHeader rather than
// repeating a list that can drift. Assert the function really is the gate Listen uses.
func TestValidateHeaderIsTheAuthoritativeList(t *testing.T) {
	endpoint, _ := boxServer(t, defaultBoxServer(), revhttp.HandlerOptions{}, nil)
	for _, h := range []http.Header{
		{"Connection": {"close"}},
		{"Upgrade": {"websocket"}},
		{"Host": {"elsewhere"}},
		{"Content-Length": {"0"}},
		{"Transfer-Encoding": {"chunked"}},
		{"TE": {"trailers"}},
		{"Trailer": {"X-Thing"}},
		{"Keep-Alive": {"timeout=5"}},
		{"Proxy-Connection": {"keep-alive"}},
		{"Expect": {"100-continue"}},
		{"Content-Type": {"text/plain"}},
		{"Content-Encoding": {"gzip"}},
		{"X-Bad\nName": {"v"}},
		{"X-Bad-Value": {"a\r\nX-Injected: 1"}},
	} {
		verr := revhttp.ValidateHeader(h)
		if verr == nil {
			t.Fatalf("ValidateHeader accepted %v", h)
		}
		_, lerr := revhttp.Listen(t.Context(), endpoint, "tcp", "127.0.0.1:0",
			revhttp.ListenOptions{Header: h})
		if lerr == nil {
			t.Fatalf("Listen accepted %v, which ValidateHeader rejects", h)
		}
		if !errors.Is(lerr, verr) && lerr.Error() != verr.Error() {
			t.Fatalf("Listen reported %v for %v, want ValidateHeader's own error %v", lerr, h, verr)
		}
	}
	if err := revhttp.ValidateHeader(http.Header{"Authorization": {"Bearer x"}, "X-Fine": {"ok"}}); err != nil {
		t.Fatalf("ValidateHeader rejected ordinary headers: %v", err)
	}
}
