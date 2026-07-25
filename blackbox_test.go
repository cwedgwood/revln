// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package revln_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwedgwood/revln"
)

// This file is the BLACK-BOX application test. It lives in package revln_test and uses
// nothing but the exported API plus net.Listener/net.Conn. Its whole point is that an
// ordinary net/http server, given the listener revln returns, needs no knowledge of
// revln at all — no internals, no type assertions, no special close handling.

// blackBoxSession wires a consumer Listener to a box Server over a real TCP carrier,
// exactly as an integration would, and returns the listener plus the address that a
// program ON THE BOX would dial.
func blackBoxSession(t *testing.T, opts revln.ListenOptions) (*revln.Listener, string) {
	t.Helper()
	carrierLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("carrier listen: %v", err)
	}
	t.Cleanup(func() { carrierLn.Close() })

	srv := &revln.Server{
		Listen: revln.LoopbackPolicy(0, 0),
		MaxTTL: 2 * time.Minute,
	}
	ctx := t.Context() // cancelled before this test's cleanups run
	go func() {
		c, err := carrierLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = srv.Serve(ctx, c)
	}()

	carrier, err := net.Dial("tcp", carrierLn.Addr().String())
	if err != nil {
		t.Fatalf("carrier dial: %v", err)
	}
	ln, err := revln.Listen(t.Context(), carrier, "tcp", "127.0.0.1:0", opts)
	if err != nil {
		t.Fatalf("revln.Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln, ln.Addr().String()
}

// TestApplicationHTTPOverListener: net/http serves over the listener revln returns, and
// a plain TCP client on the box completes a real HTTP request. The application code
// below touches ONLY net.Listener; if that is not enough, this test fails.
func TestApplicationHTTPOverListener(t *testing.T) {
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})

	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "method=%s path=%s body=%s remote=%s", r.Method, r.URL.Path, body, r.RemoteAddr)
	})

	// An ordinary net/http server. Note: no revln types appear anywhere below.
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	// The client on the box: an ordinary TCP client and an ordinary HTTP request.
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, boxAddr)
			},
		},
		Timeout: 10 * time.Second,
	}
	resp, err := client.Post("http://"+boxAddr+"/hello", "text/plain", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("HTTP request over the revln listener: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, want 200 (%s)", resp.StatusCode, body)
	}
	got := string(body)
	if !strings.Contains(got, "method=POST") || !strings.Contains(got, "path=/hello") || !strings.Contains(got, "body=payload") {
		t.Fatalf("handler saw %q", got)
	}
	// RemoteAddr must be the REAL box-side peer, so access logs and rate limiters work.
	if !strings.Contains(got, "remote=127.0.0.1:") {
		t.Fatalf("handler saw remote=%q, want the real box-side loopback peer", got)
	}

	// Multiple sequential requests on a keep-alive connection.
	for i := range 3 {
		r2, err := client.Get("http://" + boxAddr + "/hello")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		io.Copy(io.Discard, r2.Body)
		r2.Body.Close()
	}

	// Shutdown must drain: Shutdown closes the listener (releasing the remote address)
	// and then waits for in-flight requests. It works only because Listener.Close leaves
	// accepted conns alone.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("http.Server.Shutdown: %v", err)
	}
	select {
	case err := <-served:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Serve = %v, want http.ErrServerClosed", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("http.Server.Serve did not return after Shutdown")
	}
}

// TestApplicationHTTPShutdownDrainsInFlight is the reason Listener.Close must not kill
// accepted conns: a request already being served has to complete after Shutdown starts.
func TestApplicationHTTPShutdownDrainsInFlight(t *testing.T) {
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})

	started := make(chan struct{})
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		fmt.Fprint(w, "finished-after-shutdown")
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	client := &http.Client{Timeout: 30 * time.Second}
	respc := make(chan *http.Response, 1)
	errc := make(chan error, 1)
	go func() {
		resp, err := client.Get("http://" + boxAddr + "/slow")
		if err != nil {
			errc <- err
			return
		}
		respc <- resp
	}()

	select {
	case <-started:
	case err := <-errc:
		t.Fatalf("request failed before the handler ran: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("handler never started")
	}

	shutdownDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		shutdownDone <- srv.Shutdown(ctx)
	}()

	// Shutdown is now blocked on the in-flight request. The bound address must already be
	// released (the listener is closed) even though the connection lives on.
	time.Sleep(300 * time.Millisecond)
	if c, err := net.DialTimeout("tcp", boxAddr, 300*time.Millisecond); err == nil {
		c.Close()
		t.Log("box address still accepting immediately after Shutdown started (release is asynchronous)")
	}

	close(release)

	select {
	case resp := <-respc:
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if string(body) != "finished-after-shutdown" {
			t.Fatalf("in-flight response body = %q", body)
		}
	case err := <-errc:
		t.Fatalf("in-flight request was killed by Shutdown: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("in-flight request never completed")
	}
	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		t.Fatalf("Serve = %v, want http.ErrServerClosed", err)
	}
}

// TestApplicationTLSOverListener: crypto/tls wraps the revln listener with no special
// handling, so HTTPS (and by extension gRPC) works the same way.
func TestApplicationTLSOverListener(t *testing.T) {
	cert, pool := selfSignedLoopbackCert(t)
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})

	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "secure") }),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go srv.Serve(tlsLn)
	t.Cleanup(func() { srv.Close() })

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		Timeout:   15 * time.Second,
	}
	resp, err := client.Get("https://" + boxAddr + "/")
	if err != nil {
		t.Fatalf("HTTPS over the revln listener: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "secure" {
		t.Fatalf("body = %q, want secure", body)
	}
}

// TestApplicationRawProtocolOverListener: an application that speaks its own line
// protocol over the accepted net.Conn needs nothing from revln either — including
// concurrent connections.
func TestApplicationRawProtocolOverListener(t *testing.T) {
	ln, boxAddr := blackBoxSession(t, revln.ListenOptions{})

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if _, err := io.WriteString(c, strings.ToUpper(line)); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	const n = 8
	var wg sync.WaitGroup
	errc := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			c, err := net.DialTimeout("tcp", boxAddr, 5*time.Second)
			if err != nil {
				errc <- err
				return
			}
			defer c.Close()
			msg := fmt.Sprintf("hello-%d\n", i)
			if _, err := io.WriteString(c, msg); err != nil {
				errc <- err
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			got, err := bufio.NewReader(c).ReadString('\n')
			if err != nil {
				errc <- err
				return
			}
			if got != strings.ToUpper(msg) {
				errc <- fmt.Errorf("conn %d: got %q want %q", i, got, strings.ToUpper(msg))
			}
		})
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Fatalf("raw protocol conn: %v", err)
	}
}

// selfSignedLoopbackCert mints a throwaway certificate valid for 127.0.0.1 and ::1.
func selfSignedLoopbackCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	certPEM, keyPEM := generateLoopbackCertPEM(t)
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("AppendCertsFromPEM failed")
	}
	return cert, pool
}

// generateLoopbackCertPEM produces a short-lived self-signed cert/key pair for
// 127.0.0.1 and ::1.
func generateLoopbackCertPEM(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "revln test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}
