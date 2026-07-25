// Copyright (C) 2026 cwedgwood
// SPDX-License-Identifier: Apache-2.0

package http

import (
	"fmt"
	"net/http"
	"strings"
)

// hopByHopOrFraming are the headers a caller may NOT set on the upgrade request. They
// either belong to the connection itself (hop-by-hop) or determine message framing;
// letting a caller supply them would let it break or smuggle past the upgrade. They are
// rejected with an error rather than silently dropped, so a caller never believes a
// header was sent when it was not.
var hopByHopOrFraming = map[string]bool{
	"connection":        true,
	"content-length":    true,
	"host":              true,
	"keep-alive":        true,
	"proxy-connection":  true,
	"te":                true,
	"trailer":           true,
	"transfer-encoding": true,
	"upgrade":           true,
	"expect":            true,
	"content-type":      true, // there is no request body; a content type would be a lie
	"content-encoding":  true,
}

// ValidateHeader reports whether h is safe to send verbatim on the upgrade request.
//
// It returns a descriptive error — never a silent drop — when a field name is not a
// valid HTTP token, when a value contains CR, LF, NUL or another control character
// (header injection / request smuggling), or when the caller tries to set a hop-by-hop
// or framing header that the upgrade itself owns.
func ValidateHeader(h http.Header) error {
	for k, vs := range h {
		if k == "" {
			return fmt.Errorf("revln/http: empty header field name")
		}
		if !validToken(k) {
			return fmt.Errorf("revln/http: invalid header field name %q", k)
		}
		if hopByHopOrFraming[strings.ToLower(k)] {
			return fmt.Errorf("revln/http: header %q is controlled by the upgrade and must not be set by the caller", k)
		}
		for _, v := range vs {
			if i := indexInvalidValueByte(v); i >= 0 {
				return fmt.Errorf("revln/http: header %q has an invalid byte %#x at offset %d in its value", k, v[i], i)
			}
		}
	}
	return nil
}

// validToken reports whether s is a valid RFC 7230 token (a header field name).
func validToken(s string) bool {
	for i := range len(s) {
		if !tokenByte(s[i]) {
			return false
		}
	}
	return len(s) > 0
}

func tokenByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// indexInvalidValueByte returns the index of the first byte that may not appear in a
// header field value, or -1. Horizontal tab is allowed; CR, LF, NUL and every other
// control byte are not.
func indexInvalidValueByte(v string) int {
	for i := range len(v) {
		c := v[i]
		if c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return i
		}
	}
	return -1
}

// hasToken reports whether the comma-separated header value contains token, compared
// case-insensitively. It is used for Connection and Upgrade, both of which are
// #token lists.
func hasToken(headerValue, token string) bool {
	// SplitSeq iterates without allocating the slice: this runs on every request the
	// handler sees, including the ones it is about to reject.
	for part := range strings.SplitSeq(headerValue, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// headerHasToken checks every value of a (possibly repeated) header field.
func headerHasToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		if hasToken(v, token) {
			return true
		}
	}
	return false
}
