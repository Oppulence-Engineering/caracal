// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Regression tests for response redirect and credential-forwarding boundaries.

package internal

import (
	"bytes"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestSanitizeRedirectHeadersDropsUntrustedTargets(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
		keep  bool
	}{
		{name: "relative location", value: "/next", keep: true},
		{name: "absolute location", value: "https://internal.example/next"},
		{name: "protocol relative location", value: "//internal.example/next"},
		{name: "malformed location", value: "https://["},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := make(http.Header)
			h.Set("Location", tc.value)
			h.Set("Content-Location", tc.value)
			h.Set("Refresh", "0; url="+tc.value)

			sanitizeRedirectHeaders(h)

			if tc.keep {
				if h.Get("Location") != tc.value || h.Get("Content-Location") != tc.value {
					t.Fatalf("relative redirect headers were dropped: %#v", h)
				}
			} else if h.Get("Location") != "" || h.Get("Content-Location") != "" {
				t.Fatalf("untrusted redirect target survived: %#v", h)
			}
			if h.Get("Refresh") != "" {
				t.Fatalf("Refresh header survived: %#v", h)
			}
		})
	}
}

type toggleRevocationChecker struct {
	revoked atomic.Bool
}

func (c *toggleRevocationChecker) IsRevoked(string) bool           { return c.revoked.Load() }
func (c *toggleRevocationChecker) IsSessionRevoked(string) bool    { return false }
func (c *toggleRevocationChecker) IsDelegationRevoked(string) bool { return false }
func (c *toggleRevocationChecker) SnapshotFresh(time.Time) bool    { return true }

type revokeDuringReadCloser struct {
	checker *toggleRevocationChecker
	data    []byte
	read    bool
	closed  bool
}

func (r *revokeDuringReadCloser) Read(p []byte) (int, error) {
	if r.read {
		return 0, io.EOF
	}
	r.read = true
	// Simulate revocation arriving while blocked in upstream src.Read.
	r.checker.revoked.Store(true)
	n := copy(p, r.data)
	return n, nil
}

func (r *revokeDuringReadCloser) Close() error {
	r.closed = true
	return nil
}

type noopFlusher struct{}

func (noopFlusher) Flush() {}

func TestStreamCopyChecksRevocationAfterReadBeforeWrite(t *testing.T) {
	checker := &toggleRevocationChecker{}
	src := &revokeDuringReadCloser{checker: checker, data: []byte("sensitive-chunk")}
	var out bytes.Buffer

	written, revoked := streamCopy(&out, src, noopFlusher{}, checker, tokenRevocationAnchors{AuthorityRecordID: "ar-1"})
	if !revoked {
		t.Fatal("expected streamCopy to report revoked when revocation arrives during Read")
	}
	if written != 0 || out.Len() != 0 {
		t.Fatalf("revoked chunk leaked to client: written=%d body=%q", written, out.String())
	}
	if !src.closed {
		t.Fatal("expected upstream reader to be closed on mid-stream revocation")
	}
}
