// Copyright (C) 2026 Garudex Labs.  All Rights Reserved.
// Caracal, a product of Garudex Labs
//
// Regression tests for policy input and OPA capability trust boundaries.

package internal

import (
	"context"
	"testing"
	"time"
)

func TestSafeCapabilitiesExcludeRuntimeEscapeBuiltins(t *testing.T) {
	forbidden := map[string]struct{}{
		"http.send":           {},
		"net.lookup_ip_addr":  {},
		"net.cidr_contains":   {},
		"net.cidr_intersects": {},
		"net.cidr_expand":     {},
		"net.cidr_merge":      {},
		"opa.runtime":         {},
		"rand.intn":           {},
		"time.now_ns":         {},
	}

	caps := safeCapabilities()
	if len(caps.AllowNet) != 0 {
		t.Fatalf("network access must remain disabled, got %v", caps.AllowNet)
	}
	for _, builtin := range caps.Builtins {
		if _, blocked := forbidden[builtin.Name]; blocked {
			t.Errorf("forbidden builtin %q is available to tenant policy", builtin.Name)
		}
	}
}

func TestGatewayActionInputOnlyCarriesTrustedOperation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		gateway      bool
		wantMethod   string
		wantPath     string
		wantActionID string
	}{
		{name: "gateway exchange", gateway: true, wantMethod: "POST", wantPath: "/payments", wantActionID: "TokenExchange"},
		{name: "direct exchange", gateway: false, wantMethod: "", wantPath: "", wantActionID: "TokenExchange"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := gatewayActionInput(TokenExchangeRequest{
				GatewayAuthenticated: tc.gateway,
				RequestMethod:        " post ",
				RequestPath:          " /payments ",
			})
			if got.ID != tc.wantActionID || got.Method != tc.wantMethod || got.Path != tc.wantPath {
				t.Fatalf("gatewayActionInput = %+v, want id=%q method=%q path=%q", got, tc.wantActionID, tc.wantMethod, tc.wantPath)
			}
		})
	}
}

func TestVerifyDummyRespectsConcurrencySemaphore(t *testing.T) {
	cache := &verifiedSecretCache{slots: make(chan struct{}, 1)}
	cache.slots <- struct{}{}
	done := make(chan struct{})
	go func() {
		cache.verifyDummy(context.Background(), "unknown-secret")
		close(done)
	}()
	select {
	case <-done:
		<-cache.slots
		t.Fatal("verifyDummy bypassed verifiedSecretCache concurrency cap")
	case <-time.After(25 * time.Millisecond):
	}
	<-cache.slots
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("verifyDummy did not complete after slot release")
	}
}

func TestSameApprovalPolicyDetectsBundleDrift(t *testing.T) {
	base := ZoneBundleInfo{PolicySetVersionID: "pv-1", ManifestSHA: "sha-a"}
	if !sameApprovalPolicy(base, ZoneBundleInfo{PolicySetVersionID: "pv-1", ManifestSHA: "sha-a"}) {
		t.Fatal("identical bundles must match")
	}
	if sameApprovalPolicy(base, ZoneBundleInfo{PolicySetVersionID: "pv-2", ManifestSHA: "sha-a"}) {
		t.Fatal("different PolicySetVersionID must be rejected")
	}
	if sameApprovalPolicy(base, ZoneBundleInfo{PolicySetVersionID: "pv-1", ManifestSHA: "sha-b"}) {
		t.Fatal("different ManifestSHA must be rejected")
	}
}
