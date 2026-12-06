package verify_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/verify"
)

func TestLoopbackSelfTest(t *testing.T) {
	pqcRes, classicRes, err := verify.LoopbackSelfTest(t.Context())
	if err != nil {
		t.Fatalf("loopback self-test failed: %v", err)
	}
	if pqcRes.Error != "" {
		t.Fatalf("unexpected PQC probe error: %s", pqcRes.Error)
	}
	if !pqcRes.PQCKEXActive {
		t.Fatalf("expected PQC KEX active, got group=%s (%d)", pqcRes.NegotiatedGroup, pqcRes.NegotiatedGroupID)
	}
	if pqcRes.ClassicalFallback {
		t.Fatalf("expected classical fallback disabled on PQC-only loopback listener")
	}
	if classicRes.Error != "" {
		t.Fatalf("unexpected classical probe error: %s", classicRes.Error)
	}
	if classicRes.PQCKEXActive {
		t.Fatalf("expected classical downgrade listener to report pqc_kex_active=false, got group=%s", classicRes.NegotiatedGroup)
	}
}
