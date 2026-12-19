package policy_test

import (
	"slices"
	"testing"

	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningPolicyDefaultsAndCloneIsolation(t *testing.T) {
	t.Parallel()

	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	wantPorts := []int{22, 3389, 5432, 3306, 6379, 27017, 9200, 2379, 6443}
	if !slices.Equal(pol.EffectiveHardeningSensitivePorts(), wantPorts) {
		t.Fatalf("EffectiveHardeningSensitivePorts = %v, want %v", pol.EffectiveHardeningSensitivePorts(), wantPorts)
	}
	if pol.HardeningBroadIPv4MinBits != 8 || pol.HardeningBroadIPv6MinBits != 16 {
		t.Fatalf("unexpected broad CIDR defaults: v4=/%d v6=/%d", pol.HardeningBroadIPv4MinBits, pol.HardeningBroadIPv6MinBits)
	}

	// Mutating returned slices must not mutate Policy state or package defaults.
	ports := pol.EffectiveHardeningSensitivePorts()
	ports[0] = 9999
	if got := pol.EffectiveHardeningSensitivePorts()[0]; got != 22 {
		t.Fatalf("mutating EffectiveHardeningSensitivePorts leaked into policy: got %d", got)
	}
	rangePorts := pol.SensitivePortsExposedByRange(0, 65535, true, "tcp")
	rangePorts[0] = 8888
	if got := pol.EffectiveHardeningSensitivePorts()[0]; got != 22 {
		t.Fatalf("mutating SensitivePortsExposedByRange leaked into policy: got %d", got)
	}
	specPorts := pol.SensitivePortsExposedBySpec("*")
	specPorts[0] = 7777
	if got := pol.EffectiveHardeningSensitivePorts()[0]; got != 22 {
		t.Fatalf("mutating SensitivePortsExposedBySpec leaked into policy: got %d", got)
	}

	pol.HardeningSensitivePorts[0] = 1234
	pol2, err := policy.Default("")
	if err != nil {
		t.Fatalf("second policy.Default: %v", err)
	}
	if pol2.EffectiveHardeningSensitivePorts()[0] != 22 {
		t.Fatalf("mutating pol.HardeningSensitivePorts leaked into subsequent Default(): got %v", pol2.EffectiveHardeningSensitivePorts())
	}
}

func TestHardeningPolicyZeroValueFallback(t *testing.T) {
	t.Parallel()

	var zero policy.Policy
	if desc, ok := zero.PortRangeExposesSensitive(22, 22, true, "tcp"); !ok || desc != "port 22" {
		t.Fatalf("zero Policy should expose default port 22, got (%q, %v)", desc, ok)
	}
	if desc, ok := zero.PortSpecExposesSensitive("5432"); !ok || desc != "port 5432" {
		t.Fatalf("zero Policy should expose default port 5432, got (%q, %v)", desc, ok)
	}
	if !zero.IsOverlyBroadCIDR("198.0.0.0/7") || zero.IsOverlyBroadCIDR("198.51.100.0/24") {
		t.Fatal("zero Policy broad IPv4 fallback mismatch")
	}
	if !zero.IsOverlyBroadCIDR("2001:db8::/15") || zero.IsOverlyBroadCIDR("2001:db8::/32") || zero.IsOverlyBroadCIDR("fd00::/8") {
		t.Fatal("zero Policy broad IPv6 fallback mismatch")
	}
	if !zero.IsSensitiveEndpointPath("^/ADMIN/status") || zero.IsSensitiveEndpointPath("/public") {
		t.Fatal("zero Policy sensitive endpoint path fallback mismatch")
	}
	if !zero.IsSensitiveJWTPath("/api/v1/users") || zero.IsSensitiveJWTPath("/health") {
		t.Fatal("zero Policy sensitive JWT path fallback mismatch")
	}
	if !zero.JWTPrefixMayMatchSensitivePath("/ad", false) || zero.JWTPrefixMayMatchSensitivePath("/ad", true) || !zero.JWTPrefixMayMatchSensitivePath("/admin", true) {
		t.Fatal("zero Policy JWT prefix matching fallback mismatch")
	}
}

func TestHardeningPolicyCIDRPredicates(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"0.0.0.0/0", "::/0", "*", "ANY", "internet", "0.0.0.0/1", "::ffff:0.0.0.0/97"} {
		if !policy.IsPublicCIDR(raw) {
			t.Errorf("IsPublicCIDR(%q) = false, want true", raw)
		}
	}
	for _, raw := range []string{"10.0.0.0/8", "203.0.113.0/24", "::ffff:10.0.0.0/104", "not-a-cidr"} {
		if policy.IsPublicCIDR(raw) {
			t.Errorf("IsPublicCIDR(%q) = true, want false", raw)
		}
	}
	if !policy.CIDRListCoversInternet([]string{"0.0.0.0/1", "128.0.0.0/1"}) {
		t.Error("expected split IPv4 halves to cover internet")
	}
	if !policy.CIDRListCoversInternet([]string{"::/1", "8000::/1"}) {
		t.Error("expected split IPv6 halves to cover internet")
	}
	if policy.CIDRListCoversInternet([]string{"0.0.0.0/1", "192.0.0.0/2"}) {
		t.Error("expected incomplete IPv4 range not to cover internet")
	}
}

func TestHardeningPolicyCustomOverrides(t *testing.T) {
	t.Parallel()

	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.HardeningSensitivePorts = []int{8443}
	pol.HardeningSensitivePaths = []string{"/Vault"}
	pol.HardeningJWTSensitivePaths = []string{"/Billing"}
	pol.HardeningBroadIPv4MinBits = 24
	pol.HardeningBroadIPv6MinBits = 48

	if _, ok := pol.PortSpecExposesSensitive("22"); ok {
		t.Fatal("overridden sensitive ports should not flag removed port 22")
	}
	if desc, ok := pol.PortRangeExposesSensitive(8400, 8500, true, "tcp"); !ok || desc != "port 8443" {
		t.Fatalf("expected custom sensitive port 8443, got (%q, %v)", desc, ok)
	}
	if !pol.IsOverlyBroadCIDR("203.0.113.0/20") || pol.IsOverlyBroadCIDR("203.0.113.0/24") {
		t.Fatal("custom IPv4 min prefix length /24 not enforced")
	}
	if !pol.IsOverlyBroadCIDR("2001:db8::/32") || pol.IsOverlyBroadCIDR("2001:db8::/48") {
		t.Fatal("custom IPv6 min prefix length /48 not enforced")
	}
	if !pol.IsSensitiveEndpointPath("/vault/keys") || pol.IsSensitiveEndpointPath("/admin") {
		t.Fatal("custom sensitive endpoint path override mismatch")
	}
	if !pol.IsSensitiveJWTPath("/billing/invoices") || !pol.IsSensitiveJWTPath("/vault/keys") || pol.IsSensitiveJWTPath("/api/v1") {
		t.Fatal("custom JWT sensitive path override mismatch")
	}
	if !pol.JWTPrefixMayMatchSensitivePath("/vau", false) || !pol.JWTPrefixMayMatchSensitivePath("/bill", false) || pol.JWTPrefixMayMatchSensitivePath("/ad", false) {
		t.Fatal("custom JWT prefix override mismatch")
	}
}
