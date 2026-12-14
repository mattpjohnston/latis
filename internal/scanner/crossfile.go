package scanner

import (
	"fmt"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// CheckCrossFileCompat matches file-level PQC runtime requirements against pinned legacy runtimes.
func CheckCrossFileCompat(postures []model.FilePosture) []model.Finding {
	var (
		needOpenSSL35  []string
		needMLDSA      []string
		needGo124      []string
		needOpenSSH106 []string
		oldOpenSSL     []string
		oldGoRuntime   []string
		oldOpenSSH     []string
	)

	for _, p := range postures {
		if p.Needs.Has(model.NeedOpenSSL35) {
			needOpenSSL35 = append(needOpenSSL35, p.File)
		}
		if p.Needs.Has(model.NeedMLDSADecode) {
			needMLDSA = append(needMLDSA, p.File)
		}
		if p.Needs.Has(model.NeedGo124) {
			needGo124 = append(needGo124, p.File)
		}
		if p.Needs.Has(model.NeedOpenSSH106) {
			needOpenSSH106 = append(needOpenSSH106, p.File)
		}
		if p.Pins.Has(model.PinOpenSSLPre35) {
			oldOpenSSL = append(oldOpenSSL, p.File)
		}
		if p.Pins.Has(model.PinGoModPre124) || p.Pins.Has(model.PinDockerGoPre124) {
			oldGoRuntime = append(oldGoRuntime, p.File)
		}
		if p.Pins.Has(model.PinOpenSSHPre106) {
			oldOpenSSH = append(oldOpenSSH, p.File)
		}
	}

	issues := []model.Finding{}

	if len(oldOpenSSL) > 0 {
		pinned := strings.Join(oldOpenSSL, ", ")
		for _, f := range needOpenSSL35 {
			issues = append(issues, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleCompatMismatch, f, "nginx-pqc-vs-old-openssl"),
				RuleID:      policy.RuleCompatMismatch,
				File:        f,
				Line:        1,
				Message:     fmt.Sprintf("Cross-file runtime mismatch: PQC proxy config (%s) requires OpenSSL >= 3.5, but container manifest (%s) pins OpenSSL < 3.5, so nginx or proxy startup will fail", f, pinned),
				Remediation: "Upgrade the paired Dockerfile/runtime to OpenSSL >= 3.5 in the same PR (or stack this config PR on the toolchain upgrade PR).",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
		for _, f := range needMLDSA {
			issues = append(issues, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleCompatMismatch, f, "mldsa-cert-vs-old-openssl"),
				RuleID:      policy.RuleCompatMismatch,
				File:        f,
				Line:        1,
				Message:     fmt.Sprintf("Cross-file runtime mismatch: ML-DSA certificate (%s) cannot be decoded by OpenSSL < 3.5 pinned in (%s)", f, pinned),
				Remediation: "Ensure every service consuming ML-DSA certificates runs OpenSSL >= 3.5.",
				Severity:    model.SeverityWarning,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
	}

	if len(oldGoRuntime) > 0 {
		pinned := strings.Join(oldGoRuntime, ", ")
		for _, f := range needGo124 {
			issues = append(issues, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleCompatMismatch, f, "go-pqc-vs-old-go"),
				RuleID:      policy.RuleCompatMismatch,
				File:        f,
				Line:        1,
				Message:     fmt.Sprintf("Cross-file build mismatch: Go PQC TLS config (%s) references Go 1.24+ symbols, but %s pins Go < 1.24 (will fail to compile)", f, pinned),
				Remediation: "Upgrade `go.mod` and Go builder images to Go >= 1.24 before or alongside enabling `tls.X25519MLKEM768`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
	}

	if len(oldOpenSSH) > 0 {
		pinned := strings.Join(oldOpenSSH, ", ")
		for _, f := range needOpenSSH106 {
			issues = append(issues, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleCompatMismatch, f, "openssh-106-vs-old-openssh"),
				RuleID:      policy.RuleCompatMismatch,
				File:        f,
				Line:        1,
				Message:     fmt.Sprintf("Cross-file runtime mismatch: OpenSSH config (%s) uses OpenSSH >= 10.6 directives or algorithms, but container manifest (%s) pins OpenSSH < 10.6, so sshd/ssh startup will fail", f, pinned),
				Remediation: "Upgrade the paired Dockerfile/runtime to OpenSSH >= 10.6 before or alongside enabling `ssh-mldsa44-ed25519` or server-side `WarnWeakCrypto`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
	}

	return issues
}
