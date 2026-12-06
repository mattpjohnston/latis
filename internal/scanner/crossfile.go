package scanner

import (
	"fmt"
	"strings"

	"github.com/latis-sh/latis/internal/model"
	"github.com/latis-sh/latis/internal/policy"
)

// CheckCrossFileCompat detects runtime-vs-config mismatches across the repository.
// Directly motivated by the PR #4 empirical benchmark finding: enabling X25519MLKEM768
// in nginx.conf or Go while Dockerfile pins OpenSSL 3.0 or go.mod pins Go 1.22 breaks startup/builds.
func CheckCrossFileCompat(postures []model.FilePosture) []model.Finding {
	var (
		nginxPQCFiles []string
		goPQCFiles    []string
		mldsaCerts    []string
		oldOpenSSL    []string
		oldGoMod      []string
	)

	for _, p := range postures {
		if p.HasNginxPQCKEX {
			nginxPQCFiles = append(nginxPQCFiles, p.File)
		}
		if p.HasGoPQCKEX {
			goPQCFiles = append(goPQCFiles, p.File)
		}
		if p.HasMLDSACert {
			mldsaCerts = append(mldsaCerts, p.File)
		}
		if p.HasOpenSSLPre35 {
			oldOpenSSL = append(oldOpenSSL, p.File)
		}
		if p.HasGoPre124 && strings.HasSuffix(p.File, "go.mod") {
			oldGoMod = append(oldGoMod, p.File)
		}
	}

	var issues []model.Finding

	if len(oldOpenSSL) > 0 {
		for _, f := range nginxPQCFiles {
			issues = append(issues, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-COMPAT-001", f, "nginx-pqc-vs-old-openssl"),
				RuleID:      "LATIS-COMPAT-001",
				File:        f,
				Line:        1,
				Message:     fmt.Sprintf("Cross-file runtime mismatch: PQC proxy config (%s) requires OpenSSL >= 3.5, but container manifest (%s) pins OpenSSL < 3.5 — nginx/proxy will fail to start or reload", f, strings.Join(oldOpenSSL, ", ")),
				Remediation: "Upgrade the paired Dockerfile/runtime to OpenSSL >= 3.5 in the same PR (or stack this config PR on the toolchain upgrade PR).",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
		for _, f := range mldsaCerts {
			issues = append(issues, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-COMPAT-001", f, "mldsa-cert-vs-old-openssl"),
				RuleID:      "LATIS-COMPAT-001",
				File:        f,
				Line:        1,
				Message:     fmt.Sprintf("Cross-file runtime mismatch: ML-DSA certificate (%s) cannot be decoded by OpenSSL < 3.5 pinned in (%s)", f, strings.Join(oldOpenSSL, ", ")),
				Remediation: "Ensure every service consuming ML-DSA certificates runs OpenSSL >= 3.5.",
				Severity:    model.SeverityWarning,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
	}

	if len(oldGoMod) > 0 {
		for _, f := range goPQCFiles {
			issues = append(issues, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-COMPAT-001", f, "go-pqc-vs-old-gomod"),
				RuleID:      "LATIS-COMPAT-001",
				File:        f,
				Line:        1,
				Message:     fmt.Sprintf("Cross-file build mismatch: Go PQC TLS config (%s) references Go 1.24+ symbols, but %s pins Go < 1.24 (will fail to compile)", f, strings.Join(oldGoMod, ", ")),
				Remediation: "Upgrade `go.mod` to `go 1.24+` before or alongside enabling `tls.X25519MLKEM768`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
	}

	return issues
}
