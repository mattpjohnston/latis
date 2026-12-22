package migrate_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestFailureFingerprintNormalizesVolatileNoise(t *testing.T) {
	t.Parallel()
	checksRun1 := []migrate.CheckResult{
		{
			Name:    "build-test",
			Command: "go test ./...",
			Passed:  false,
			Error:   "exit status 1",
			Output:  "2026-12-06T19:01:23Z FAIL /tmp/latis-test-111/repo/go (0.042s) 127.0.0.1:41234 pid=1001 fd=7 goroutine 18 coverage: 10.0% 512 bytes 4.2 KiB 0xdeadbeef /tmp/go-build12345/b001/test.bin",
		},
		{
			Name:   "latis-diff",
			Passed: false,
			Findings: []model.Finding{
				{
					Fingerprint: "latis-12345678",
					RuleID:      policy.RuleCompatMismatch,
					File:        "nginx/nginx.conf",
					Message:     "Cross-file runtime mismatch in /tmp/latis-test-111/repo elapsed=12.4ms",
				},
			},
		},
	}

	checksRun2 := []migrate.CheckResult{
		{
			Name:    "build-test",
			Command: "go test ./...",
			Passed:  false,
			Error:   "exit status 1",
			Output:  "2026-12-06T19:55:09Z FAIL /tmp/latis-test-999/repo/go (1.987s) 127.0.0.1:59001 pid=8842 fd=42 goroutine 99 coverage: 20.0% 1024 bytes 9.8 KiB 0x1234abcd /tmp/go-build98765/b001/test.bin",
		},
		{
			Name:   "latis-diff",
			Passed: false,
			Findings: []model.Finding{
				{
					Fingerprint: "latis-12345678",
					RuleID:      policy.RuleCompatMismatch,
					File:        "nginx/nginx.conf",
					Message:     "Cross-file runtime mismatch in /tmp/latis-test-999/repo elapsed=98.1ms",
				},
			},
		},
	}

	fp1 := migrate.ComputeFailureFingerprint("/tmp/latis-test-111/repo", checksRun1, nil)
	fp2 := migrate.ComputeFailureFingerprint("/tmp/latis-test-999/repo", checksRun2, nil)
	if fp1 != fp2 {
		t.Fatalf("expected identical normalized fingerprints, got %q vs %q", fp1, fp2)
	}

	differentChecks := []migrate.CheckResult{
		{
			Name:    "build-test",
			Command: "go test ./...",
			Passed:  false,
			Error:   "exit status 1",
			Output:  "undefined: tls.X25519MLKEM768",
		},
	}
	fp3 := migrate.ComputeFailureFingerprint("/tmp/latis-test-999/repo", differentChecks, nil)
	if fp3 == fp1 {
		t.Fatalf("expected distinct failure to produce different fingerprint, both were %q", fp1)
	}
}
