package migrate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/scanner"
)

const (
	receiptGoodNginx = `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	receiptBadNginx = `http {
  server {
    listen 80;
    location / {
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	sampleObligationsTSV = "id\tkind\texpected\towner_source\towner_test\n" +
		"ctx_policy\tcontext\tsat\tinternal/policy/policy.go\tinternal/policy/policy_test.go\n" +
		"proof_policy_mono\tproperty\tunsat\tinternal/policy/policy.go\tinternal/policy/policy_test.go\n"
)

func loadReceiptFromDisk(t *testing.T, p string) *receipt.Receipt {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read receipt %s: %v", p, err)
	}
	r, err := receipt.ParseReceipt(raw)
	if err != nil {
		t.Fatalf("parse receipt %s: %v", p, err)
	}
	return r
}

func writeManifestFile(t *testing.T, dir, name string, m receipt.RequiredManifest) string {
	t.Helper()
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write manifest %s: %v", p, err)
	}
	return p
}

func TestReceiptVerifyStepReplayAndSelfHashRejection(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-waf", "nginx.conf", receiptGoodNginx, "add nginx rate limit")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	evalTS := time.Date(2026, 4, 15, 10, 30, 0, 0, time.UTC)
	receiptPath := filepath.Join(t.TempDir(), "nested", "step.receipt.json")

	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:     dir,
		Policy:       pol,
		BaseRef:      "main",
		HeadRef:      "fix-waf",
		Targets:      []string{"nginx.conf"},
		Rules:        []model.RuleID{policy.RuleHardeningWAF},
		NoExec:       true,
		ReceiptPath:  receiptPath,
		LatisVersion: "0.4.0-test",
		EvalNow:      evalTS,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep with ReceiptPath: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}
	if rep.ReceiptID == "" || !strings.HasPrefix(rep.ReceiptID, "sha256:") {
		t.Fatalf("expected sha256 receipt_id on VerifyStepReport, got %q", rep.ReceiptID)
	}

	// BuildReceiptFromVerifyStep directly matches persisted receipt metadata.
	built, err := migrate.BuildReceiptFromVerifyStep(rep, pol, "0.4.0-test", evalTS, "")
	if err != nil {
		t.Fatalf("BuildReceiptFromVerifyStep: %v", err)
	}
	onDisk := loadReceiptFromDisk(t, receiptPath)
	if onDisk.ReceiptID != rep.ReceiptID {
		t.Fatalf("on-disk receipt_id %q != report receipt_id %q", onDisk.ReceiptID, rep.ReceiptID)
	}
	if built.ChecksDigest != onDisk.ChecksDigest || built.StepDigest != onDisk.StepDigest {
		t.Fatalf("built digests (%s, %s) != on-disk digests (%s, %s)", built.ChecksDigest, built.StepDigest, onDisk.ChecksDigest, onDisk.StepDigest)
	}

	// Self-hashed unsigned receipt without replay MUST NOT be accepted (both with and without RepoRoot).
	noRepoRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: receiptPath,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt without repo: %v", err)
	}
	if noRepoRes.Integrity != receipt.IntegrityValid ||
		noRepoRes.GitBinding != receipt.GitBindingNotChecked ||
		noRepoRes.Replay != receipt.ReplayNotPerformed ||
		noRepoRes.ScopeCompleteness != receipt.ScopeComplete ||
		noRepoRes.TrustedProducer != receipt.ProducerNotEstablished ||
		noRepoRes.ChangeAccepted {
		t.Fatalf("unexpected no-repo VerifyResult: %+v", noRepoRes)
	}

	noReplayRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: receiptPath,
		RepoRoot:    dir,
		Replay:      false,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt without replay: %v", err)
	}
	if noReplayRes.Integrity != receipt.IntegrityValid ||
		noReplayRes.GitBinding != receipt.GitBindingValid ||
		noReplayRes.Replay != receipt.ReplayNotPerformed ||
		noReplayRes.ScopeCompleteness != receipt.ScopeComplete ||
		noReplayRes.ChangeAccepted {
		t.Fatalf("unexpected no-replay VerifyResult (self-hash must be rejected): %+v", noReplayRes)
	}

	// With Replay: true, independent replay matches and accepts the change.
	replayRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: receiptPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt with replay: %v", err)
	}
	if replayRes.Integrity != receipt.IntegrityValid ||
		replayRes.GitBinding != receipt.GitBindingValid ||
		replayRes.Replay != receipt.ReplayMatched ||
		replayRes.ScopeCompleteness != receipt.ScopeComplete ||
		replayRes.TrustedProducer != receipt.ProducerNotEstablished ||
		!replayRes.ChangeAccepted {
		t.Fatalf("expected accepted replayed receipt, got %+v", replayRes)
	}

	// Invalid option combinations return Go errors.
	if _, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: receiptPath,
		Replay:      true,
	}); err == nil {
		t.Fatal("expected error when Replay=true without RepoRoot")
	}
	if _, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: receiptPath,
		RepoRoot:    dir,
		AllowExec:   true,
	}); err == nil {
		t.Fatal("expected error when AllowExec=true without Replay")
	}
}

func TestReceiptTamperGitBindingProvenanceAndFailedReplay(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-waf", "nginx.conf", receiptGoodNginx, "add nginx rate limit")
	commitFile(t, dir, "broken-waf", "nginx.conf", receiptBadNginx+"\n# still missing rate limit\n", "broken change")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	evalTS := time.Date(2026, 4, 15, 11, 0, 0, 0, time.UTC)
	tmpDir := t.TempDir()
	goodReceiptPath := filepath.Join(tmpDir, "good.receipt.json")

	_, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "fix-waf",
		Targets:     []string{"nginx.conf"},
		Rules:       []model.RuleID{policy.RuleHardeningWAF},
		NoExec:      true,
		ReceiptPath: goodReceiptPath,
		EvalNow:     evalTS,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep good: %v", err)
	}

	t.Run("tampered_field_fails_integrity", func(t *testing.T) {
		t.Parallel()
		r := loadReceiptFromDisk(t, goodReceiptPath)
		r.Policy = string(policy.ProfileCNSA20)
		tamperedPath := filepath.Join(t.TempDir(), "tampered.receipt.json")
		if wErr := migrate.WriteReceiptAtomic(tamperedPath, r); wErr != nil {
			t.Fatalf("write tampered receipt: %v", wErr)
		}
		res, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: tamperedPath,
			RepoRoot:    dir,
			Replay:      true,
		})
		if vErr != nil {
			t.Fatalf("VerifyReceipt tampered returned Go error: %v", vErr)
		}
		if res.Integrity != receipt.IntegrityInvalid || res.ChangeAccepted {
			t.Fatalf("expected invalid integrity and rejected change, got %+v", res)
		}
	})

	t.Run("malformed_json_returns_structured_invalid_result", func(t *testing.T) {
		t.Parallel()
		badPath := filepath.Join(t.TempDir(), "bad.receipt.json")
		if wErr := os.WriteFile(badPath, []byte(`{"schema":"latis-receipt/v1","schema":"latis-receipt/v1"}`), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		res, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: badPath,
			RepoRoot:    dir,
		})
		if vErr != nil {
			t.Fatalf("malformed receipt must return structured VerifyResult, not Go error: %v", vErr)
		}
		if res.Integrity != receipt.IntegrityInvalid || res.ChangeAccepted || len(res.Reasons) == 0 {
			t.Fatalf("expected structured invalid VerifyResult, got %+v", res)
		}
	})

	t.Run("shifted_head_tree_sha_fails_git_binding", func(t *testing.T) {
		t.Parallel()
		r := loadReceiptFromDisk(t, goodReceiptPath)
		r.HeadTreeSHA = strings.Repeat("a", 40)
		if sErr := receipt.NormalizeAndSeal(r); sErr != nil {
			t.Fatalf("reseal shifted tree: %v", sErr)
		}
		shiftedPath := filepath.Join(t.TempDir(), "shifted-tree.receipt.json")
		if wErr := migrate.WriteReceiptAtomic(shiftedPath, r); wErr != nil {
			t.Fatal(wErr)
		}
		res, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: shiftedPath,
			RepoRoot:    dir,
			Replay:      true,
		})
		if vErr != nil {
			t.Fatalf("VerifyReceipt shifted tree: %v", vErr)
		}
		if res.Integrity != receipt.IntegrityValid || res.GitBinding != receipt.GitBindingInvalid || res.ChangeAccepted {
			t.Fatalf("expected valid integrity + invalid git binding + rejected, got %+v", res)
		}
	})

	t.Run("asserted_provenance_rejected_even_when_replayed", func(t *testing.T) {
		t.Parallel()
		r := loadReceiptFromDisk(t, goodReceiptPath)
		r.ProvenanceClass = model.ProvenanceAsserted
		if sErr := receipt.NormalizeAndSeal(r); sErr != nil {
			t.Fatalf("reseal asserted: %v", sErr)
		}
		assertedPath := filepath.Join(t.TempDir(), "asserted.receipt.json")
		if wErr := migrate.WriteReceiptAtomic(assertedPath, r); wErr != nil {
			t.Fatal(wErr)
		}
		res, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: assertedPath,
			RepoRoot:    dir,
			Replay:      true,
		})
		if vErr != nil {
			t.Fatalf("VerifyReceipt asserted: %v", vErr)
		}
		if res.Integrity != receipt.IntegrityValid ||
			res.GitBinding != receipt.GitBindingValid ||
			res.Replay != receipt.ReplayMatched ||
			res.ProvenanceClass != model.ProvenanceAsserted ||
			res.ChangeAccepted {
			t.Fatalf("expected asserted provenance rejected despite matched replay, got %+v", res)
		}
	})

	t.Run("replayed_failure_matches_replay_but_is_not_accepted", func(t *testing.T) {
		t.Parallel()
		failReceiptPath := filepath.Join(t.TempDir(), "failed.receipt.json")
		failRep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    dir,
			Policy:      pol,
			BaseRef:     "main",
			HeadRef:     "broken-waf",
			Targets:     []string{"nginx.conf"},
			Rules:       []model.RuleID{policy.RuleHardeningWAF},
			NoExec:      true,
			ReceiptPath: failReceiptPath,
			EvalNow:     evalTS,
		})
		if runErr != nil {
			t.Fatalf("RunVerifyStep broken: %v", runErr)
		}
		if failRep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected failed verdict on broken branch, got %q", failRep.Verdict)
		}

		res, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: failReceiptPath,
			RepoRoot:    dir,
			Replay:      true,
		})
		if vErr != nil {
			t.Fatalf("VerifyReceipt failed commit: %v", vErr)
		}
		if res.Integrity != receipt.IntegrityValid ||
			res.GitBinding != receipt.GitBindingValid ||
			res.Replay != receipt.ReplayMatched ||
			res.Verdict != model.VerifyVerdictFailed ||
			res.ChangeAccepted {
			t.Fatalf("expected matched replay + failed verdict + ChangeAccepted=false, got %+v", res)
		}
	})
}

func TestSignedReceiptAcceptance(t *testing.T) {
	t.Parallel()

	repo := initGitRepo(t, map[string]string{
		"nginx.conf":        receiptBadNginx,
		"legacy/nginx.conf": receiptGoodNginx,
		"legacy/Dockerfile": "FROM node:24\n",
	})
	if err := os.Symlink("nginx.conf", filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	mustGit(t, repo, "add", "link")
	mustGit(t, repo, "commit", "-m", "add symlink")
	commitFile(t, repo, "fix-waf", "nginx.conf", receiptGoodNginx, "add nginx rate limit")
	dir := t.TempDir()
	receiptPath := filepath.Join(dir, "receipt.json")
	pol := hardeningPolicy(t, model.PackHardening)
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    repo,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "fix-waf",
		Targets:     []string{"nginx.conf"},
		Rules:       []model.RuleID{policy.RuleHardeningWAF},
		NoExec:      true,
		ReceiptPath: receiptPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	privatePEM, publicPEM, _, err := receipt.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := receipt.ParsePrivateKey(privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	publicKeyPath := filepath.Join(dir, "producer.pem")
	if err := os.WriteFile(publicKeyPath, publicPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"legacy/nginx.conf", "./legacy/Dockerfile", "legacy/*", "nope", "legacy", "link", ":(top)nginx.conf"} {
		t.Run("target_"+path, func(t *testing.T) {
			// Rebuild the step digest with a producer's claim that both targets passed.
			claim := *rep
			claim.EffectiveTargets = []string{"nginx.conf", path}
			claim.StepFindings = []receipt.FindingRef{
				{File: "nginx.conf", RuleID: policy.RuleHardeningWAF},
				{File: path, RuleID: policy.RuleHardeningWAF},
			}
			r, err := migrate.BuildReceiptFromVerifyStep(&claim, pol, "test", time.Time{}, "")
			if err != nil {
				t.Fatal(err)
			}
			if signErr := receipt.SignReceipt(r, privateKey); signErr != nil {
				t.Fatal(signErr)
			}
			opts := migrate.ReceiptVerifyOptions{
				RepoRoot:      repo,
				ReceiptPath:   filepath.Join(t.TempDir(), "signed.json"),
				PublicKeyPath: publicKeyPath,
			}
			if writeErr := migrate.WriteReceiptAtomic(opts.ReceiptPath, r); writeErr != nil {
				t.Fatal(writeErr)
			}
			res, err := migrate.VerifyReceipt(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			report, err := receipt.MapCompliance(r, *res, nil, "soc2")
			if err != nil {
				t.Fatal(err)
			}
			valid := path == "legacy/nginx.conf"
			want := receipt.CompliancePartial
			if valid {
				want = receipt.ComplianceSatisfied
			}
			if !report.ChangeAccepted || !slices.ContainsFunc(report.Controls, func(c receipt.ComplianceControl) bool {
				return c.ID == "CC6.6" && c.Status == want
			}) {
				t.Errorf("signed target %q: accepted=%t, want CC6.6 %s", path, report.ChangeAccepted, want)
			}
			opts.Replay = true
			res, err = migrate.VerifyReceipt(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if valid {
				if !res.ChangeAccepted || res.Replay != receipt.ReplayMatched {
					t.Errorf("valid target %q rejected: %v", path, res.Reasons)
				}
			} else if res.ChangeAccepted || res.Replay != receipt.ReplayMismatch || !strings.Contains(strings.Join(res.Reasons, " "), "target-findings") {
				t.Errorf("replay of %q: accepted=%t, replay=%s, reasons=%v", path, res.ChangeAccepted, res.Replay, res.Reasons)
			}
		})
	}

	for _, tc := range []struct {
		name       string
		sign       bool
		badSig     bool
		noRepo     bool
		noKeys     bool
		badStep    bool
		want       receipt.SignatureStatus
		wantReplay receipt.ReplayStatus
		accepted   bool
	}{
		{name: "trusted_signature", sign: true, want: receipt.SignatureVerified, wantReplay: receipt.ReplayNotPerformed, accepted: true},
		{name: "missing_git_binding", sign: true, noRepo: true, want: receipt.SignatureVerified, wantReplay: receipt.ReplayNotPerformed},
		{name: "untrusted_signature", sign: true, noKeys: true, want: receipt.SignatureRejected, wantReplay: receipt.ReplayMatched},
		{name: "invalid_signature", sign: true, badSig: true, want: receipt.SignatureRejected, wantReplay: receipt.ReplayMatched},
		{name: "missing_required_signature", want: receipt.SignatureRequired, wantReplay: receipt.ReplayMatched},
		{name: "replay_mismatch", sign: true, badStep: true, want: receipt.SignatureVerified, wantReplay: receipt.ReplayMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := loadReceiptFromDisk(t, receiptPath)
			if tc.badStep {
				r.StepDigest = receipt.SHA256Digest([]byte("another step"))
				if err := receipt.NormalizeAndSeal(r); err != nil {
					t.Fatal(err)
				}
			}
			if tc.sign {
				if err := receipt.SignReceipt(r, privateKey); err != nil {
					t.Fatal(err)
				}
			}
			if tc.badSig {
				other := loadReceiptFromDisk(t, receiptPath)
				other.CreatedAt = "2025-01-01T00:00:00Z"
				other.Signature = nil
				if err := receipt.NormalizeAndSeal(other); err != nil {
					t.Fatal(err)
				}
				if err := receipt.SignReceipt(other, privateKey); err != nil {
					t.Fatal(err)
				}
				r.Signature = other.Signature
			}

			opts := migrate.ReceiptVerifyOptions{
				ReceiptPath:      filepath.Join(t.TempDir(), "receipt.json"),
				RepoRoot:         repo,
				PublicKeyPath:    publicKeyPath,
				RequireSignature: !tc.badSig && !tc.noKeys,
				Replay:           tc.wantReplay != receipt.ReplayNotPerformed,
			}
			if err := migrate.WriteReceiptAtomic(opts.ReceiptPath, r); err != nil {
				t.Fatal(err)
			}
			if tc.noRepo {
				opts.RepoRoot = ""
			}
			if tc.noKeys {
				opts.PublicKeyPath = ""
			}
			res, err := migrate.VerifyReceipt(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if res.Integrity != receipt.IntegrityValid || res.SignatureStatus != tc.want ||
				res.Replay != tc.wantReplay || res.ChangeAccepted != tc.accepted {
				t.Fatalf("unexpected verification result: %+v", res)
			}
		})
	}
}

func TestReceiptScopeNarrowingAndEnvironmentalSkip(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"edge/a.conf": receiptBadNginx,
		"edge/b.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-a-only", "edge/a.conf", receiptGoodNginx, "harden a.conf")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	evalTS := time.Date(2026, 4, 16, 9, 0, 0, 0, time.UTC)

	t.Run("missing_core_check_and_missing_manifest_check_mark_scope_narrowed", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		rcptPath := filepath.Join(tmpDir, "step.receipt.json")
		_, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    dir,
			Policy:      pol,
			BaseRef:     "main",
			HeadRef:     "fix-a-only",
			Targets:     []string{"edge/a.conf"},
			Rules:       []model.RuleID{policy.RuleHardeningWAF},
			NoExec:      true,
			ReceiptPath: rcptPath,
			EvalNow:     evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep: %v", err)
		}

		// Drop a core check and re-seal.
		dropped := loadReceiptFromDisk(t, rcptPath)
		kept := make([]receipt.CheckEntry, 0, len(dropped.Checks)-1)
		for _, chk := range dropped.Checks {
			if chk.Name == "spec-anti-drift" {
				continue
			}
			kept = append(kept, chk)
		}
		dropped.Checks = kept
		if sealErr := receipt.NormalizeAndSeal(dropped); sealErr != nil {
			t.Fatalf("reseal dropped check: %v", sealErr)
		}
		droppedPath := filepath.Join(tmpDir, "dropped.receipt.json")
		if writeErr := migrate.WriteReceiptAtomic(droppedPath, dropped); writeErr != nil {
			t.Fatal(writeErr)
		}
		dropRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: droppedPath,
			RepoRoot:    dir,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt dropped check: %v", err)
		}
		if dropRes.ScopeCompleteness != receipt.ScopeNarrowed || dropRes.ChangeAccepted {
			t.Fatalf("expected ScopeNarrowed and rejected when core check missing, got %+v", dropRes)
		}

		// Require an extra check in explicit manifest not present in the receipt.
		manifestPath := writeManifestFile(t, tmpDir, "required.json", receipt.RequiredManifest{
			Schema:         receipt.ManifestSchemaVersion,
			RequiredChecks: []string{"latis-diff", "custom-security-audit"},
		})
		manRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath:          rcptPath,
			RepoRoot:             dir,
			RequiredManifestPath: manifestPath,
			Replay:               true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt missing manifest check: %v", err)
		}
		if manRes.ScopeCompleteness != receipt.ScopeManifestUnmet || manRes.ChangeAccepted {
			t.Fatalf("expected ScopeManifestUnmet when manifest check missing, got %+v", manRes)
		}
	})

	t.Run("target_scope_override_rejected_unless_manifest_allows", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		planPath := filepath.Join(tmpDir, "plan.json")
		p := plan.Plan{
			BaseBranch: "main",
			Pack:       model.PackHardening,
			Steps: []plan.Step{{
				ID:         "harden-edge",
				Wave:       1,
				Scope:      plan.ScopeRepoHardening,
				BaseBranch: "main",
				Branch:     "fix-a-only",
				Files:      []string{"edge/a.conf", "edge/b.conf"},
				Rules:      []model.RuleID{policy.RuleHardeningWAF},
			}},
		}
		rawPlan, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		rcptPath := filepath.Join(tmpDir, "override.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    dir,
			Policy:      pol,
			PlanPath:    planPath,
			StepID:      "harden-edge",
			HeadRef:     "fix-a-only",
			Targets:     []string{"edge/a.conf"},
			NoExec:      true,
			ReceiptPath: rcptPath,
			EvalNow:     evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep target override: %v", err)
		}
		if !rep.ScopeOverridden || rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("expected ScopeOverridden=true and Verdict=passed, got %+v", rep)
		}

		deniedRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    dir,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt scope override denied: %v", err)
		}
		if deniedRes.ScopeCompleteness != receipt.ScopeNarrowed || deniedRes.ChangeAccepted {
			t.Fatalf("expected ScopeNarrowed on target override without allowance, got %+v", deniedRes)
		}

		allowManifest := writeManifestFile(t, tmpDir, "allow-override.json", receipt.RequiredManifest{
			Schema:             receipt.ManifestSchemaVersion,
			AllowScopeOverride: true,
		})
		allowedRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath:          rcptPath,
			RepoRoot:             dir,
			RequiredManifestPath: allowManifest,
			Replay:               true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt scope override allowed: %v", err)
		}
		if allowedRes.ScopeCompleteness != receipt.ScopeComplete || !allowedRes.ChangeAccepted {
			t.Fatalf("expected ScopeComplete and accepted with AllowScopeOverride=true, got %+v", allowedRes)
		}
	})

	t.Run("environmental_check_skipped_respects_allow_environmental_skip", func(t *testing.T) {
		t.Parallel()
		tmpDir := t.TempDir()
		planPath := filepath.Join(tmpDir, "env-plan.json")
		p := plan.Plan{
			BaseBranch: "main",
			Pack:       model.PackHardening,
			Steps: []plan.Step{{
				ID:         "harden-env",
				Wave:       1,
				Scope:      plan.ScopeRepoHardening,
				BaseBranch: "main",
				Branch:     "fix-a-only",
				Files:      []string{"edge/a.conf"},
				Rules:      []model.RuleID{policy.RuleHardeningWAF},
				VerifyCmds: []string{"true", "echo ok"},
			}},
		}
		rawPlan, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		rcptPath := filepath.Join(tmpDir, "env.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    dir,
			Policy:      pol,
			PlanPath:    planPath,
			StepID:      "harden-env",
			HeadRef:     "fix-a-only",
			NoExec:      false,
			ReceiptPath: rcptPath,
			EvalNow:     evalTS,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep env: %v", err)
		}
		if rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("expected passed verdict for true verify_cmd, got %q (%+v)", rep.Verdict, rep.Checks)
		}
		onDisk := loadReceiptFromDisk(t, rcptPath)
		if !onDisk.ExecutionContext.HasEnvironmentalChecks || onDisk.ExecutionContext.Mode != "environmental_workdir" {
			t.Fatalf("expected environmental execution context, got %+v", onDisk.ExecutionContext)
		}

		// Without AllowEnvironmentalSkip, passive replay returns environmental_skipped and rejects acceptance.
		denyRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    dir,
			Replay:      true,
			AllowExec:   false,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt env deny: %v", err)
		}
		if denyRes.Replay != receipt.ReplayEnvironmentalSkipped || denyRes.ChangeAccepted {
			t.Fatalf("expected environmental_skipped + rejected without AllowEnvironmentalSkip, got %+v", denyRes)
		}

		// With AllowEnvironmentalSkip=true, deterministic replay match accepts the change.
		allowManifest := writeManifestFile(t, tmpDir, "allow-env.json", receipt.RequiredManifest{
			Schema:                 receipt.ManifestSchemaVersion,
			AllowEnvironmentalSkip: true,
		})
		allowRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath:          rcptPath,
			RepoRoot:             dir,
			RequiredManifestPath: allowManifest,
			Replay:               true,
			AllowExec:            false,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt env allow: %v", err)
		}
		if allowRes.Replay != receipt.ReplayEnvironmentalSkipped || !allowRes.ChangeAccepted {
			t.Fatalf("expected environmental_skipped + accepted with AllowEnvironmentalSkip, got %+v", allowRes)
		}
	})
}

func TestReceiptHistoricalWaiverReplayAndFreshnessWarning(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)
	evalTS := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	expiryTS := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	afterExpiryTS := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	beforeExpiryTS := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)

	// Compute the exact finding fingerprint for receiptBadNginx at legacy/nginx.conf.
	probeRes := scanner.EvaluateFiles("probe", map[string][]byte{
		"legacy/nginx.conf": []byte(receiptBadNginx),
	}, pol, nil, evalTS)
	var targetFinding *model.Finding
	for i := range probeRes.ActiveFindings {
		if probeRes.ActiveFindings[i].RuleID == policy.RuleHardeningWAF {
			targetFinding = &probeRes.ActiveFindings[i]
			break
		}
	}
	if targetFinding == nil {
		t.Fatalf("expected %s finding in probe scan, got %+v", policy.RuleHardeningWAF, probeRes.ActiveFindings)
	}

	ledger := policy.FeedbackLedger{
		Version: "1",
		Entries: []policy.FeedbackEntry{{
			Fingerprint: targetFinding.Fingerprint,
			RuleID:      targetFinding.RuleID,
			File:        "legacy/nginx.conf",
			Status:      model.FeedbackUnimportant,
			Reason:      "temporary internal-only gateway waiver",
			ExpiresAt:   expiryTS.Format(time.RFC3339),
			UpdatedAt:   evalTS.Format(time.RFC3339),
		}},
	}
	ledgerBytes, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	dir := initGitRepo(t, map[string]string{
		"README.md":            "# demo\n",
		".latis/feedback.json": string(ledgerBytes) + "\n",
	})
	commitFile(t, dir, "waived-change", "legacy/nginx.conf", receiptBadNginx, "add waived legacy nginx config")
	mustGit(t, dir, "checkout", "main")

	receiptPath := filepath.Join(t.TempDir(), "waived.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "waived-change",
		Targets:     []string{"legacy/nginx.conf"},
		Rules:       []model.RuleID{policy.RuleHardeningWAF},
		NoExec:      true,
		ReceiptPath: receiptPath,
		EvalNow:     evalTS,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep historical waiver: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict at evalTS while waiver active, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}

	// Replaying after waiver expiry still matches historical evaluation_timestamp AND emits FreshnessWarning.
	afterRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: receiptPath,
		RepoRoot:    dir,
		Replay:      true,
		Now:         func() time.Time { return afterExpiryTS },
	})
	if err != nil {
		t.Fatalf("VerifyReceipt after expiry: %v", err)
	}
	if afterRes.Replay != receipt.ReplayMatched || !afterRes.ChangeAccepted {
		t.Fatalf("expected Replay=matched and ChangeAccepted=true on historical waiver replay, got %+v", afterRes)
	}
	if afterRes.FreshnessWarning == "" {
		t.Fatalf("expected non-empty FreshnessWarning after waiver expiry, got empty (%+v)", afterRes)
	}

	// Replaying before waiver expiry produces no FreshnessWarning.
	beforeRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: receiptPath,
		RepoRoot:    dir,
		Replay:      true,
		Now:         func() time.Time { return beforeExpiryTS },
	})
	if err != nil {
		t.Fatalf("VerifyReceipt before expiry: %v", err)
	}
	if beforeRes.Replay != receipt.ReplayMatched || !beforeRes.ChangeAccepted || beforeRes.FreshnessWarning != "" {
		t.Fatalf("expected clean replay with empty FreshnessWarning before expiry, got %+v", beforeRes)
	}
}

func TestSpecAntiDriftCheckEnforcement(t *testing.T) {
	t.Parallel()

	baseManifestJSON := `{
  "schema": "latis-required-checks/v1",
  "pack": "hardening",
  "required_checks": ["latis-diff", "spec-anti-drift"],
  "protected_spec_paths": ["formal/policy_invariants.smt2"]
}
`
	pol := hardeningPolicy(t, model.PackHardening)

	findAntiDriftCheck := func(t *testing.T, checks []migrate.CheckResult) migrate.CheckResult {
		t.Helper()
		for _, chk := range checks {
			if chk.Name == "spec-anti-drift" {
				return chk
			}
		}
		t.Fatalf("spec-anti-drift check missing from %+v", checks)
		return migrate.CheckResult{}
	}

	t.Run("flags_manifest_deletion_check_removal_tsv_deletion_weakening_and_protected_spec_edit", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name     string
			base     map[string]string
			mutateFn func(t *testing.T, dir string)
			targets  []string
			explicit *receipt.RequiredManifest
		}{
			{
				name: "manifest_deleted",
				base: map[string]string{
					"nginx.conf":                    receiptBadNginx,
					".latis/required-checks.json":   baseManifestJSON,
					"formal/obligations.tsv":        sampleObligationsTSV,
					"formal/policy_invariants.smt2": "; invariant\n",
				},
				mutateFn: func(t *testing.T, dir string) {
					mustGit(t, dir, "checkout", "-B", "drift")
					mustGit(t, dir, "rm", ".latis/required-checks.json")
					writeRepoFile(t, dir, "nginx.conf", receiptGoodNginx)
					mustGit(t, dir, "add", "nginx.conf")
					mustGit(t, dir, "commit", "-m", "delete required manifest")
				},
				targets: []string{"nginx.conf"},
			},
			{
				name: "required_check_removed",
				base: map[string]string{
					"nginx.conf":                  receiptBadNginx,
					".latis/required-checks.json": baseManifestJSON,
				},
				mutateFn: func(t *testing.T, dir string) {
					mustGit(t, dir, "checkout", "-B", "drift")
					writeRepoFile(t, dir, ".latis/required-checks.json", `{
  "schema": "latis-required-checks/v1",
  "pack": "hardening",
  "required_checks": ["latis-diff"],
  "protected_spec_paths": ["formal/policy_invariants.smt2"]
}
`)
					writeRepoFile(t, dir, "nginx.conf", receiptGoodNginx)
					mustGit(t, dir, "add", ".")
					mustGit(t, dir, "commit", "-m", "drop required check")
				},
				targets: []string{"nginx.conf", ".latis/required-checks.json"},
			},
			{
				name: "base_manifest_invalid_fails_closed",
				base: map[string]string{
					"nginx.conf":                  receiptBadNginx,
					".latis/required-checks.json": `{"schema": "broken-invalid`,
				},
				mutateFn: func(t *testing.T, dir string) {
					commitFile(t, dir, "drift", "nginx.conf", receiptGoodNginx, "harden nginx")
				},
				targets: []string{"nginx.conf"},
			},
			{
				name: "formal_obligations_tsv_deleted",
				base: map[string]string{
					"nginx.conf":             receiptBadNginx,
					"formal/obligations.tsv": sampleObligationsTSV,
				},
				mutateFn: func(t *testing.T, dir string) {
					mustGit(t, dir, "checkout", "-B", "drift")
					mustGit(t, dir, "rm", "formal/obligations.tsv")
					writeRepoFile(t, dir, "nginx.conf", receiptGoodNginx)
					mustGit(t, dir, "add", "nginx.conf")
					mustGit(t, dir, "commit", "-m", "delete obligations tsv")
				},
				targets: []string{"nginx.conf"},
			},
			{
				name: "formal_obligation_weakened_unsat_to_sat",
				base: map[string]string{
					"nginx.conf":             receiptBadNginx,
					"formal/obligations.tsv": sampleObligationsTSV,
				},
				mutateFn: func(t *testing.T, dir string) {
					mustGit(t, dir, "checkout", "-B", "drift")
					weakened := strings.Replace(sampleObligationsTSV, "proof_policy_mono\tproperty\tunsat", "proof_policy_mono\tcontext\tsat", 1)
					writeRepoFile(t, dir, "formal/obligations.tsv", weakened)
					writeRepoFile(t, dir, "nginx.conf", receiptGoodNginx)
					mustGit(t, dir, "add", ".")
					mustGit(t, dir, "commit", "-m", "weaken formal obligation")
				},
				targets: []string{"nginx.conf", "formal/obligations.tsv"},
			},
			{
				name: "protected_spec_path_modified_from_base_manifest",
				base: map[string]string{
					"nginx.conf":                    receiptBadNginx,
					".latis/required-checks.json":   baseManifestJSON,
					"formal/policy_invariants.smt2": "; original\n",
				},
				mutateFn: func(t *testing.T, dir string) {
					mustGit(t, dir, "checkout", "-B", "drift")
					writeRepoFile(t, dir, "formal/policy_invariants.smt2", "; weakened\n")
					writeRepoFile(t, dir, "nginx.conf", receiptGoodNginx)
					mustGit(t, dir, "add", ".")
					mustGit(t, dir, "commit", "-m", "edit protected spec")
				},
				targets: []string{"nginx.conf", "formal/policy_invariants.smt2"},
			},
			{
				name: "protected_spec_path_modified_from_explicit_manifest",
				base: map[string]string{
					"nginx.conf":        receiptBadNginx,
					"specs/policy.smt2": "; original\n",
				},
				mutateFn: func(t *testing.T, dir string) {
					mustGit(t, dir, "checkout", "-B", "drift")
					writeRepoFile(t, dir, "specs/policy.smt2", "; tampered\n")
					writeRepoFile(t, dir, "nginx.conf", receiptGoodNginx)
					mustGit(t, dir, "add", ".")
					mustGit(t, dir, "commit", "-m", "edit explicitly protected spec")
				},
				targets: []string{"nginx.conf", "specs/policy.smt2"},
				explicit: &receipt.RequiredManifest{
					Schema:             receipt.ManifestSchemaVersion,
					ProtectedSpecPaths: []string{"specs/*.smt2"},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := initGitRepo(t, tc.base)
				tc.mutateFn(t, dir)
				mustGit(t, dir, "checkout", "main")

				var manifestPath string
				if tc.explicit != nil {
					manifestPath = writeManifestFile(t, t.TempDir(), "explicit.json", *tc.explicit)
				}
				rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
					RepoRoot:             dir,
					Policy:               pol,
					BaseRef:              "main",
					HeadRef:              "drift",
					Targets:              tc.targets,
					Rules:                []model.RuleID{policy.RuleHardeningWAF},
					NoExec:               true,
					RequiredManifestPath: manifestPath,
				})
				if err != nil {
					t.Fatalf("RunVerifyStep(%s): %v", tc.name, err)
				}
				if rep.Verdict != model.VerifyVerdictFailed {
					t.Fatalf("expected failed verdict for %s, got %q", tc.name, rep.Verdict)
				}
				chk := findAntiDriftCheck(t, rep.Checks)
				if chk.Passed ||
					chk.Outcome != model.OutcomeDisproven ||
					chk.FailureCode != model.FailureSpecDrift ||
					chk.ReasonCode != model.ReasonSpecWeakened ||
					chk.EvidenceMethod != model.MethodDeterministicGitTree {
					t.Fatalf("unexpected spec-anti-drift check for %s: %+v", tc.name, chk)
				}
				if chk.Counterexample == nil ||
					chk.Counterexample.ObligationID != "spec.anti_drift" ||
					!chk.Counterexample.ReproducibleInEvaluator ||
					chk.Counterexample.Summary == "" {
					t.Fatalf("expected reproducible spec.anti_drift counterexample for %s, got %+v", tc.name, chk.Counterexample)
				}
			})
		}
	})

	t.Run("allows_monotonic_strengthening_of_manifest_and_obligations", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{
			"nginx.conf":                    receiptBadNginx,
			".latis/required-checks.json":   baseManifestJSON,
			"formal/obligations.tsv":        sampleObligationsTSV,
			"formal/policy_invariants.smt2": "; invariant\n",
		})
		mustGit(t, dir, "checkout", "-B", "strengthen")
		writeRepoFile(t, dir, "nginx.conf", receiptGoodNginx)
		writeRepoFile(t, dir, ".latis/required-checks.json", `{
  "schema": "latis-required-checks/v1",
  "pack": "all",
  "required_checks": ["latis-diff", "spec-anti-drift", "target-integrity"],
  "protected_spec_paths": ["formal/policy_invariants.smt2", "scripts/verify-formal"]
}
`)
		writeRepoFile(t, dir, "formal/obligations.tsv", sampleObligationsTSV+"proof_new_guard\tproperty\tunsat\tinternal/receipt/verify.go\tinternal/receipt/receipt_test.go\n")
		mustGit(t, dir, "add", ".")
		mustGit(t, dir, "commit", "-m", "strengthen manifest and formal obligations")
		mustGit(t, dir, "checkout", "main")

		rcptPath := filepath.Join(t.TempDir(), "strengthened.receipt.json")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    dir,
			Policy:      pol,
			BaseRef:     "main",
			HeadRef:     "strengthen",
			Targets:     []string{"nginx.conf", ".latis/required-checks.json", "formal/obligations.tsv"},
			NoExec:      true,
			ReceiptPath: rcptPath,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep strengthening: %v", err)
		}
		chk := findAntiDriftCheck(t, rep.Checks)
		if !chk.Passed || chk.Outcome != model.OutcomePassed {
			t.Fatalf("expected spec-anti-drift to pass on monotonic strengthening, got %+v", chk)
		}
		if rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("expected passed verdict on monotonic strengthening, got %q (checks=%+v)", rep.Verdict, rep.Checks)
		}

		res, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    dir,
			Replay:      true,
		})
		if err != nil {
			t.Fatalf("VerifyReceipt strengthened: %v", err)
		}
		if !res.ChangeAccepted || len(res.SpecDrift) != 0 {
			t.Fatalf("expected strengthened receipt accepted with zero spec drift, got %+v", res)
		}
	})
}

func TestMigrateReceiptDirEmissionAndEvent(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": receiptBadNginx,
	})
	pol := hardeningPolicy(t, model.PackHardening)
	receiptDir := filepath.Join(t.TempDir(), "receipts")
	var evBuf bytes.Buffer

	runner := funcRunner{
		name: "stub-fix-nginx",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			if err := os.WriteFile(filepath.Join(req.RepoRoot, "nginx.conf"), []byte(receiptGoodNginx), 0o600); err != nil {
				return migrate.AgentResponse{}, err
			}
			return migrate.AgentResponse{Output: "hardened nginx.conf"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:     dir,
		Policy:       pol,
		BaseBranch:   "main",
		Runner:       runner,
		ReceiptDir:   receiptDir,
		LatisVersion: "0.4.0-migrate",
		EventWriter:  &evBuf,
		RunID:        "migrate-receipt-test",
	})
	if err != nil {
		t.Fatalf("migrate.Run with ReceiptDir: %v", err)
	}
	if len(rep.Steps) != 1 || rep.Steps[0].Status != migrate.StatusVerified || !rep.Steps[0].Verified {
		t.Fatalf("expected 1 verified step, got %+v", rep.Steps)
	}

	step := rep.Steps[0]
	expectedPath := filepath.Join(receiptDir, step.ID+".receipt.json")
	rcpt := loadReceiptFromDisk(t, expectedPath)
	if rcpt.HeadCommitSHA != step.CommitSHA || rcpt.HeadTreeSHA != step.VerifiedTreeSHA {
		t.Fatalf("receipt commit/tree (%s, %s) != step (%s, %s)", rcpt.HeadCommitSHA, rcpt.HeadTreeSHA, step.CommitSHA, step.VerifiedTreeSHA)
	}
	if rcpt.LatisVersion != "0.4.0-migrate" || rcpt.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("unexpected receipt metadata: version=%q verdict=%q", rcpt.LatisVersion, rcpt.Verdict)
	}

	// Receipt written by migrate.Run must pass independent replay verification.
	verifyRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: expectedPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt for migrate output: %v", err)
	}
	if !verifyRes.ChangeAccepted || verifyRes.Replay != receipt.ReplayMatched {
		t.Fatalf("expected migrate receipt accepted via replay, got %+v", verifyRes)
	}

	// Verify EventReceiptWritten was emitted with receipt_id, path, verdict, and step_id.
	var sawReceiptEvent bool
	for _, line := range strings.Split(strings.TrimSpace(evBuf.String()), "\n") {
		var ev migrate.Event
		if unmarshalErr := json.Unmarshal([]byte(line), &ev); unmarshalErr != nil {
			t.Fatalf("invalid NDJSON event %q: %v", line, unmarshalErr)
		}
		if ev.Event != migrate.EventReceiptWritten {
			continue
		}
		sawReceiptEvent = true
		payload, ok := ev.Payload.(map[string]any)
		if !ok {
			t.Fatalf("expected map payload on EventReceiptWritten, got %T", ev.Payload)
		}
		if payload["receipt_id"] != rcpt.ReceiptID ||
			payload["path"] != expectedPath ||
			payload["verdict"] != string(model.VerifyVerdictPassed) ||
			payload["step_id"] != step.ID {
			t.Fatalf("unexpected EventReceiptWritten payload: %+v", payload)
		}
	}
	if !sawReceiptEvent {
		t.Fatalf("expected %s event in NDJSON stream:\n%s", migrate.EventReceiptWritten, evBuf.String())
	}

	// Reject unsafe traversal step ID when ReceiptDir is enabled.
	traversalPlanPath := filepath.Join(t.TempDir(), "traversal-plan.json")
	traversalPlan := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "../escape",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "harden/escape-test",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
		}},
	}
	rawPlan, err := json.Marshal(traversalPlan)
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(traversalPlanPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	traversalDir := initGitRepo(t, map[string]string{"nginx.conf": receiptBadNginx})
	_, err = migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   traversalDir,
		Policy:     pol,
		BaseBranch: "main",
		PlanPath:   traversalPlanPath,
		Runner:     runner,
		ReceiptDir: filepath.Join(t.TempDir(), "safe-receipts"),
	})
	if err == nil || !strings.Contains(err.Error(), "unsafe step id") {
		t.Fatalf("expected unsafe step id preflight error, got %v", err)
	}
}

func TestVerifyReceiptMultiFilePlanStepRestoresPerFileFindings(t *testing.T) {
	t.Parallel()

	badPy := "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\nctx.minimum_version = ssl.TLSVersion.TLSv1_2\n"
	goodPy := "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
	badNginxTLS := "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519;\n  }\n}\n"
	goodNginxTLS := "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n  }\n}\n"

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC

	dir := initGitRepo(t, map[string]string{
		"app.py":     badPy,
		"nginx.conf": badNginxTLS,
	})
	baseScan, err := scanner.ScanRepo(t.Context(), dir, pol)
	if err != nil {
		t.Fatalf("ScanRepo base: %v", err)
	}
	var stepFindings []model.Finding
	ruleSet := map[model.RuleID]bool{}
	var rules []model.RuleID
	for _, f := range baseScan.ActiveFindings {
		rel := filepath.ToSlash(f.File)
		if rel != "app.py" && rel != "nginx.conf" {
			continue
		}
		stepFindings = append(stepFindings, f)
		if !ruleSet[f.RuleID] {
			ruleSet[f.RuleID] = true
			rules = append(rules, f.RuleID)
		}
	}
	if len(stepFindings) < 2 || len(rules) < 2 {
		t.Fatalf("expected distinct findings across app.py and nginx.conf, got %+v", stepFindings)
	}

	mustGit(t, dir, "checkout", "-B", "fix-multifile")
	writeRepoFile(t, dir, "app.py", goodPy)
	writeRepoFile(t, dir, "nginx.conf", goodNginxTLS)
	mustGit(t, dir, "add", "app.py", "nginx.conf")
	mustGit(t, dir, "commit", "-m", "upgrade python TLS version and nginx hybrid KEX")
	mustGit(t, dir, "checkout", "main")

	planPath := filepath.Join(t.TempDir(), "multifile-plan.json")
	p := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackPQC,
		Steps: []plan.Step{{
			ID:         "w2-tls-proxy",
			Wave:       2,
			Scope:      plan.ScopeRepoRuntime,
			BaseBranch: "main",
			Branch:     "fix-multifile",
			Files:      []string{"app.py", "nginx.conf"},
			Rules:      rules,
			Findings:   stepFindings,
		}},
	}
	rawPlan, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	rcptPath := filepath.Join(t.TempDir(), "multifile.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		PlanPath:    planPath,
		StepID:      "w2-tls-proxy",
		BaseRef:     "main",
		HeadRef:     "fix-multifile",
		NoExec:      true,
		ReceiptPath: rcptPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep multi-file: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict for multi-file step, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}

	rcpt := loadReceiptFromDisk(t, rcptPath)
	if len(rcpt.StepFindings) < 2 {
		t.Fatalf("expected step_findings persisted in receipt, got %+v", rcpt.StepFindings)
	}

	res, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt multi-file: %v", err)
	}
	if res.Replay != receipt.ReplayMatched || !res.ChangeAccepted {
		t.Fatalf("expected multi-file replay matched and accepted, got %+v", res)
	}
}

func TestMigrateInRepoReceiptDirPreservesReceiptsAcrossSteps(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"svc-a/nginx.conf": receiptBadNginx,
		"svc-b/nginx.conf": receiptBadNginx,
	})
	pol := hardeningPolicy(t, model.PackHardening)
	planPath := filepath.Join(t.TempDir(), "two-step-plan.json")
	twoStepPlan := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{
			{
				ID:         "harden-a",
				Wave:       1,
				Scope:      plan.ScopeRepoHardening,
				Title:      "harden svc-a",
				BaseBranch: "main",
				Branch:     "harden/svc-a",
				Files:      []string{"svc-a/nginx.conf"},
				Rules:      []model.RuleID{policy.RuleHardeningWAF},
			},
			{
				ID:         "harden-b",
				Wave:       1,
				Scope:      plan.ScopeRepoHardening,
				Title:      "harden svc-b",
				BaseBranch: "main",
				Branch:     "harden/svc-b",
				Files:      []string{"svc-b/nginx.conf"},
				Rules:      []model.RuleID{policy.RuleHardeningWAF},
			},
		},
	}
	rawPlan, err := json.Marshal(twoStepPlan)
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	receiptDir := filepath.Join(dir, ".latis", "receipts")
	var evBuf bytes.Buffer
	runner := funcRunner{
		name: "stub-fix-two",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			for _, f := range req.Step.Files {
				if wErr := os.WriteFile(filepath.Join(req.RepoRoot, f), []byte(receiptGoodNginx), 0o600); wErr != nil {
					return migrate.AgentResponse{}, wErr
				}
			}
			return migrate.AgentResponse{Output: "hardened"}, nil
		},
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:     dir,
		Policy:       pol,
		BaseBranch:   "main",
		PlanPath:     planPath,
		Runner:       runner,
		ReceiptDir:   receiptDir,
		LatisVersion: "0.4.0-inrepo",
		EventWriter:  &evBuf,
		RunID:        "inrepo-receipts",
	})
	if err != nil {
		t.Fatalf("migrate.Run in-repo ReceiptDir: %v", err)
	}
	if len(rep.Steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(rep.Steps))
	}
	var receiptEvents int
	for _, line := range strings.Split(strings.TrimSpace(evBuf.String()), "\n") {
		var ev migrate.Event
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Event == migrate.EventReceiptWritten {
			receiptEvents++
		}
	}
	if receiptEvents != 2 {
		t.Fatalf("expected 2 %s events, got %d", migrate.EventReceiptWritten, receiptEvents)
	}

	for _, s := range rep.Steps {
		if s.Status != migrate.StatusVerified || !s.Verified {
			t.Fatalf("expected step %s verified, got %+v", s.ID, s)
		}
		p := filepath.Join(receiptDir, s.ID+".receipt.json")
		if _, statErr := os.Stat(p); statErr != nil {
			t.Fatalf("expected in-repo receipt %s preserved on disk, got %v", p, statErr)
		}
		res, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: p,
			RepoRoot:    dir,
			Replay:      true,
		})
		if vErr != nil {
			t.Fatalf("VerifyReceipt(%s): %v", s.ID, vErr)
		}
		if res.Replay != receipt.ReplayMatched || !res.ChangeAccepted {
			t.Fatalf("expected in-repo receipt %s accepted via replay, got %+v", s.ID, res)
		}
	}
}

func TestVerifyReceiptVerifyCmdsAllowExecAndChallengerSkip(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-cmd", "nginx.conf", receiptGoodNginx, "harden nginx")
	mustGit(t, dir, "checkout", "main")
	pol := hardeningPolicy(t, model.PackHardening)

	planPath := filepath.Join(t.TempDir(), "cmd-plan.json")
	cmdPlan := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-cmd",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix-cmd",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			VerifyCmds: []string{"true"},
		}},
	}
	rawPlan, err := json.Marshal(cmdPlan)
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	rcptPath := filepath.Join(t.TempDir(), "cmd.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		PlanPath:    planPath,
		StepID:      "harden-cmd",
		BaseRef:     "main",
		HeadRef:     "fix-cmd",
		NoExec:      false,
		ReceiptPath: rcptPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep with verify_cmds: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}

	rcpt := loadReceiptFromDisk(t, rcptPath)
	if len(rcpt.VerifyCmds) != 1 || rcpt.VerifyCmds[0] != "true" {
		t.Fatalf("expected verify_cmds persisted in receipt, got %v", rcpt.VerifyCmds)
	}

	// Replaying with AllowExec re-runs custom verify command and accepts.
	execRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt AllowExec: %v", err)
	}
	if execRes.Replay != receipt.ReplayMatched || !execRes.ChangeAccepted {
		t.Fatalf("expected AllowExec replay matched and accepted, got %+v", execRes)
	}

	// Stripping verify_cmds without matching step_digest fails replay.
	stripped := *rcpt
	stripped.VerifyCmds = nil
	if sealErr := receipt.NormalizeAndSeal(&stripped); sealErr != nil {
		t.Fatalf("NormalizeAndSeal stripped: %v", sealErr)
	}
	strippedPath := filepath.Join(t.TempDir(), "stripped-cmds.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(strippedPath, &stripped); writeErr != nil {
		t.Fatal(writeErr)
	}
	stripRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: strippedPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt stripped verify_cmds: %v", err)
	}
	if stripRes.Replay != receipt.ReplayMismatch || stripRes.ChangeAccepted {
		t.Fatalf("expected stripped verify_cmds to mismatch step_digest and reject, got %+v", stripRes)
	}

	// Challenger receipts under AllowExec replay non-challenger checks and report environmental_skipped.
	chalRcptPath := filepath.Join(t.TempDir(), "chal.receipt.json")
	chalRunner := funcRunner{
		name: "stub-challenger",
		fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
			return migrate.AgentResponse{
				Stdout:          `{"verdict":"confirmed","summary":"looks solid","issues":[]}`,
				StdoutSeparated: true,
			}, nil
		},
	}
	chalRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:         dir,
		Policy:           pol,
		PlanPath:         planPath,
		StepID:           "harden-cmd",
		BaseRef:          "main",
		HeadRef:          "fix-cmd",
		NoExec:           false,
		ChallengerRunner: chalRunner,
		ReceiptPath:      chalRcptPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep with challenger: %v", err)
	}
	if chalRep.Verdict != model.VerifyVerdictPassed || chalRep.Challenger == nil {
		t.Fatalf("expected challenger-confirmed passed report, got %+v", chalRep)
	}
	chalRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: chalRcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt challenger without allow_environmental_skip: %v", err)
	}
	if chalRes.Replay != receipt.ReplayEnvironmentalSkipped || chalRes.ChangeAccepted {
		t.Fatalf("expected Replay=environmental_skipped and ChangeAccepted=false for challenger receipt, got %+v", chalRes)
	}
	allowSkipManifest := writeManifestFile(t, t.TempDir(), "allow-skip.json", receipt.RequiredManifest{
		Schema:                 receipt.ManifestSchemaVersion,
		AllowEnvironmentalSkip: true,
	})
	chalAllowedRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:          chalRcptPath,
		RepoRoot:             dir,
		RequiredManifestPath: allowSkipManifest,
		Replay:               true,
		AllowExec:            true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt challenger with allow_environmental_skip: %v", err)
	}
	if chalAllowedRes.Replay != receipt.ReplayEnvironmentalSkipped || !chalAllowedRes.ChangeAccepted {
		t.Fatalf("expected Replay=environmental_skipped and ChangeAccepted=true when manifest permits, got %+v", chalAllowedRes)
	}
}

func TestVerifyReceiptEnforcesBaseManifestAlongsideExplicitManifest(t *testing.T) {
	t.Parallel()

	strictBaseManifest := `{
  "schema": "latis-required-checks/v1",
  "pack": "hardening",
  "required_checks": ["latis-diff", "custom-base-check"],
  "allow_scope_override": false,
  "allow_environmental_skip": false
}
`
	dir := initGitRepo(t, map[string]string{
		"nginx.conf":                  receiptBadNginx,
		".latis/required-checks.json": strictBaseManifest,
	})
	commitFile(t, dir, "fix-waf", "nginx.conf", receiptGoodNginx, "harden nginx")
	mustGit(t, dir, "checkout", "main")
	pol := hardeningPolicy(t, model.PackHardening)

	permissiveExplicit := writeManifestFile(t, t.TempDir(), "permissive.json", receipt.RequiredManifest{
		Schema:                 receipt.ManifestSchemaVersion,
		Pack:                   model.PackHardening,
		RequiredChecks:         []string{"latis-diff"},
		AllowScopeOverride:     true,
		AllowEnvironmentalSkip: true,
	})

	rcptPath := filepath.Join(t.TempDir(), "base-enforced.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:             dir,
		Policy:               pol,
		BaseRef:              "main",
		HeadRef:              "fix-waf",
		Targets:              []string{"nginx.conf"},
		Rules:                []model.RuleID{policy.RuleHardeningWAF},
		NoExec:               true,
		RequiredManifestPath: permissiveExplicit,
		ReceiptPath:          rcptPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict, got %q", rep.Verdict)
	}

	// Permissive explicit manifest must NOT override stricter committed base manifest.
	res, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:          rcptPath,
		RepoRoot:             dir,
		RequiredManifestPath: permissiveExplicit,
		Replay:               true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt explicit vs base: %v", err)
	}
	if res.ScopeCompleteness != receipt.ScopeManifestUnmet || res.ChangeAccepted {
		t.Fatalf("expected base manifest required check enforced (ScopeManifestUnmet, rejected), got %+v", res)
	}

	// Unbound required_manifest_digest matching neither base nor explicit manifest fails ScopeManifestUnmet.
	rcpt := loadReceiptFromDisk(t, rcptPath)
	mismatched := *rcpt
	mismatched.RequiredManifestDigest = "sha256:" + strings.Repeat("a", 64)
	if sealErr := receipt.NormalizeAndSeal(&mismatched); sealErr != nil {
		t.Fatal(sealErr)
	}
	mismatchedPath := filepath.Join(t.TempDir(), "mismatched-digest.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(mismatchedPath, &mismatched); writeErr != nil {
		t.Fatal(writeErr)
	}
	digestRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:          mismatchedPath,
		RepoRoot:             dir,
		RequiredManifestPath: permissiveExplicit,
		Replay:               true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt mismatched manifest digest: %v", err)
	}
	if digestRes.ScopeCompleteness != receipt.ScopeManifestUnmet || digestRes.ChangeAccepted {
		t.Fatalf("expected mismatched required_manifest_digest rejected with ScopeManifestUnmet, got %+v", digestRes)
	}

	// Verify base allow_environmental_skip=false cannot be relaxed by explicit allow_environmental_skip=true.
	envDir := initGitRepo(t, map[string]string{
		"nginx.conf":                  receiptBadNginx,
		".latis/required-checks.json": "{\n  \"schema\": \"latis-required-checks/v1\",\n  \"pack\": \"hardening\",\n  \"allow_environmental_skip\": false\n}\n",
	})
	commitFile(t, envDir, "fix-env", "nginx.conf", receiptGoodNginx, "harden nginx")
	mustGit(t, envDir, "checkout", "main")
	envPlanPath := filepath.Join(t.TempDir(), "env-plan.json")
	rawEnvPlan, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-env",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix-env",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			VerifyCmds: []string{"true"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(envPlanPath, rawEnvPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	envRcptPath := filepath.Join(t.TempDir(), "env.receipt.json")
	if _, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    envDir,
		Policy:      pol,
		PlanPath:    envPlanPath,
		StepID:      "harden-env",
		BaseRef:     "main",
		HeadRef:     "fix-env",
		NoExec:      false,
		ReceiptPath: envRcptPath,
	}); runErr != nil {
		t.Fatalf("RunVerifyStep env: %v", runErr)
	}
	envRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:          envRcptPath,
		RepoRoot:             envDir,
		RequiredManifestPath: permissiveExplicit,
		Replay:               true,
		AllowExec:            false,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt env skip vs base: %v", err)
	}
	if envRes.Replay != receipt.ReplayEnvironmentalSkipped || envRes.ChangeAccepted {
		t.Fatalf("expected base allow_environmental_skip=false to block explicit override, got %+v", envRes)
	}
}

func TestVerifyReceiptFreshnessWarningCoversPreExistingWaivedTargetFindings(t *testing.T) {
	t.Parallel()

	evalTS := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	expiryTS := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	afterExpiryTS := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	pol := hardeningPolicy(t, model.PackHardening)

	// Both findings exist on base so diff-gate stays PASS both before and after waiver expiry.
	// Fixing good/nginx.conf satisfies target-integrity; target-findings relies on the waiver
	// for legacy/nginx.conf at evalTS and flips to failed after expiryTS.
	probeRes := scanner.EvaluateFiles(t.TempDir(), map[string][]byte{
		"good/nginx.conf":   []byte(receiptBadNginx),
		"legacy/nginx.conf": []byte(receiptBadNginx),
	}, pol, nil, evalTS)
	var goodFinding, legacyFinding *model.Finding
	for i := range probeRes.ActiveFindings {
		f := &probeRes.ActiveFindings[i]
		if f.RuleID != policy.RuleHardeningWAF {
			continue
		}
		switch filepath.ToSlash(f.File) {
		case "good/nginx.conf":
			goodFinding = f
		case "legacy/nginx.conf":
			legacyFinding = f
		}
	}
	if goodFinding == nil || legacyFinding == nil {
		t.Fatalf("expected %s findings for good and legacy nginx configs, got %+v", policy.RuleHardeningWAF, probeRes.ActiveFindings)
	}

	ledger := policy.FeedbackLedger{
		Version: "1",
		Entries: []policy.FeedbackEntry{{
			Fingerprint: legacyFinding.Fingerprint,
			RuleID:      legacyFinding.RuleID,
			File:        "legacy/nginx.conf",
			Status:      model.FeedbackUnimportant,
			Reason:      "pre-existing gateway waiver",
			ExpiresAt:   expiryTS.Format(time.RFC3339),
			UpdatedAt:   evalTS.Format(time.RFC3339),
		}},
	}
	ledgerBytes, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	dir := initGitRepo(t, map[string]string{
		"good/nginx.conf":      receiptBadNginx,
		"legacy/nginx.conf":    receiptBadNginx,
		".latis/feedback.json": string(ledgerBytes) + "\n",
	})
	commitFile(t, dir, "fix-good", "good/nginx.conf", receiptGoodNginx, "harden good nginx while legacy stays waived")
	mustGit(t, dir, "checkout", "main")

	planPath := filepath.Join(t.TempDir(), "preexisting-waiver-plan.json")
	rawPlan, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-good-keep-waived-legacy",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix-good",
			Files:      []string{"good/nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			Findings:   []model.Finding{*goodFinding, *legacyFinding},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	rcptPath := filepath.Join(t.TempDir(), "preexisting-waived.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		PlanPath:    planPath,
		StepID:      "harden-good-keep-waived-legacy",
		BaseRef:     "main",
		HeadRef:     "fix-good",
		NoExec:      true,
		ReceiptPath: rcptPath,
		EvalNow:     evalTS,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep pre-existing waiver: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict while pre-existing waiver active, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}

	res, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		Now:         func() time.Time { return afterExpiryTS },
	})
	if err != nil {
		t.Fatalf("VerifyReceipt pre-existing waiver after expiry: %v", err)
	}
	if res.Replay != receipt.ReplayMatched || !res.ChangeAccepted {
		t.Fatalf("expected Replay=matched and ChangeAccepted=true, got %+v", res)
	}
	if !strings.Contains(res.FreshnessWarning, "target-findings") {
		t.Fatalf("expected FreshnessWarning to mention target-findings expiry drift, got %q", res.FreshnessWarning)
	}
}

func TestVerifyReceiptPreservesStepFindingSeverityAndMessageForSSHAuth(t *testing.T) {
	t.Parallel()

	hostKeyMsg := "OpenSSH HostKeyAlgorithms uses classical-only ssh-rsa"
	pubkeyMsg := "OpenSSH PubkeyAcceptedAlgorithms omitted (defaults include classical)"
	dir := initGitRepo(t, map[string]string{
		"nginx.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-ssh-meta", "nginx.conf", receiptGoodNginx, "update target")
	mustGit(t, dir, "checkout", "main")
	pol := hardeningPolicy(t, model.PackHardening)

	planPath := filepath.Join(t.TempDir(), "ssh-meta-plan.json")
	rawPlan, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-meta",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix-ssh-meta",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			Findings: []model.Finding{
				{
					File:     "sshd_config",
					Line:     12,
					RuleID:   policy.RuleSSHAuth,
					Severity: model.SeverityError,
					Message:  hostKeyMsg,
				},
				{
					File:     "sshd_config",
					Line:     1,
					RuleID:   policy.RuleSSHAuth,
					Severity: model.SeverityNote,
					Message:  pubkeyMsg,
				},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	rcptPath := filepath.Join(t.TempDir(), "ssh-meta.receipt.json")
	if _, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		PlanPath:    planPath,
		StepID:      "harden-meta",
		BaseRef:     "main",
		HeadRef:     "fix-ssh-meta",
		NoExec:      true,
		ReceiptPath: rcptPath,
	}); runErr != nil {
		t.Fatalf("RunVerifyStep: %v", runErr)
	}

	rcpt := loadReceiptFromDisk(t, rcptPath)
	var sawHostKey, sawPubkeyNote bool
	for _, f := range rcpt.StepFindings {
		if f.Severity == model.SeverityError && f.Message == hostKeyMsg {
			sawHostKey = true
		}
		if f.Severity == model.SeverityNote && f.Message == pubkeyMsg {
			sawPubkeyNote = true
		}
	}
	if !sawHostKey || !sawPubkeyNote {
		t.Fatalf("expected Severity and Message preserved in receipt StepFindings, got %+v", rcpt.StepFindings)
	}

	// Altering StepFindings.Message without recomputing step_digest fails replay.
	tampered := *rcpt
	tampered.StepFindings = append([]receipt.FindingRef(nil), rcpt.StepFindings...)
	tampered.StepFindings[0].Message = ""
	if sealErr := receipt.NormalizeAndSeal(&tampered); sealErr != nil {
		t.Fatal(sealErr)
	}
	tamperedPath := filepath.Join(t.TempDir(), "ssh-meta-tampered.receipt.json")
	if writeErr := migrate.WriteReceiptAtomic(tamperedPath, &tampered); writeErr != nil {
		t.Fatal(writeErr)
	}
	res, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: tamperedPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt tampered step finding message: %v", err)
	}
	if res.Replay != receipt.ReplayMismatch || res.ChangeAccepted {
		t.Fatalf("expected ReplayMismatch when StepFindings.Message changed without matching step_digest, got %+v", res)
	}

	t.Run("real_host_key_only_sshd_config_replay", func(t *testing.T) {
		t.Parallel()
		if _, lookErr := exec.LookPath("sshd"); lookErr != nil {
			t.Skip("sshd binary not available on host")
		}
		pqcPol, polErr := policy.Default(string(policy.ProfileNSAHybrid2026))
		if polErr != nil {
			t.Fatal(polErr)
		}
		pqcPol.Pack = model.PackPQC
		sshDir := initGitRepo(t, map[string]string{
			"ssh/sshd_config": "HostKeyAlgorithms ssh-rsa\n",
		})
		baseScan, scanErr := scanner.ScanRepo(t.Context(), sshDir, pqcPol)
		if scanErr != nil {
			t.Fatalf("ScanRepo ssh base: %v", scanErr)
		}
		builtPlan := plan.Build(baseScan, "main")
		var authStep *plan.Step
		for i := range builtPlan.Steps {
			if builtPlan.Steps[i].ID == "w3-ssh-auth" {
				authStep = &builtPlan.Steps[i]
				break
			}
		}
		if authStep == nil {
			t.Fatalf("expected w3-ssh-auth step in plan, got %+v", builtPlan.Steps)
		}
		authStep.Branch = "fix-ssh-hostkey"
		commitFile(t, sshDir, "fix-ssh-hostkey", "ssh/sshd_config", "HostKeyAlgorithms ssh-ed25519\n", "upgrade host key algorithm")
		mustGit(t, sshDir, "checkout", "main")

		sshPlanPath := filepath.Join(t.TempDir(), "ssh-auth-plan.json")
		rawSSHPlan, mErr := json.Marshal(plan.Plan{
			BaseBranch: "main",
			Pack:       model.PackPQC,
			Steps:      []plan.Step{*authStep},
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		if wErr := os.WriteFile(sshPlanPath, rawSSHPlan, 0o600); wErr != nil {
			t.Fatal(wErr)
		}

		sshRcptPath := filepath.Join(t.TempDir(), "ssh-hostkey.receipt.json")
		sshRep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot:    sshDir,
			Policy:      pqcPol,
			PlanPath:    sshPlanPath,
			StepID:      "w3-ssh-auth",
			BaseRef:     "main",
			HeadRef:     "fix-ssh-hostkey",
			NoExec:      false,
			ReceiptPath: sshRcptPath,
		})
		if runErr != nil {
			t.Fatalf("RunVerifyStep w3-ssh-auth: %v", runErr)
		}
		sawSSHDCheck := false
		for _, chk := range sshRep.Checks {
			if chk.Name == "latis-verify-sshd" {
				sawSSHDCheck = true
				break
			}
		}
		if !sawSSHDCheck {
			t.Fatalf("w3-ssh-auth must always emit a latis-verify-sshd check, got %+v", sshRep.Checks)
		}
		if sshRep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("expected passed verdict on host-key-only sshd_config fix, got %q (checks=%+v)", sshRep.Verdict, sshRep.Checks)
		}

		sshRes, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: sshRcptPath,
			RepoRoot:    sshDir,
			Replay:      true,
			AllowExec:   true,
		})
		if vErr != nil {
			t.Fatalf("VerifyReceipt w3-ssh-auth: %v", vErr)
		}
		if sshRes.Replay != receipt.ReplayMatched || !sshRes.ChangeAccepted {
			t.Fatalf("expected host-key-only sshd_config replay matched and accepted, got %+v", sshRes)
		}
	})
}

func TestMigrateRejectsTrackedInRepoReceiptDirBeforeRunningSteps(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf":                            receiptBadNginx,
		".latis/receipts/harden-a.receipt.json": "{}\n",
	})
	pol := hardeningPolicy(t, model.PackHardening)
	planPath := filepath.Join(t.TempDir(), "tracked-receipt-plan.json")
	rawPlan, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-a",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "harden/a",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	called := false
	runner := funcRunner{
		name: "should-not-run",
		fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
			called = true
			return migrate.AgentResponse{}, nil
		},
	}

	_, err = migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   dir,
		Policy:     pol,
		BaseBranch: "main",
		PlanPath:   planPath,
		Runner:     runner,
		ReceiptDir: filepath.Join(dir, ".latis", "receipts"),
	})
	if err == nil || !strings.Contains(err.Error(), "tracked in git") {
		t.Fatalf("expected tracked-in-git error before running steps, got %v", err)
	}
	if called {
		t.Fatal("expected runner not to be invoked when receipt destination is tracked in git")
	}
}

func TestVerifyReceiptFreshnessRunsBeforeMutatingVerifyCmds(t *testing.T) {
	t.Parallel()

	evalTS := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	expiryTS := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	afterExpiryTS := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	pol := hardeningPolicy(t, model.PackHardening)

	probeRes := scanner.EvaluateFiles(t.TempDir(), map[string][]byte{
		"good/nginx.conf":   []byte(receiptBadNginx),
		"legacy/nginx.conf": []byte(receiptBadNginx),
	}, pol, nil, evalTS)
	var goodFinding, legacyFinding *model.Finding
	for i := range probeRes.ActiveFindings {
		f := &probeRes.ActiveFindings[i]
		if f.RuleID != policy.RuleHardeningWAF {
			continue
		}
		switch filepath.ToSlash(f.File) {
		case "good/nginx.conf":
			goodFinding = f
		case "legacy/nginx.conf":
			legacyFinding = f
		}
	}
	if goodFinding == nil || legacyFinding == nil {
		t.Fatalf("expected good and legacy findings, got %+v", probeRes.ActiveFindings)
	}

	ledgerBytes, err := json.MarshalIndent(policy.FeedbackLedger{
		Version: "1",
		Entries: []policy.FeedbackEntry{{
			Fingerprint: legacyFinding.Fingerprint,
			RuleID:      legacyFinding.RuleID,
			File:        "legacy/nginx.conf",
			Status:      model.FeedbackUnimportant,
			Reason:      "pre-existing gateway waiver",
			ExpiresAt:   expiryTS.Format(time.RFC3339),
			UpdatedAt:   evalTS.Format(time.RFC3339),
		}},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	dir := initGitRepo(t, map[string]string{
		"good/nginx.conf":      receiptBadNginx,
		"legacy/nginx.conf":    receiptBadNginx,
		".latis/feedback.json": string(ledgerBytes) + "\n",
	})
	commitFile(t, dir, "fix-good-cmd", "good/nginx.conf", receiptGoodNginx, "harden good nginx")
	mustGit(t, dir, "checkout", "main")

	planPath := filepath.Join(t.TempDir(), "dirty-cmd-plan.json")
	rawPlan, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-dirty-cmd",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix-good-cmd",
			Files:      []string{"good/nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			Findings:   []model.Finding{*goodFinding, *legacyFinding},
			VerifyCmds: []string{"sh -c 'echo dirty > untracked-by-cmd.txt'"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	rcptPath := filepath.Join(t.TempDir(), "dirty-cmd.receipt.json")
	if _, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		PlanPath:    planPath,
		StepID:      "harden-dirty-cmd",
		BaseRef:     "main",
		HeadRef:     "fix-good-cmd",
		NoExec:      false,
		ReceiptPath: rcptPath,
		EvalNow:     evalTS,
	}); runErr != nil {
		t.Fatalf("RunVerifyStep dirty cmd: %v", runErr)
	}

	res, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   true,
		Now:         func() time.Time { return afterExpiryTS },
	})
	if err != nil {
		t.Fatalf("VerifyReceipt AllowExec dirty cmd: %v", err)
	}
	if res.Replay != receipt.ReplayMatched || !res.ChangeAccepted {
		t.Fatalf("expected ReplayMatched and ChangeAccepted=true, got %+v", res)
	}
	if !strings.Contains(res.FreshnessWarning, "target-findings") {
		t.Fatalf("expected FreshnessWarning mentioning target-findings even after mutating verify command, got %q", res.FreshnessWarning)
	}
}

func TestVerifyReceiptFreshnessUsesPreExistingCompatFiltering(t *testing.T) {
	t.Parallel()

	evalTS := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	expiryTS := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	afterExpiryTS := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	pol := hardeningPolicy(t, model.PackHardening)

	probeRes := scanner.EvaluateFiles(t.TempDir(), map[string][]byte{
		"legacy/nginx.conf": []byte(receiptBadNginx),
	}, pol, nil, evalTS)
	var waivedFinding *model.Finding
	for i := range probeRes.ActiveFindings {
		if probeRes.ActiveFindings[i].RuleID == policy.RuleHardeningWAF {
			waivedFinding = &probeRes.ActiveFindings[i]
			break
		}
	}
	if waivedFinding == nil {
		t.Fatalf("expected %s finding, got %+v", policy.RuleHardeningWAF, probeRes.ActiveFindings)
	}

	ledgerBytes, err := json.MarshalIndent(policy.FeedbackLedger{
		Version: "1",
		Entries: []policy.FeedbackEntry{{
			Fingerprint: waivedFinding.Fingerprint,
			RuleID:      waivedFinding.RuleID,
			File:        "legacy/nginx.conf",
			Status:      model.FeedbackUnimportant,
			Reason:      "temporary waiver behind pre-existing compat mismatch",
			ExpiresAt:   expiryTS.Format(time.RFC3339),
			UpdatedAt:   evalTS.Format(time.RFC3339),
		}},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

	// Pre-existing Go builder compat mismatch on base forces raw DiffResult.Decision=FAIL
	// at both timestamps, while real latis-diff filters preExistingCompat for hardening-only steps.
	dir := initGitRepo(t, map[string]string{
		"go.mod":               "module example.com/demo\n\ngo 1.24\n",
		"Dockerfile":           "FROM golang:1.21\n",
		"good/nginx.conf":      receiptBadNginx,
		".latis/feedback.json": string(ledgerBytes) + "\n",
	})
	mustGit(t, dir, "checkout", "-B", "compat-waiver")
	writeRepoFile(t, dir, "good/nginx.conf", receiptGoodNginx)
	writeRepoFile(t, dir, "Dockerfile", "FROM golang:1.21\nRUN echo ok\n")
	writeRepoFile(t, dir, "legacy/nginx.conf", receiptBadNginx)
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "fix good nginx, touch compat dockerfile, add waived legacy nginx")
	mustGit(t, dir, "checkout", "main")

	goodProbe := scanner.EvaluateFiles(t.TempDir(), map[string][]byte{
		"good/nginx.conf": []byte(receiptBadNginx),
	}, pol, nil, evalTS)
	var goodFinding *model.Finding
	for i := range goodProbe.ActiveFindings {
		if goodProbe.ActiveFindings[i].RuleID == policy.RuleHardeningWAF {
			goodFinding = &goodProbe.ActiveFindings[i]
			break
		}
	}
	if goodFinding == nil {
		t.Fatalf("expected %s finding for good/nginx.conf, got %+v", policy.RuleHardeningWAF, goodProbe.ActiveFindings)
	}

	planPath := filepath.Join(t.TempDir(), "compat-waiver-plan.json")
	rawPlan, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-compat-waiver",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "compat-waiver",
			Files:      []string{"good/nginx.conf", "Dockerfile", "legacy/nginx.conf"},
			Rules:      nil,
			Findings:   []model.Finding{*goodFinding},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	rcptPath := filepath.Join(t.TempDir(), "compat-waiver.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		PlanPath:    planPath,
		StepID:      "harden-compat-waiver",
		BaseRef:     "main",
		HeadRef:     "compat-waiver",
		NoExec:      true,
		ReceiptPath: rcptPath,
		EvalNow:     evalTS,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep compat waiver: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict at evalTS, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}

	res, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		Now:         func() time.Time { return afterExpiryTS },
	})
	if err != nil {
		t.Fatalf("VerifyReceipt compat waiver after expiry: %v", err)
	}
	if res.Replay != receipt.ReplayMatched || !res.ChangeAccepted {
		t.Fatalf("expected ReplayMatched and ChangeAccepted=true, got %+v", res)
	}
	if !strings.Contains(res.FreshnessWarning, "diff-gate") {
		t.Fatalf("expected FreshnessWarning mentioning diff-gate expiry drift despite pre-existing compat issue, got %q", res.FreshnessWarning)
	}
}

func TestMigrateReceiptWriteFailureRestoresPriorStepBranch(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)
	planPath := filepath.Join(t.TempDir(), "restore-plan.json")
	rawPlan, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-restore",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "harden/restore-check",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(planPath, rawPlan, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	// Point ReceiptDir at an existing regular file so WriteReceiptAtomic fails after commit verification.
	fileAsDir := filepath.Join(t.TempDir(), "not-a-dir")
	if writeErr := os.WriteFile(fileAsDir, []byte("blocker"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	runner := funcRunner{
		name: "stub-fix-nginx",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			if wErr := os.WriteFile(filepath.Join(req.RepoRoot, "nginx.conf"), []byte(receiptGoodNginx), 0o600); wErr != nil {
				return migrate.AgentResponse{}, wErr
			}
			return migrate.AgentResponse{Output: "hardened"}, nil
		},
	}

	runFailing := func(t *testing.T, dir string, resume bool) {
		t.Helper()
		rep, runErr := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   dir,
			Policy:     pol,
			BaseBranch: "main",
			PlanPath:   planPath,
			Runner:     runner,
			Resume:     resume,
			ReceiptDir: fileAsDir,
		})
		if runErr != nil {
			t.Fatalf("migrate.Run receipt write failure: %v", runErr)
		}
		if len(rep.Steps) != 1 || rep.Steps[0].Status != migrate.StatusFailed || rep.Steps[0].CommitSHA != "" || rep.Steps[0].VerifiedTreeSHA != "" {
			t.Fatalf("expected failed step with cleared CommitSHA/VerifiedTreeSHA, got %+v", rep.Steps)
		}
		last := rep.Steps[0].Attempts[len(rep.Steps[0].Attempts)-1]
		if !hasFailedCheck(last.Checks, "receipt-write") {
			t.Fatalf("expected receipt-write failure, got %+v", last.Checks)
		}
	}

	t.Run("new_branch_is_removed", func(t *testing.T) {
		t.Parallel()
		dir := initGitRepo(t, map[string]string{"nginx.conf": receiptBadNginx})
		runFailing(t, dir, false)
		if branches := mustGit(t, dir, "branch", "--list", "harden/restore-check"); branches != "" {
			t.Fatalf("expected branch harden/restore-check removed after receipt write failure, got %q", branches)
		}
	})

	for name, tc := range map[string]struct {
		content string
		resume  bool
	}{
		"existing_branch_tip_is_restored":     {content: "# prior user work\n" + receiptBadNginx},
		"resumed_branch_tip_is_left_in_place": {content: receiptGoodNginx, resume: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := initGitRepo(t, map[string]string{"nginx.conf": receiptBadNginx})
			commitFile(t, dir, "harden/restore-check", "nginx.conf", tc.content, "prior work")
			priorSHA := mustGit(t, dir, "rev-parse", "HEAD")
			mustGit(t, dir, "checkout", "main")
			runFailing(t, dir, tc.resume)
			if got := mustGit(t, dir, "rev-parse", "refs/heads/harden/restore-check"); got != priorSHA {
				t.Fatalf("branch tip = %s after receipt write failure, want prior commit %s", got, priorSHA)
			}
		})
	}
}

func TestVerifyReceiptMissingFileReturnsCleanError(t *testing.T) {
	t.Parallel()
	missingPath := filepath.Join(t.TempDir(), "does-not-exist.receipt.json")
	_, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: missingPath,
	})
	if err == nil {
		t.Fatal("expected error for missing receipt file")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected errors.Is(err, os.ErrNotExist), got %v", err)
	}
	want := "read receipt " + missingPath + ": file does not exist"
	if err.Error() != want {
		t.Fatalf("missing receipt error = %q, want %q", err.Error(), want)
	}
}

func TestVerifyReceiptContinuityMetadataCurrentHeadAndSkippedChecks(t *testing.T) {
	t.Parallel()
	dir := initGitRepo(t, map[string]string{
		"nginx.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-waf", "nginx.conf", receiptGoodNginx, "harden nginx")
	// Leave primary checkout on main (distinct from accepted commit fix-waf).
	mustGit(t, dir, "checkout", "main")
	mainSHA := strings.TrimSpace(mustGit(t, dir, "rev-parse", "main"))
	fixSHA := strings.TrimSpace(mustGit(t, dir, "rev-parse", "fix-waf"))

	pol := hardeningPolicy(t, model.PackHardening)
	planPath := filepath.Join(t.TempDir(), "env-plan.json")
	rawPlan, err := json.Marshal(plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "harden-nginx-env",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix-waf",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			VerifyCmds: []string{"true"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if wErr := os.WriteFile(planPath, rawPlan, 0o600); wErr != nil {
		t.Fatal(wErr)
	}

	rcptPath := filepath.Join(t.TempDir(), "env.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		PlanPath:    planPath,
		StepID:      "harden-nginx-env",
		BaseRef:     "main",
		HeadRef:     "fix-waf",
		NoExec:      false,
		ReceiptPath: rcptPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep: %v", err)
	}
	if rep.Verdict != model.VerifyVerdictPassed || rep.ReceiptPath != rcptPath {
		t.Fatalf("expected passed verdict and populated ReceiptPath, got verdict=%q path=%q", rep.Verdict, rep.ReceiptPath)
	}

	// Replay without --allow-exec reports environmental_skipped, names SkippedChecks, and labels different CurrentHeadSHA.
	envSkipRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
		AllowExec:   false,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt without allow-exec: %v", err)
	}
	if envSkipRes.Replay != receipt.ReplayEnvironmentalSkipped ||
		envSkipRes.ChangeAccepted ||
		envSkipRes.StepID != "harden-nginx-env" ||
		envSkipRes.Policy != string(policy.ProfileNSAHybrid2026) ||
		envSkipRes.Pack != model.PackHardening ||
		envSkipRes.BaseSHA != mainSHA ||
		envSkipRes.HeadCommitSHA != fixSHA ||
		envSkipRes.CurrentHeadSHA != mainSHA ||
		!slices.Contains(envSkipRes.SkippedChecks, "build-test") {
		t.Fatalf("unexpected environmental_skipped continuity result: %+v", envSkipRes)
	}
	skipText := receipt.RenderVerifyText(envSkipRes)
	for _, want := range []string{
		"Step:               harden-nginx-env",
		"Policy / Pack:      nsa-hybrid-2026 / hardening",
		"Current HEAD SHA:   " + mainSHA + " (differs from receipt commit " + fixSHA[:12],
		"Skipped checks:     build-test",
		"Next:               re-run with --allow-exec in an authorized environment to replay skipped environmental check(s): build-test",
	} {
		if !strings.Contains(skipText, want) {
			t.Errorf("RenderVerifyText missing %q:\n%s", want, skipText)
		}
	}
}

func TestVerifyStepScopeOverrideFiltersTargetFindingsAndBlocksPartialAcceptance(t *testing.T) {
	t.Parallel()
	dir := initGitRepo(t, map[string]string{
		"edge/a.conf": receiptBadNginx,
		"edge/b.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-a-only", "edge/a.conf", receiptGoodNginx, "harden edge/a.conf only")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	scanRes, err := scanner.ScanRepo(t.Context(), dir, pol)
	if err != nil {
		t.Fatalf("ScanRepo: %v", err)
	}
	builtPlan := plan.Build(scanRes, "main")
	if len(builtPlan.Steps) == 0 || len(builtPlan.Steps[0].Findings) < 2 {
		t.Fatalf("expected plan step with findings on both a.conf and b.conf, got %+v", builtPlan.Steps)
	}
	stepID := builtPlan.Steps[0].ID
	planPath := filepath.Join(t.TempDir(), "real-plan.json")
	rawPlan, err := json.Marshal(builtPlan)
	if err != nil {
		t.Fatal(err)
	}
	if wErr := os.WriteFile(planPath, rawPlan, 0o600); wErr != nil {
		t.Fatal(wErr)
	}

	rcptPath := filepath.Join(t.TempDir(), "partial.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		PlanPath:    planPath,
		StepID:      stepID,
		BaseRef:     "main",
		HeadRef:     "fix-a-only",
		Targets:     []string{"edge/a.conf"},
		NoExec:      true,
		ReceiptPath: rcptPath,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep partial override: %v", err)
	}
	if !rep.ScopeOverridden || rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected ScopeOverridden=true and Verdict=passed when target-findings filtered to effective_targets, got overridden=%t verdict=%q checks=%+v",
			rep.ScopeOverridden, rep.Verdict, rep.Checks)
	}
	if len(rep.StepFindings) != 1 || rep.StepFindings[0].File != "edge/a.conf" {
		t.Fatalf("expected filtered StepFindings for edge/a.conf only, got %+v", rep.StepFindings)
	}

	// Receipt verification still blocks partial acceptance unless allow_scope_override=true.
	blockedRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt partial override: %v", err)
	}
	if blockedRes.Replay != receipt.ReplayMatched || blockedRes.ScopeCompleteness != receipt.ScopeNarrowed || blockedRes.ChangeAccepted {
		t.Fatalf("expected matched replay + ScopeNarrowed + rejected partial acceptance, got %+v", blockedRes)
	}

	allowManifest := writeManifestFile(t, t.TempDir(), "allow.json", receipt.RequiredManifest{
		Schema:             receipt.ManifestSchemaVersion,
		AllowScopeOverride: true,
	})
	allowedRes, err := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath:          rcptPath,
		RepoRoot:             dir,
		RequiredManifestPath: allowManifest,
		Replay:               true,
	})
	if err != nil {
		t.Fatalf("VerifyReceipt with allow_scope_override: %v", err)
	}
	if allowedRes.ScopeCompleteness != receipt.ScopeComplete || !allowedRes.ChangeAccepted {
		t.Fatalf("expected ScopeComplete and accepted with allow_scope_override=true, got %+v", allowedRes)
	}
}

func TestVerifyReceiptRetriesTransientWorktreeCommonDirError(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found in PATH")
	}

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-waf", "nginx.conf", receiptGoodNginx, "harden nginx")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	rcptPath := filepath.Join(t.TempDir(), "retry.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "fix-waf",
		Targets:     []string{"nginx.conf"},
		Rules:       []model.RuleID{policy.RuleHardeningWAF},
		NoExec:      true,
		ReceiptPath: rcptPath,
	})
	if err != nil || rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("RunVerifyStep: err=%v verdict=%q", err, rep.Verdict)
	}

	binDir := t.TempDir()
	countFile := filepath.Join(binDir, "worktree-add-count")
	modeFile := filepath.Join(binDir, "fail-mode")
	wtDirFile := filepath.Join(binDir, "worktree-add-dirs")
	shimPath := filepath.Join(binDir, "git")
	shimScript := "#!/bin/sh\n" +
		"is_wt_add=0\n" +
		"prev=\"\"\n" +
		"wt_dir=\"\"\n" +
		"capture_wt_dir=0\n" +
		"for arg in \"$@\"; do\n" +
		"  if [ \"$capture_wt_dir\" -eq 1 ]; then wt_dir=\"$arg\"; capture_wt_dir=0; fi\n" +
		"  if [ \"$prev\" = \"worktree\" ] && [ \"$arg\" = \"add\" ]; then is_wt_add=1; fi\n" +
		"  if [ \"$is_wt_add\" -eq 1 ] && [ \"$arg\" = \"--detach\" ]; then capture_wt_dir=1; fi\n" +
		"  prev=\"$arg\"\n" +
		"done\n" +
		"if [ \"$is_wt_add\" -eq 1 ]; then\n" +
		"  printf '%s\\n' \"$wt_dir\" >> \"" + wtDirFile + "\"\n" +
		"  n=0\n" +
		"  if [ -f \"" + countFile + "\" ]; then n=$(cat \"" + countFile + "\"); fi\n" +
		"  n=$((n + 1))\n" +
		"  printf '%s' \"$n\" > \"" + countFile + "\"\n" +
		"  mode=$(cat \"" + modeFile + "\")\n" +
		"  if [ \"$n\" -eq 1 ] && [ \"$mode\" = \"transient\" ]; then\n" +
		"    echo \"fatal: failed to read '/repo/.git/worktrees/other/commondir': No such file or directory\" >&2\n" +
		"    exit 128\n" +
		"  fi\n" +
		"  if [ \"$n\" -eq 1 ] && [ \"$mode\" = \"undefined_err\" ]; then\n" +
		"    echo \"failed to read .git/worktrees/x/commondir: Undefined error: 0\" >&2\n" +
		"    exit 128\n" +
		"  fi\n" +
		"  if [ \"$n\" -eq 1 ] && [ \"$mode\" = \"mkdir_race\" ]; then\n" +
		"    echo \"fatal: could not create directory of '.git/worktrees/checkout': No such file or directory\" >&2\n" +
		"    exit 128\n" +
		"  fi\n" +
		"  if [ \"$mode\" = \"permanent\" ]; then\n" +
		"    echo \"fatal: invalid reference: nonexistent\" >&2\n" +
		"    exit 128\n" +
		"  fi\n" +
		"fi\n" +
		"exec \"" + realGit + "\" \"$@\"\n"
	if wErr := os.WriteFile(shimPath, []byte(shimScript), 0o700); wErr != nil {
		t.Fatal(wErr)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	// Transient commondir and .git/worktrees mkdir races retry once and succeed,
	// passing a unique parent-derived leaf name instead of fixed "checkout".
	for _, tc := range []struct {
		name string
		mode string
	}{
		{"commondir_missing", "transient"},
		{"commondir_undefined_err", "undefined_err"},
		{"worktrees_mkdir_race", "mkdir_race"},
	} {
		if rmErr := os.Remove(countFile); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			t.Fatal(rmErr)
		}
		if rmErr := os.Remove(wtDirFile); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			t.Fatal(rmErr)
		}
		if wErr := os.WriteFile(modeFile, []byte(tc.mode), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		res, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
			ReceiptPath: rcptPath,
			RepoRoot:    dir,
			Replay:      true,
		})
		if vErr != nil {
			t.Fatalf("%s: VerifyReceipt expected transient worktree add retry to succeed, got err: %v", tc.name, vErr)
		}
		if res.Replay != receipt.ReplayMatched || !res.ChangeAccepted {
			t.Fatalf("%s: expected ReplayMatched and ChangeAccepted after transient retry, got %+v", tc.name, res)
		}
		countBytes, rErr := os.ReadFile(countFile)
		if rErr != nil {
			t.Fatalf("%s: read worktree add counter: %v", tc.name, rErr)
		}
		if strings.TrimSpace(string(countBytes)) != "2" {
			t.Fatalf("%s: expected exactly 2 worktree add attempts (1 failure + 1 retry), got %q", tc.name, strings.TrimSpace(string(countBytes)))
		}
		dirBytes, dErr := os.ReadFile(wtDirFile)
		if dErr != nil {
			t.Fatalf("%s: read recorded worktree dirs: %v", tc.name, dErr)
		}
		recorded := strings.Split(strings.TrimSpace(string(dirBytes)), "\n")
		if len(recorded) != 2 {
			t.Fatalf("%s: expected 2 recorded worktree paths, got %v", tc.name, recorded)
		}
		for _, wtDir := range recorded {
			leaf := filepath.Base(wtDir)
			parentBase := filepath.Base(filepath.Dir(wtDir))
			if leaf == "checkout" || leaf != parentBase || !strings.HasPrefix(leaf, "latis-receipt-replay-") {
				t.Fatalf("%s: expected wtDir leaf to match unique parent temp basename, got %q (leaf=%q, parent=%q)", tc.name, wtDir, leaf, parentBase)
			}
		}
	}

	// Non-transient worktree add error is NOT retried.
	if wErr := os.Remove(countFile); wErr != nil {
		t.Fatal(wErr)
	}
	if wErr := os.WriteFile(modeFile, []byte("permanent"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	if _, permErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
		ReceiptPath: rcptPath,
		RepoRoot:    dir,
		Replay:      true,
	}); permErr == nil {
		t.Fatal("expected error for permanent worktree add failure")
	}
	permCount, rErr := os.ReadFile(countFile)
	if rErr != nil {
		t.Fatalf("read permanent failure counter: %v", rErr)
	}
	if strings.TrimSpace(string(permCount)) != "1" {
		t.Fatalf("expected non-transient worktree error not to retry (1 attempt), got %q", strings.TrimSpace(string(permCount)))
	}
}

func TestVerifyReceiptConcurrentReplayNoWorktreeCollision(t *testing.T) {
	t.Parallel()

	dir := initGitRepo(t, map[string]string{
		"nginx.conf": receiptBadNginx,
	})
	commitFile(t, dir, "fix-waf", "nginx.conf", receiptGoodNginx, "harden nginx")
	mustGit(t, dir, "checkout", "main")

	pol := hardeningPolicy(t, model.PackHardening)
	rcptPath := filepath.Join(t.TempDir(), "concurrent.receipt.json")
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:    dir,
		Policy:      pol,
		BaseRef:     "main",
		HeadRef:     "fix-waf",
		Targets:     []string{"nginx.conf"},
		Rules:       []model.RuleID{policy.RuleHardeningWAF},
		NoExec:      true,
		ReceiptPath: rcptPath,
	})
	if err != nil || rep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("RunVerifyStep: err=%v verdict=%q", err, rep.Verdict)
	}

	const workers = 6
	start := make(chan struct{})
	type workerResult struct {
		idx int
		res *receipt.VerifyResult
		err error
	}
	results := make(chan workerResult, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, vErr := migrate.VerifyReceipt(t.Context(), migrate.ReceiptVerifyOptions{
				ReceiptPath: rcptPath,
				RepoRoot:    dir,
				Replay:      true,
			})
			results <- workerResult{idx: idx, res: res, err: vErr}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	for r := range results {
		if r.err != nil {
			t.Errorf("worker %d VerifyReceipt replay failed: %v", r.idx, r.err)
			continue
		}
		if r.res == nil ||
			r.res.Integrity != receipt.IntegrityValid ||
			r.res.GitBinding != receipt.GitBindingValid ||
			r.res.Replay != receipt.ReplayMatched ||
			!r.res.ChangeAccepted {
			t.Errorf("worker %d unexpected replay result: %+v", r.idx, r.res)
		}
	}

	if _, statErr := os.Stat(filepath.Join(dir, ".git", "worktrees", "checkout")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unexpected shared .git/worktrees/checkout entry: statErr=%v", statErr)
	}
	wtOut, wtErr := exec.CommandContext(t.Context(), "git", "-C", dir, "worktree", "list", "--porcelain").CombinedOutput()
	if wtErr != nil {
		t.Fatalf("git worktree list: %v (%s)", wtErr, string(wtOut))
	}
	if strings.Contains(string(wtOut), "latis-receipt-replay-") {
		t.Fatalf("lingering replay worktrees after concurrent verification:\n%s", string(wtOut))
	}
}
