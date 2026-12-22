package policy_test

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

type refFileState struct {
	sha256              string
	policyName          string
	clean               bool
	findingCount        int
	assetCount          int
	hasCrossFileSignals bool
}

type refFindingState struct {
	ruleID         model.RuleID
	file           string
	status         model.AuditStatus
	evidenceSource model.EvidenceSource
	reason         string
	commitSHA      string
}

func TestModelAuditStateLedgerStateMachine(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(42, 99))
	repoDir := t.TempDir()
	ledger := policy.NewAuditStateLedger()

	filePool := []string{
		"pkg/alpha.go",
		"pkg/beta.go",
		"app/util.py",
		"nginx/edge.conf",
		"infra/alb.tf",
		"deploy/Dockerfile",
		"etc/ssh/sshd_config",
		"certs/leaf.pem",
	}
	fpPool := make([]model.Fingerprint, 10)
	for i := range fpPool {
		fpPool[i] = policy.Fingerprint(policy.RuleTLSKEX, filePool[i%len(filePool)], fmt.Sprintf("finding-%d", i))
	}
	policyPool := []string{
		string(policy.ProfileNSAHybrid2026),
		string(policy.ProfileQuantumLeap2027),
		string(policy.ProfileCNSA20),
	}
	statusPool := []model.AuditStatus{
		model.AuditConfirmed,
		model.AuditNeedsValidation,
		model.AuditRejected,
	}
	sourcePool := []model.EvidenceSource{
		model.EvidenceStatic,
		model.EvidenceWire,
		model.EvidenceRuntime,
		model.EvidenceChallenger,
		model.EvidenceHuman,
	}
	rulePool := []model.RuleID{
		policy.RuleTLSVersion,
		policy.RuleTLSKEX,
		policy.RuleAsymWeak,
		policy.RuleSSHAuth,
		policy.RuleIaCWeak,
	}

	refFiles := map[string]refFileState{}
	refFindings := map[model.Fingerprint]refFindingState{}
	baseTime := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

	checkCanSkip := func(step int) {
		t.Helper()
		for _, rel := range filePool {
			rf, exists := refFiles[rel]
			// Test both matching and mismatched SHA/policy combinations.
			otherSHA := policy.ContentSHA256([]byte("different-content"))
			otherPol := policyPool[0]
			if exists && rf.policyName == otherPol {
				otherPol = policyPool[1]
			}

			type query struct {
				sha string
				pol string
			}
			queries := []query{
				{sha: otherSHA, pol: otherPol},
			}
			if exists {
				queries = append(queries,
					query{sha: rf.sha256, pol: rf.policyName},
					query{sha: strings.ToUpper(rf.sha256), pol: rf.policyName},
					query{sha: otherSHA, pol: rf.policyName},
					query{sha: rf.sha256, pol: otherPol},
				)
			}
			for _, q := range queries {
				want := exists &&
					rf.clean &&
					rf.findingCount == 0 &&
					rf.assetCount == 0 &&
					!rf.hasCrossFileSignals &&
					rf.policyName == q.pol &&
					strings.EqualFold(rf.sha256, q.sha)
				got := ledger.CanSkipCleanFile(rel, q.sha, q.pol)
				if got != want {
					t.Fatalf("step %d: CanSkipCleanFile(%q, sha, %q) = %v, want %v (ref=%+v)",
						step, rel, q.pol, got, want, rf)
				}
			}
		}
		if ledger.CanSkipCleanFile("untracked/file.go", policy.ContentSHA256([]byte("x")), policyPool[0]) {
			t.Fatalf("step %d: untracked file must never be skippable", step)
		}
	}

	checkFindingsMatchModel := func(step int) {
		t.Helper()
		if len(ledger.Findings) != len(refFindings) {
			t.Fatalf("step %d: ledger findings len=%d, ref len=%d", step, len(ledger.Findings), len(refFindings))
		}
		for fp, want := range refFindings {
			got, ok := ledger.LookupFinding(fp)
			if !ok {
				t.Fatalf("step %d: missing finding %s in ledger", step, fp)
			}
			if got.Status != want.status || got.EvidenceSource != want.evidenceSource ||
				got.RuleID != want.ruleID || got.File != want.file ||
				got.Reason != want.reason || got.CommitSHA != want.commitSHA {
				t.Fatalf("step %d: finding %s mismatch:\n got: %+v\nwant: %+v", step, fp, got, want)
			}
		}
	}

	for step := range 300 {
		now := baseTime.Add(time.Duration(step) * time.Second)
		commitSHA := fmt.Sprintf("commit-%04d", step)
		op := rng.IntN(6)

		switch op {
		case 0: // RecordFile
			rel := filePool[rng.IntN(len(filePool))]
			polName := policyPool[rng.IntN(len(policyPool))]
			sha := policy.ContentSHA256([]byte(fmt.Sprintf("%s-v%d", rel, rng.IntN(4))))
			clean := rng.IntN(2) == 0
			findingCount := 0
			if !clean {
				findingCount = rng.IntN(4) // 0..3
			}
			assetCount := rng.IntN(3) // 0..2
			crossFile := rng.IntN(2) == 0

			rec := policy.AuditedFileRecord{
				File:                rel,
				ContentSHA256:       sha,
				Policy:              polName,
				Clean:               clean,
				FindingCount:        findingCount,
				AssetCount:          assetCount,
				HasCrossFileSignals: crossFile,
				AuditedAt:           now.Format(time.RFC3339),
			}
			if err := ledger.RecordFile(rec); err != nil {
				t.Fatalf("step %d: RecordFile(%+v): %v", step, rec, err)
			}
			refFiles[rel] = refFileState{
				sha256:              sha,
				policyName:          polName,
				clean:               clean,
				findingCount:        findingCount,
				assetCount:          assetCount,
				hasCrossFileSignals: crossFile,
			}

		case 1: // UpsertFinding
			fp := fpPool[rng.IntN(len(fpPool))]
			status := statusPool[rng.IntN(len(statusPool))]
			source := sourcePool[rng.IntN(len(sourcePool))]
			ruleID := rulePool[rng.IntN(len(rulePool))]
			file := filePool[rng.IntN(len(filePool))]
			reason := fmt.Sprintf("upsert-%d", step)
			csha := commitSHA
			if rng.IntN(3) == 0 {
				ruleID = ""
			}
			if rng.IntN(3) == 0 {
				file = ""
			}
			if rng.IntN(3) == 0 {
				csha = ""
			}

			rec := policy.AuditFindingRecord{
				Fingerprint:    fp,
				RuleID:         ruleID,
				File:           file,
				Status:         status,
				EvidenceSource: source,
				Reason:         reason,
				CommitSHA:      csha,
				UpdatedAt:      now.Format(time.RFC3339),
			}
			if err := ledger.UpsertFinding(rec); err != nil {
				t.Fatalf("step %d: UpsertFinding(%+v): %v", step, rec, err)
			}

			next := refFindingState{
				ruleID:         ruleID,
				file:           file,
				status:         status,
				evidenceSource: source,
				reason:         reason,
				commitSHA:      csha,
			}
			if prev, ok := refFindings[fp]; ok {
				if next.ruleID == "" {
					next.ruleID = prev.ruleID
				}
				if next.file == "" {
					next.file = prev.file
				}
				if next.commitSHA == "" {
					next.commitSHA = prev.commitSHA
				}
			}
			refFindings[fp] = next

		case 2: // RecordFindings(static)
			batchSize := 1 + rng.IntN(3)
			batch := make([]model.Finding, 0, batchSize)
			preStates := make(map[model.Fingerprint]policy.AuditFindingRecord, batchSize)
			for range batchSize {
				fp := fpPool[rng.IntN(len(fpPool))]
				if prev, ok := ledger.LookupFinding(fp); ok {
					preStates[fp] = prev
				}
				batch = append(batch, model.Finding{
					Fingerprint: fp,
					RuleID:      rulePool[rng.IntN(len(rulePool))],
					File:        filePool[rng.IntN(len(filePool))],
				})
			}
			polName := policyPool[rng.IntN(len(policyPool))]
			ledger.RecordFindings(batch, polName, commitSHA, now)

			for _, f := range batch {
				if prev, ok := refFindings[f.Fingerprint]; ok {
					// Static rescan never downgrades non-static provenance or non-needs_validation status.
					if prev.evidenceSource != model.EvidenceStatic || prev.status != model.AuditNeedsValidation {
						continue
					}
					refFindings[f.Fingerprint] = refFindingState{
						ruleID:         f.RuleID,
						file:           f.File,
						status:         model.AuditNeedsValidation,
						evidenceSource: model.EvidenceStatic,
						reason:         prev.reason,
						commitSHA:      commitSHA,
					}
				} else {
					refFindings[f.Fingerprint] = refFindingState{
						ruleID:         f.RuleID,
						file:           f.File,
						status:         model.AuditNeedsValidation,
						evidenceSource: model.EvidenceStatic,
						commitSHA:      commitSHA,
					}
				}
			}
			// Explicitly assert trust-lattice invariants against preStates.
			for fp, pre := range preStates {
				post, _ := ledger.LookupFinding(fp)
				if pre.Status == model.AuditRejected && (pre.EvidenceSource == model.EvidenceHuman || pre.EvidenceSource == model.EvidenceChallenger) {
					if post.Status != pre.Status || post.EvidenceSource != pre.EvidenceSource {
						t.Fatalf("step %d: static RecordFindings overwrote %s/%s on %s with %s/%s",
							step, pre.Status, pre.EvidenceSource, fp, post.Status, post.EvidenceSource)
					}
				}
				if pre.Status == model.AuditConfirmed && post.Status != model.AuditConfirmed {
					t.Fatalf("step %d: static RecordFindings downgraded confirmed finding %s to %s", step, fp, post.Status)
				}
			}

		case 3: // RecordFindings(wire confirmed)
			batchSize := 1 + rng.IntN(3)
			batch := make([]model.Finding, 0, batchSize)
			preStates := make(map[model.Fingerprint]policy.AuditFindingRecord, batchSize)
			for range batchSize {
				fp := fpPool[rng.IntN(len(fpPool))]
				if prev, ok := ledger.LookupFinding(fp); ok {
					preStates[fp] = prev
				}
				batch = append(batch, model.Finding{
					Fingerprint:    fp,
					RuleID:         policy.RuleTLSKEX,
					File:           "tls://edge.example.com:443",
					AuditStatus:    model.AuditConfirmed,
					EvidenceSource: model.EvidenceWire,
				})
			}
			polName := policyPool[rng.IntN(len(policyPool))]
			ledger.RecordFindings(batch, polName, commitSHA, now)

			for _, f := range batch {
				if prev, ok := refFindings[f.Fingerprint]; ok {
					if prev.status == model.AuditRejected &&
						(prev.evidenceSource == model.EvidenceHuman || prev.evidenceSource == model.EvidenceChallenger) {
						continue
					}
					refFindings[f.Fingerprint] = refFindingState{
						ruleID:         f.RuleID,
						file:           f.File,
						status:         model.AuditConfirmed,
						evidenceSource: model.EvidenceWire,
						reason:         prev.reason,
						commitSHA:      commitSHA,
					}
				} else {
					refFindings[f.Fingerprint] = refFindingState{
						ruleID:         f.RuleID,
						file:           f.File,
						status:         model.AuditConfirmed,
						evidenceSource: model.EvidenceWire,
						commitSHA:      commitSHA,
					}
				}
			}
			for fp, pre := range preStates {
				post, _ := ledger.LookupFinding(fp)
				if pre.Status == model.AuditRejected && (pre.EvidenceSource == model.EvidenceHuman || pre.EvidenceSource == model.EvidenceChallenger) {
					if post.Status != pre.Status || post.EvidenceSource != pre.EvidenceSource {
						t.Fatalf("step %d: wire confirmed RecordFindings overwrote %s/%s on %s with %s/%s",
							step, pre.Status, pre.EvidenceSource, fp, post.Status, post.EvidenceSource)
					}
				}
			}

		case 4: // RecordFindings(wire unreachable needs_validation)
			batchSize := 1 + rng.IntN(3)
			batch := make([]model.Finding, 0, batchSize)
			preStates := make(map[model.Fingerprint]policy.AuditFindingRecord, batchSize)
			for range batchSize {
				fp := fpPool[rng.IntN(len(fpPool))]
				if prev, ok := ledger.LookupFinding(fp); ok {
					preStates[fp] = prev
				}
				batch = append(batch, model.Finding{
					Fingerprint:    fp,
					RuleID:         policy.RuleTLSKEX,
					File:           "tls://unreachable.example.com:443",
					AuditStatus:    model.AuditNeedsValidation,
					EvidenceSource: model.EvidenceWire,
				})
			}
			polName := policyPool[rng.IntN(len(policyPool))]
			ledger.RecordFindings(batch, polName, commitSHA, now)

			for _, f := range batch {
				if prev, ok := refFindings[f.Fingerprint]; ok {
					if prev.status == model.AuditRejected &&
						(prev.evidenceSource == model.EvidenceHuman || prev.evidenceSource == model.EvidenceChallenger) {
						continue
					}
					if prev.status == model.AuditConfirmed {
						continue
					}
					refFindings[f.Fingerprint] = refFindingState{
						ruleID:         f.RuleID,
						file:           f.File,
						status:         model.AuditNeedsValidation,
						evidenceSource: model.EvidenceWire,
						reason:         prev.reason,
						commitSHA:      commitSHA,
					}
				} else {
					refFindings[f.Fingerprint] = refFindingState{
						ruleID:         f.RuleID,
						file:           f.File,
						status:         model.AuditNeedsValidation,
						evidenceSource: model.EvidenceWire,
						commitSHA:      commitSHA,
					}
				}
			}
			for fp, pre := range preStates {
				post, _ := ledger.LookupFinding(fp)
				if pre.Status == model.AuditRejected && (pre.EvidenceSource == model.EvidenceHuman || pre.EvidenceSource == model.EvidenceChallenger) {
					if post.Status != pre.Status || post.EvidenceSource != pre.EvidenceSource {
						t.Fatalf("step %d: wire unreachable RecordFindings overwrote %s/%s on %s with %s/%s",
							step, pre.Status, pre.EvidenceSource, fp, post.Status, post.EvidenceSource)
					}
				}
				if pre.Status == model.AuditConfirmed && post.Status != model.AuditConfirmed {
					t.Fatalf("step %d: wire unreachable RecordFindings downgraded confirmed finding %s to %s", step, fp, post.Status)
				}
			}

		case 5: // Save + LoadAuditState round-trip
			if err := ledger.Save(repoDir); err != nil {
				t.Fatalf("step %d: Save: %v", step, err)
			}
			loaded, err := policy.LoadAuditState(repoDir)
			if err != nil {
				t.Fatalf("step %d: LoadAuditState: %v", step, err)
			}
			if !reflect.DeepEqual(loaded.Files, ledger.Files) {
				t.Fatalf("step %d: round-trip Files diverged:\nloaded: %+v\nledger: %+v", step, loaded.Files, ledger.Files)
			}
			if !reflect.DeepEqual(loaded.Findings, ledger.Findings) {
				t.Fatalf("step %d: round-trip Findings diverged:\nloaded: %+v\nledger: %+v", step, loaded.Findings, ledger.Findings)
			}
			ledger = loaded
		}

		checkCanSkip(step)
		checkFindingsMatchModel(step)
	}
}
