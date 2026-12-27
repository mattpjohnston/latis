package policy_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestFeedbackLedgerStrictJSONValidation(t *testing.T) {
	t.Parallel()

	invalidCases := []struct {
		name string
		raw  string
	}{
		{
			name: "misspelled_expires_key",
			raw:  `{"version":"1","entries":[{"fingerprint":"latis-fp1","status":"false_positive","expires":"2027-01-01"}]}`,
		},
		{
			name: "miscased_expires_at_key",
			raw:  `{"version":"1","entries":[{"fingerprint":"latis-fp1","status":"false_positive","Expires_At":"2027-01-01"}]}`,
		},
		{
			name: "miscased_top_level_version_key",
			raw:  `{"Version":"1","entries":[]}`,
		},
		{
			name: "miscased_top_level_entries_key",
			raw:  `{"version":"1","Entries":[]}`,
		},
		{
			name: "unknown_top_level_key",
			raw:  `{"version":"1","entries":[],"extra":true}`,
		},
		{
			name: "duplicate_top_level_key",
			raw:  `{"version":"1","version":"1","entries":[]}`,
		},
		{
			name: "duplicate_entry_key",
			raw:  `{"version":"1","entries":[{"fingerprint":"latis-fp1","status":"false_positive","expires_at":"2027-01-01","expires_at":""}]}`,
		},
		{
			name: "unsupported_version_99",
			raw:  `{"version":"99","entries":[]}`,
		},
		{
			name: "unsupported_version_2",
			raw:  `{"version":"2","entries":[]}`,
		},
		{
			name: "non_string_version",
			raw:  `{"version":1,"entries":[]}`,
		},
		{
			name: "entries_wrong_type_string",
			raw:  `{"version":"1","entries":"x"}`,
		},
		{
			name: "null_entry_element",
			raw:  `{"version":"1","entries":[null]}`,
		},
		{
			name: "null_root",
			raw:  `null`,
		},
		{
			name: "array_root",
			raw:  `[]`,
		},
		{
			name: "trailing_object_token",
			raw:  `{"version":"1","entries":[]} {}`,
		},
		{
			name: "trailing_number_token",
			raw:  `{"version":"1","entries":[]} 42`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, err := policy.ParseFeedback([]byte(tc.raw)); err == nil {
				t.Fatalf("ParseFeedback(%s) succeeded with %+v, want error", tc.raw, got)
			}
		})
	}
}

func TestFeedbackLedgerSymlinkConfinement(t *testing.T) {
	t.Parallel()

	t.Run("external_symlink_dot_latis_rejected", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(repo, ".latis")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := policy.LoadFeedback(repo); err == nil {
			t.Fatal("expected LoadFeedback to reject symlinked .latis directory")
		}
		ledger := &policy.FeedbackLedger{Version: "1"}
		if err := ledger.Save(repo); err == nil {
			t.Fatal("expected Save to reject symlinked .latis directory")
		}
		if _, err := policy.UpdateFeedback(repo, func(l *policy.FeedbackLedger) error {
			return l.Upsert(policy.FeedbackEntry{
				Fingerprint: "latis-escape",
				Status:      model.FeedbackUseful,
			})
		}); err == nil {
			t.Fatal("expected UpdateFeedback to reject symlinked .latis directory")
		}
		if _, err := os.Stat(filepath.Join(outside, "feedback.json")); !os.IsNotExist(err) {
			t.Fatal("feedback write escaped repoRoot through .latis symlink")
		}
	})

	t.Run("in_repo_symlink_dot_latis_rejected", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		target := filepath.Join(repo, "real_latis")
		if err := os.MkdirAll(target, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real_latis", filepath.Join(repo, ".latis")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := policy.LoadFeedback(repo); err == nil {
			t.Fatal("expected LoadFeedback to reject in-repo symlinked .latis")
		}
		if err := (&policy.FeedbackLedger{Version: "1"}).Save(repo); err == nil {
			t.Fatal("expected Save to reject in-repo symlinked .latis")
		}
	})

	t.Run("symlink_feedback_file_rejected", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.json")
		if err := os.WriteFile(outside, []byte(`{"version":"1","entries":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(repo, ".latis"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, ".latis", "feedback.json")); err != nil {
			t.Skipf("symlink unsupported: %v", err)
		}
		if _, err := policy.LoadFeedback(repo); err == nil {
			t.Fatal("expected LoadFeedback to reject symlinked feedback.json")
		}
		if err := (&policy.FeedbackLedger{Version: "1"}).Save(repo); err == nil {
			t.Fatal("expected Save to reject symlinked feedback.json")
		}
		if _, err := policy.UpdateFeedback(repo, func(l *policy.FeedbackLedger) error {
			return l.Upsert(policy.FeedbackEntry{
				Fingerprint: "latis-sym",
				Status:      model.FeedbackUseful,
			})
		}); err == nil {
			t.Fatal("expected UpdateFeedback to reject symlinked feedback.json")
		}
	})
}

func TestFeedbackLedgerConcurrentUpdatesAndSaves(t *testing.T) {
	t.Parallel()

	t.Run("twelve_parallel_updates_preserve_all_entries", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		const workers = 12
		errs := make([]error, workers)
		start := make(chan struct{})
		var ready, wg sync.WaitGroup
		ready.Add(workers)
		wg.Add(workers)

		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				ready.Done()
				<-start
				_, errs[idx] = policy.UpdateFeedback(repo, func(l *policy.FeedbackLedger) error {
					return l.Upsert(policy.FeedbackEntry{
						Fingerprint: model.Fingerprint(fmt.Sprintf("latis-fb-%02d", idx)),
						RuleID:      policy.RuleTLSKEX,
						File:        fmt.Sprintf("nginx/site-%02d.conf", idx),
						Status:      model.FeedbackUseful,
						Reason:      fmt.Sprintf("worker %d", idx),
					})
				})
			}(i)
		}
		ready.Wait()
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("worker %d UpdateFeedback failed: %v", i, err)
			}
		}

		reloaded, err := policy.LoadFeedback(repo)
		if err != nil {
			t.Fatalf("LoadFeedback after concurrent updates: %v", err)
		}
		if len(reloaded.Entries) != workers {
			t.Fatalf("got %d entries, want %d: %+v", len(reloaded.Entries), workers, reloaded.Entries)
		}
		seen := make(map[model.Fingerprint]bool, workers)
		for _, e := range reloaded.Entries {
			seen[e.Fingerprint] = true
		}
		for i := range workers {
			want := model.Fingerprint(fmt.Sprintf("latis-fb-%02d", i))
			if !seen[want] {
				t.Fatalf("missing entry %q after concurrent UpdateFeedback", want)
			}
		}

		entries, dirErr := os.ReadDir(filepath.Join(repo, ".latis"))
		if dirErr != nil {
			t.Fatalf("ReadDir(.latis): %v", dirErr)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".feedback-") && strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("leaked temp file %q", e.Name())
			}
		}
	})

	t.Run("twelve_parallel_saves_leave_valid_json", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		const workers = 12
		errs := make([]error, workers)
		start := make(chan struct{})
		var ready, wg sync.WaitGroup
		ready.Add(workers)
		wg.Add(workers)

		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				ready.Done()
				<-start
				ledger := &policy.FeedbackLedger{Version: "1"}
				if upErr := ledger.Upsert(policy.FeedbackEntry{
					Fingerprint: model.Fingerprint(fmt.Sprintf("latis-save-%02d", idx)),
					Status:      model.FeedbackUseful,
				}); upErr != nil {
					errs[idx] = upErr
					return
				}
				errs[idx] = ledger.Save(repo)
			}(i)
		}
		ready.Wait()
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("worker %d Save failed: %v", i, err)
			}
		}
		reloaded, err := policy.LoadFeedback(repo)
		if err != nil {
			t.Fatalf("LoadFeedback after concurrent Save: %v", err)
		}
		if len(reloaded.Entries) != 1 {
			t.Fatalf("expected 1 valid entry after concurrent Save, got %d", len(reloaded.Entries))
		}
	})
}

func TestFeedbackLedgerLookupExpiredWaiver(t *testing.T) {
	t.Parallel()

	var nilLedger *policy.FeedbackLedger
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	if date, ok := nilLedger.LookupExpiredWaiver("latis-any", now); ok || date != "" {
		t.Fatalf("expected nil ledger LookupExpiredWaiver=false, got (%q, %v)", date, ok)
	}

	ledger, err := policy.ParseFeedback([]byte(`{
  "version": "1",
  "entries": [
    {
      "fingerprint": "latis-expired-fp",
      "rule_id": "LATIS-TLS-001",
      "file": "nginx.conf",
      "status": "false_positive",
      "expires_at": "2026-12-01",
      "updated_at": "2026-11-01T00:00:00Z"
    },
    {
      "fingerprint": "latis-expired-unimp",
      "rule_id": "LATIS-SSH-002",
      "file": "sshd_config",
      "status": "technically_correct_but_unimportant",
      "expires_at": "2026-12-27T01:00:00Z",
      "updated_at": "2026-11-01T00:00:00Z"
    },
    {
      "fingerprint": "latis-active-fp",
      "rule_id": "LATIS-TLS-002",
      "file": "nginx.conf",
      "status": "false_positive",
      "expires_at": "2027-01-15",
      "updated_at": "2026-11-01T00:00:00Z"
    },
    {
      "fingerprint": "latis-expired-useful",
      "rule_id": "LATIS-CERT-001",
      "file": "leaf.pem",
      "status": "useful",
      "expires_at": "2026-06-01",
      "updated_at": "2026-05-01T00:00:00Z"
    }
  ]
}`))
	if err != nil {
		t.Fatalf("ParseFeedback: %v", err)
	}

	if _, active := ledger.Lookup("latis-expired-fp", now); active {
		t.Fatal("expected expired false_positive waiver not to be active in Lookup")
	}
	if gotDate, expired := ledger.LookupExpiredWaiver("latis-expired-fp", now); !expired || gotDate != "2026-12-01" {
		t.Fatalf("LookupExpiredWaiver(latis-expired-fp) = (%q, %v), want (\"2026-12-01\", true)", gotDate, expired)
	}
	if gotDate, expired := ledger.LookupExpiredWaiver("latis-expired-unimp", now); !expired || gotDate != "2026-12-27T01:00:00Z" {
		t.Fatalf("LookupExpiredWaiver(latis-expired-unimp) = (%q, %v), want (\"2026-12-27T01:00:00Z\", true)", gotDate, expired)
	}
	if _, active := ledger.Lookup("latis-active-fp", now); !active {
		t.Fatal("expected future waiver to remain active in Lookup")
	}
	if gotDate, expired := ledger.LookupExpiredWaiver("latis-active-fp", now); expired || gotDate != "" {
		t.Fatalf("expected active waiver not to report as expired, got (%q, %v)", gotDate, expired)
	}
	if gotDate, expired := ledger.LookupExpiredWaiver("latis-expired-useful", now); expired || gotDate != "" {
		t.Fatalf("expected non-waiver status 'useful' not to report as expired waiver, got (%q, %v)", gotDate, expired)
	}
}
