package fleet_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mattpjohnston/latis/internal/fleet"
)

func FuzzLoadCheckpoint(f *testing.F) {
	seeds := [][]byte{
		// 1. Valid complete checkpoint.
		[]byte(`{"version":"1","fleet_name":"acme","policy":"nsa-hybrid-2026","state_dir":"/tmp/s","budget":{"max_wave":2,"max_repos":2,"max_steps":3,"max_open_prs":2},"usage":{"repos_migrated":1,"steps_executed":1,"prs_opened":1,"repos_deferred":1},"repos":{"svc-a":{"repo_id":"svc-a","repo_path":"/tmp/a","base_branch":"main","policy":"nsa-hybrid-2026","head_sha":"0123456789abcdef","status":"completed","scan":{"files_scanned":3,"active_findings":1,"error_findings":1,"assets_count":2,"cbom_path":"cboms/svc-a.cbom.json"},"plan_steps":1,"migrate":{"steps_total":1,"steps_verified":1},"updated_at":"2026-12-13T00:00:00Z"}},"prs":{"svc-a/w2-tls-proxy":{"key":"svc-a/w2-tls-proxy","repo_id":"svc-a","repo_path":"/tmp/a","step_id":"w2-tls-proxy","wave":2,"branch":"pqc/w2-tls-proxy","base_branch":"main","pr_url":"https://github.com/ex/a/pull/1","status":"opened","updated_at":"2026-12-13T00:00:00Z"}}}`),
		// 2. Empty JSON object.
		[]byte(`{}`),
		// 3. Empty bytes.
		[]byte(``),
		// 4. Malformed JSON.
		[]byte(`{"version":"1",`),
		// 5. Wrong root JSON types.
		[]byte(`[]`),
		[]byte(`null`),
		// 6. Invalid version.
		[]byte(`{"version":"99","repos":{},"prs":{}}`),
		// 7. Traversal repo IDs.
		[]byte(`{"version":"1","repos":{"../evil":{"repo_id":"../evil","status":"pending"}}}`),
		[]byte(`{"version":"1","repos":{"a/b":{"repo_id":"a/b","status":"pending"}}}`),
		// 8. Mismatched repo_id field.
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-b","status":"completed"}}}`),
		// 9. Negative usage counters.
		[]byte(`{"version":"1","usage":{"steps_executed":-1},"repos":{},"prs":{}}`),
		[]byte(`{"version":"1","usage":{"repos_migrated":-2,"prs_opened":-1},"repos":{},"prs":{}}`),
		// 10. steps_executed > max_steps.
		[]byte(`{"version":"1","budget":{"max_steps":1},"usage":{"steps_executed":2},"repos":{},"prs":{}}`),
		// 11. repos_migrated > max_repos and prs_opened > max_open_prs.
		[]byte(`{"version":"1","budget":{"max_repos":1},"usage":{"repos_migrated":2}}`),
		[]byte(`{"version":"1","budget":{"max_open_prs":1},"usage":{"prs_opened":2}}`),
		// 12. Invalid budget wave.
		[]byte(`{"version":"1","budget":{"max_wave":4}}`),
		// 13. status=opened without pr_url.
		[]byte(`{"version":"1","prs":{"svc-a/w2-tls-proxy":{"key":"svc-a/w2-tls-proxy","repo_id":"svc-a","step_id":"w2-tls-proxy","wave":2,"status":"opened"}}}`),
		// 14. Invalid RepoStatus.
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-a","status":"bogus"}}}`),
		// 15. Invalid PRStatus.
		[]byte(`{"version":"1","prs":{"svc-a/w2-tls-proxy":{"key":"svc-a/w2-tls-proxy","repo_id":"svc-a","step_id":"w2-tls-proxy","wave":2,"status":"bogus"}}}`),
		// 16. Mismatched PR keys.
		[]byte(`{"version":"1","prs":{"wrong/w2-tls-proxy":{"key":"wrong/w2-tls-proxy","repo_id":"svc-a","step_id":"w2-tls-proxy","wave":2,"status":"local_branch"}}}`),
		// 17. Scan error_findings > active_findings.
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-a","status":"completed","scan":{"active_findings":1,"error_findings":3}}}}`),
		// 18. PR invalid wave and empty step_id.
		[]byte(`{"version":"1","prs":{"svc-a/":{"repo_id":"svc-a","step_id":"","wave":5,"status":"local_branch"}}}`),
		// 19. Traversal, NUL, backslash, and Windows drive artifact paths.
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-a","status":"completed","scan":{"cbom_path":"../escape.json"}}}}`),
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-a","status":"completed","scan":{"cbom_path":"C:cboms/a.json"}}}}`),
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-a","status":"completed","scan":{"cbom_path":"cboms\\a.json"}}}}`),
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-a","status":"completed","scan":{"cbom_path":"cboms/a\u0000.json"}}}}`),
		// 20. Invalid branch name and invalid wave_counts / probe counts.
		[]byte(`{"version":"1","prs":{"svc-a/w2":{"key":"svc-a/w2","repo_id":"svc-a","step_id":"w2","wave":2,"branch":"-bad","status":"local_branch"}}}`),
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-a","status":"completed","wave_counts":{"4":1}}}}`),
		[]byte(`{"version":"1","repos":{"svc-a":{"repo_id":"svc-a","status":"completed","probe":{"targets_probed":1,"reachable":1,"unreachable":1}}}}`),
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		stateDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(stateDir, "checkpoint.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}

		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			return
		}
		if ckpt == nil {
			t.Fatal("LoadCheckpoint returned nil checkpoint with nil error")
		}
		if ckpt.Version != fleet.CheckpointVersion {
			t.Fatalf("unexpected version %q", ckpt.Version)
		}
		if ckpt.Repos == nil || ckpt.PRs == nil {
			t.Fatalf("LoadCheckpoint returned nil map(s): Repos=%v PRs=%v", ckpt.Repos == nil, ckpt.PRs == nil)
		}
		if invErr := ckpt.ValidateInvariants(); invErr != nil {
			t.Fatalf("LoadCheckpoint returned checkpoint violating invariants: %v", invErr)
		}
		for id, rc := range ckpt.Repos {
			if idErr := fleet.ValidateRepoID(id); idErr != nil {
				t.Fatalf("loaded invalid repo ID %q: %v", id, idErr)
			}
			if rc.RepoID != id {
				t.Fatalf("loaded repo key %q mismatches repo_id %q", id, rc.RepoID)
			}
		}
		for key, pr := range ckpt.PRs {
			wantKey := fleet.PRKey(pr.RepoID, pr.StepID)
			if key != wantKey || pr.Key != key {
				t.Fatalf("loaded PR key mismatch: map=%q entry=%q want=%q", key, pr.Key, wantKey)
			}
		}
	})
}

func FuzzLoadManifest(f *testing.F) {
	seeds := [][]byte{
		// 1. Valid multi-repo manifest.
		[]byte(`{"version":"1","name":"acme","policy":"nsa-hybrid-2026","base_branch":"main","repos":[{"id":"svc-a","path":"./svc-a","priority":10,"tags":["edge"],"wave":2},{"id":"svc-b","path":"./svc-b","policy":"quantum-leap-2027","wave":1}]}`),
		// 2. Empty repos array.
		[]byte(`{"version":"1","repos":[]}`),
		// 3. Empty JSON object.
		[]byte(`{}`),
		// 4. Malformed JSON.
		[]byte(`{"version":"1","repos":[`),
		// 5. Wrong root JSON types.
		[]byte(`[]`),
		[]byte(`null`),
		// 6. Unsupported version.
		[]byte(`{"version":"99","repos":[{"id":"svc-a","path":"./a"}]}`),
		// 7. Duplicate repo IDs.
		[]byte(`{"version":"1","repos":[{"id":"dup","path":"./a"},{"id":"dup","path":"./b"}]}`),
		// 8. Traversal repo IDs.
		[]byte(`{"version":"1","repos":[{"id":"../evil","path":"./a"}]}`),
		[]byte(`{"version":"1","repos":[{"id":"a/b","path":"./a"}]}`),
		// 9. Invalid manifest-level and repo-level policy.
		[]byte(`{"version":"1","policy":"bogus","repos":[{"id":"svc-a","path":"./a"}]}`),
		[]byte(`{"version":"1","repos":[{"id":"svc-a","path":"./a","policy":"bogus"}]}`),
		// 10. Invalid wave values.
		[]byte(`{"version":"1","repos":[{"id":"svc-a","path":"./a","wave":4}]}`),
		[]byte(`{"version":"1","repos":[{"id":"svc-a","path":"./a","wave":-1}]}`),
		// 11. Empty path.
		[]byte(`{"version":"1","repos":[{"id":"svc-a","path":""}]}`),
		// 12. Implicit ID sanitized from path.
		[]byte(`{"version":"1","repos":[{"path":"./my repo!"}]}`),
		// 13. NUL byte in repo ID.
		[]byte(`{"version":"1","repos":[{"id":"a\u0000b","path":"./a"}]}`),
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		manifestPath := filepath.Join(t.TempDir(), "fleet.json")
		if err := os.WriteFile(manifestPath, data, 0o600); err != nil {
			t.Fatal(err)
		}

		m, err := fleet.LoadManifest(manifestPath)
		if err != nil {
			return
		}
		if m == nil {
			t.Fatal("LoadManifest returned nil manifest with nil error")
		}
		if m.Version != fleet.ManifestVersion {
			t.Fatalf("unexpected manifest version %q", m.Version)
		}
		seen := make(map[string]bool, len(m.Repos))
		for i, rt := range m.Repos {
			if idErr := fleet.ValidateRepoID(rt.ID); idErr != nil {
				t.Fatalf("repos[%d] returned invalid ID %q: %v", i, rt.ID, idErr)
			}
			if seen[rt.ID] {
				t.Fatalf("repos[%d] returned duplicate ID %q", i, rt.ID)
			}
			seen[rt.ID] = true
			if !filepath.IsAbs(rt.Path) {
				t.Fatalf("repos[%d] path %q is not absolute", i, rt.Path)
			}
			if rt.Wave < 0 || rt.Wave > 3 {
				t.Fatalf("repos[%d] invalid wave %d", i, rt.Wave)
			}
		}
	})
}

func FuzzLoadCheckpointLeases(f *testing.F) {
	seeds := [][]byte{
		// 1. Valid checkpoint with active lease and monotonic fencing token.
		[]byte(`{"version":"1","budget":{"max_repos":2,"max_steps":4,"max_open_prs":2},"usage":{"repos_migrated":1,"steps_executed":1,"prs_opened":1},"next_fencing_token":2,"repos":{},"prs":{},"leases":{"svc-a/w1-runtime-floors":{"task_id":"svc-a/w1-runtime-floors","repo_id":"svc-a","step_id":"w1-runtime-floors","owner_id":"worker-1","fencing_token":2,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","reserved_repos":1,"reserved_steps":2,"reserved_prs":1,"worktree_path":"/tmp/wt"}}}`),
		// 2. Backwards-compatible checkpoint omitting leases and next_fencing_token.
		[]byte(`{"version":"1","repos":{},"prs":{}}`),
		// 3. Zero fencing token and fencing token exceeding next_fencing_token.
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":0,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`),
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":2,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`),
		// 4. Duplicate fencing token across distinct tasks.
		[]byte(`{"version":"1","next_fencing_token":3,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":2,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"},"svc-b/w1":{"task_id":"svc-b/w1","repo_id":"svc-b","step_id":"w1","owner_id":"w2","fencing_token":2,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`),
		// 5. Inverted and malformed timestamps.
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":1,"acquired_at":"2026-12-28T00:05:00Z","expires_at":"2026-12-28T00:00:00Z"}}}`),
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":1,"acquired_at":"not-a-time","expires_at":"2026-12-28T00:05:00Z"}}}`),
		// 6. Negative and overflow budget reservations.
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","reserved_steps":-1}}}`),
		[]byte(`{"version":"1","budget":{"max_steps":10},"usage":{"steps_executed":2},"next_fencing_token":2,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","reserved_steps":9223372036854775807},"svc-b/w1":{"task_id":"svc-b/w1","repo_id":"svc-b","step_id":"w1","owner_id":"w2","fencing_token":2,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","reserved_steps":1}}}`),
		// 7. Usage + reserved exceeding max_steps.
		[]byte(`{"version":"1","budget":{"max_steps":2},"usage":{"steps_executed":1},"next_fencing_token":1,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","reserved_steps":2}}}`),
		// 8. Mismatched task_id, traversal repo_id, slash in step_id, NUL in worktree_path.
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"wrong/w1":{"task_id":"wrong/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`),
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"../evil/w1":{"task_id":"../evil/w1","repo_id":"../evil","step_id":"w1","owner_id":"w1","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`),
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"svc-a/a/b":{"task_id":"svc-a/a/b","repo_id":"svc-a","step_id":"a/b","owner_id":"w1","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`),
		[]byte(`{"version":"1","next_fencing_token":1,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"w1","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","worktree_path":"/tmp/\u0000wt"}}}`),
	}

	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		stateDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(stateDir, "checkpoint.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}

		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			return
		}
		if ckpt == nil || ckpt.Leases == nil {
			t.Fatalf("LoadCheckpoint returned nil checkpoint or nil Leases map")
		}
		if invErr := ckpt.ValidateInvariants(); invErr != nil {
			t.Fatalf("loaded lease checkpoint violates invariants: %v", invErr)
		}
		seenTokens := make(map[uint64]string, len(ckpt.Leases))
		for key, lease := range ckpt.Leases {
			want := fleet.PRKey(lease.RepoID, lease.StepID)
			if key != want || lease.TaskID != key {
				t.Fatalf("loaded lease key mismatch: map=%q task_id=%q want=%q", key, lease.TaskID, want)
			}
			if lease.FencingToken == 0 || lease.FencingToken > ckpt.NextFencingToken {
				t.Fatalf("loaded lease %q has out-of-bounds token %d > %d", key, lease.FencingToken, ckpt.NextFencingToken)
			}
			if prevKey, dup := seenTokens[lease.FencingToken]; dup {
				t.Fatalf("loaded duplicate fencing token %d on %q and %q", lease.FencingToken, prevKey, key)
			}
			seenTokens[lease.FencingToken] = key
		}
	})
}
