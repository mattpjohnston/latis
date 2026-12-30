package scanner

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	scTestSHA1 = "0123456789abcdef0123456789abcdef01234567"
	scTestSHA2 = "fedcba9876543210fedcba9876543210fedcba98"
)

func evalPackRules(t *testing.T, pack model.PackID, files map[string][]byte) *model.ScanResult {
	t.Helper()
	res := EvaluateFiles("fixture", files, policy.Policy{Pack: pack}, nil, time.Time{})
	if err := res.ValidateInvariants(); err != nil {
		t.Fatalf("ValidateInvariants(%s): %v", pack, err)
	}
	return res
}

func findingRuleIDs(findings []model.Finding) []model.RuleID {
	out := make([]model.RuleID, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}

func TestActionsLockVerification(t *testing.T) {
	t.Parallel()

	const wfPath = ".github/workflows/ci.yml"
	const wfBody = "on: push\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"

	validWorkflowsLock := "version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n"

	cases := []struct {
		name      string
		files     map[string][]byte
		wantRules []model.RuleID
		wantParse int
	}{
		{
			name: "github_workflows_actions_lock_pins_matching_step",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(validWorkflowsLock),
			},
			wantRules: nil,
		},
		{
			name: "optional_hostname_and_uses_fields_accepted",
			files: map[string][]byte{
				wfPath: []byte(wfBody),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    hostname: 'octocorp.ghe.com'\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n    uses:\n      - 'actions/helper@v1'\n"),
			},
			wantRules: nil,
		},
		{
			name: "dot_github_actions_lock_never_silences_workflows",
			files: map[string][]byte{
				wfPath:                 []byte(wfBody),
				".github/actions.lock": []byte(validWorkflowsLock),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
		},
		{
			name: "repo_root_actions_lock_never_silences_workflows",
			files: map[string][]byte{
				wfPath:         []byte(wfBody),
				"actions.lock": []byte(validWorkflowsLock),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
		},
		{
			name: "unsupported_schema_version_fails_closed",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(strings.Replace(validWorkflowsLock, "v0.0.3", "v0.0.2", 1)),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "unknown_top_level_key_fails_closed",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(validWorkflowsLock + "extra: true\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "missing_workflows_membership_map_fails_closed",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte("version: 'v0.0.3'\ndependencies:\n  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "missing_owner_id_fails_closed",
			files: map[string][]byte{
				wfPath: []byte(wfBody),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    repo_id: 75286797\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "missing_repo_id_fails_closed",
			files: map[string][]byte{
				wfPath: []byte(wfBody),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "string_owner_id_rejected",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(strings.Replace(validWorkflowsLock, "owner_id: 5430940", "owner_id: '5430940'", 1)),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "bool_owner_id_rejected",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(strings.Replace(validWorkflowsLock, "owner_id: 5430940", "owner_id: true", 1)),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "zero_owner_id_rejected",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(strings.Replace(validWorkflowsLock, "owner_id: 5430940", "owner_id: 0", 1)),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "negative_repo_id_rejected",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(strings.Replace(validWorkflowsLock, "repo_id: 75286797", "repo_id: -7", 1)),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "disallowed_extra_dependency_property_sha_rejected",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(validWorkflowsLock + "    sha: '" + scTestSHA1 + "'\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "bare_commit_without_sha1_prefix_rejected",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte(strings.Replace(validWorkflowsLock, "sha1-"+scTestSHA1, scTestSHA1, 1)),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "mixed_valid_and_malformed_commit_rejects_entire_lockfile",
			files: map[string][]byte{
				wfPath: []byte("on: push\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n      - uses: actions/setup-go@v5\n"),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\n    - 'actions/setup-go@v5'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n" +
						"  'actions/setup-go@v5':\n    ref: 'v5'\n    commit: '" + scTestSHA2 + "'\n    owner_id: 5430940\n    repo_id: 75286798\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction, policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "mixed_valid_and_abbreviated_commit_rejects_entire_lockfile",
			files: map[string][]byte{
				wfPath: []byte(wfBody),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n" +
						"  'actions/setup-go@v5':\n    ref: 'v5'\n    commit: 'sha1-0123456'\n    owner_id: 5430940\n    repo_id: 75286798\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "mixed_valid_and_uppercase_commit_rejects_entire_lockfile",
			files: map[string][]byte{
				wfPath: []byte(wfBody),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n" +
						"  'actions/setup-go@v5':\n    ref: 'v5'\n    commit: 'sha1-" + strings.ToUpper(scTestSHA2) + "'\n    owner_id: 5430940\n    repo_id: 75286798\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "conflicting_case_variant_dependency_entries_rejected",
			files: map[string][]byte{
				wfPath: []byte(wfBody),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n" +
						"  'Actions/Checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA2 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "empty_lockfile_never_silences_unpinned_action",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte("version: 'v0.0.3'\nworkflows: {}\ndependencies: {}\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
		},
		{
			name: "mismatched_version_still_emits_sc001",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte("version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v3'\ndependencies:\n  'actions/checkout@v3':\n    ref: 'v3'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
		},
		{
			name: "mismatched_internal_ref_field_rejected",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte("version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n  'actions/checkout@v4':\n    ref: 'v3'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
		},
		{
			name: "uppercase_or_short_commit_sha_rejected",
			files: map[string][]byte{
				wfPath: []byte("on: push\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n      - uses: actions/setup-go@v5\n"),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\n    - 'actions/setup-go@v5'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + strings.ToUpper(scTestSHA1) + "'\n    owner_id: 5430940\n    repo_id: 75286797\n" +
						"  'actions/setup-go@v5':\n    ref: 'v5'\n    commit: 'sha1-0123456'\n    owner_id: 5430940\n    repo_id: 75286798\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction, policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "workflow_not_listed_in_workflows_map_not_silenced",
			files: map[string][]byte{
				".github/workflows/other.yml":    []byte(wfBody),
				".github/workflows/actions.lock": []byte(validWorkflowsLock),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
		},
		{
			name: "malformed_lockfile_fails_closed",
			files: map[string][]byte{
				wfPath:                           []byte(wfBody),
				".github/workflows/actions.lock": []byte("dependencies: [unclosed\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "duplicate_keys_in_lockfile_fail_closed",
			files: map[string][]byte{
				wfPath: []byte(wfBody),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n" +
						"  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA2 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "reusable_workflow_not_silenced_by_actions_lock",
			files: map[string][]byte{
				wfPath: []byte("on: push\npermissions: {contents: read}\njobs:\n  call:\n    uses: org/repo/.github/workflows/reusable.yml@v1\n"),
				".github/workflows/actions.lock": []byte(
					"version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'org/repo/.github/workflows/reusable.yml@v1'\ndependencies:\n" +
						"  'org/repo/.github/workflows/reusable.yml@v1':\n    ref: 'v1'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n"),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
			wantParse: 1,
		},
		{
			name: "gh_aw_actions_lock_json_does_not_silence_workflows",
			files: map[string][]byte{
				wfPath:                         []byte(wfBody),
				".github/aw/actions-lock.json": []byte(`{"actions":{"actions/checkout@v4":{"sha":"` + scTestSHA1 + `"}},"containers":{"build":{"image":"alpine"}}}`),
			},
			wantRules: []model.RuleID{policy.RuleSupplyChainUnpinnedAction},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := evalPackRules(t, model.PackSupplyChain, tc.files)
			if got := findingRuleIDs(res.ActiveFindings); !slices.Equal(got, tc.wantRules) || res.ParseErrors != tc.wantParse {
				t.Fatalf("got rules=%v parseErrors=%d, want rules=%v parseErrors=%d", got, res.ParseErrors, tc.wantRules, tc.wantParse)
			}
		})
	}

	t.Run("scan_repo_ignores_symlink_lockfile_and_rescan_tracks_lock_removal", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		wfDir := filepath.Join(repo, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte(wfBody), 0o600); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "outside.lock")
		if err := os.WriteFile(outside, []byte(validWorkflowsLock), 0o600); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(wfDir, "actions.lock")
		if err := os.Symlink(outside, lockPath); err != nil {
			t.Fatal(err)
		}
		pol := policy.Policy{Pack: model.PackSupplyChain}
		symRes, err := ScanRepo(t.Context(), repo, pol)
		if err != nil {
			t.Fatal(err)
		}
		if got := findingRuleIDs(symRes.ActiveFindings); !slices.Equal(got, []model.RuleID{policy.RuleSupplyChainUnpinnedAction}) {
			t.Fatalf("symlinked actions.lock should not pin workflow: got %v", got)
		}

		// Replace with regular lockfile, save audit state, then remove lockfile and re-scan with UseAuditState.
		if rmErr := os.Remove(lockPath); rmErr != nil {
			t.Fatal(rmErr)
		}
		if writeErr := os.WriteFile(lockPath, []byte(validWorkflowsLock), 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		cleanRes, err := ScanRepoWithOptions(t.Context(), repo, pol, ScanOptions{SaveAuditState: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(cleanRes.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings with regular actions.lock, got %+v", cleanRes.ActiveFindings)
		}
		if rmErr := os.Remove(lockPath); rmErr != nil {
			t.Fatal(rmErr)
		}
		afterRemove, err := ScanRepoWithOptions(t.Context(), repo, pol, ScanOptions{UseAuditState: true})
		if err != nil {
			t.Fatal(err)
		}
		if got := findingRuleIDs(afterRemove.ActiveFindings); !slices.Equal(got, []model.RuleID{policy.RuleSupplyChainUnpinnedAction}) {
			t.Fatalf("expected workflow re-scan after actions.lock removal, got rules=%v auditSkipped=%d", got, afterRemove.AuditSkipped)
		}
	})

	t.Run("oversized_lockfile_rejected_and_cached_tree_reads_once", func(t *testing.T) {
		t.Parallel()
		oversized := append([]byte(validWorkflowsLock), []byte("\n# "+strings.Repeat("x", MaxFileBytes))...)

		// In-memory EvaluateFiles rejects oversized lockfiles before YAML parsing.
		memRes := evalPackRules(t, model.PackSupplyChain, map[string][]byte{
			wfPath:                           []byte(wfBody),
			".github/workflows/actions.lock": oversized,
		})
		if got := findingRuleIDs(memRes.ActiveFindings); !slices.Equal(got, []model.RuleID{policy.RuleSupplyChainUnpinnedAction}) {
			t.Fatalf("oversized in-memory actions.lock must not pin workflow: got %v", got)
		}

		// Filesystem RootSSHTree enforces MaxFileBytes before reading full file contents.
		repo := t.TempDir()
		wfDir := filepath.Join(repo, ".github", "workflows")
		if err := os.MkdirAll(wfDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte(wfBody), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(wfDir, "actions.lock"), oversized, 0o600); err != nil {
			t.Fatal(err)
		}
		fsTree := WrapTreeWithActionsLockCache(NewRootSSHTree(repo))
		var assets []model.Asset
		fp, _ := ScanFileBytesWithTree(wfPath, []byte(wfBody), policy.Policy{Pack: model.PackSupplyChain}, &assets, fsTree)
		if got := findingRuleIDs(fp.Findings); !slices.Equal(got, []model.RuleID{policy.RuleSupplyChainUnpinnedAction}) {
			t.Fatalf("oversized disk actions.lock must not pin workflow: got %v", got)
		}

		// Cached tree reads actions.lock at most once across workflows, lockfile scan, and remediation checks.
		for _, state := range []struct {
			name          string
			files         map[string][]byte
			wantRule      bool
			wantLockError bool
		}{
			{name: "absent", files: map[string][]byte{}, wantRule: true, wantLockError: false},
			{name: "invalid", files: map[string][]byte{".github/workflows/actions.lock": []byte("version: 'v0.0.1'\n")}, wantRule: true, wantLockError: true},
			{name: "oversized", files: map[string][]byte{".github/workflows/actions.lock": oversized}, wantRule: true, wantLockError: false},
			{name: "valid", files: map[string][]byte{".github/workflows/actions.lock": []byte(validWorkflowsLock)}, wantRule: false, wantLockError: false},
		} {
			t.Run(state.name, func(t *testing.T) {
				t.Parallel()
				ct := &countingBoundedTree{MapSSHTree: NewMapSSHTree(state.files)}
				cached := WrapTreeWithActionsLockCache(ct)
				pol := policy.Policy{Pack: model.PackSupplyChain}
				if rawLock, hasLock := state.files[actionsLockPath]; hasLock && len(rawLock) <= MaxFileBytes {
					var a []model.Asset
					lockFP, _ := ScanFileBytesWithTree(actionsLockPath, rawLock, pol, &a, cached)
					if lockFP.HasParseError != state.wantLockError {
						t.Fatalf("%s: lockFP.HasParseError=%t, want %t", state.name, lockFP.HasParseError, state.wantLockError)
					}
				}
				for _, rel := range []string{wfPath, ".github/workflows/second.yml", ".github/workflows/third.yml"} {
					var a []model.Asset
					gotFP, _ := ScanFileBytesWithTree(rel, []byte(wfBody), pol, &a, cached)
					if rel == wfPath {
						has := len(gotFP.Findings) > 0
						if has != state.wantRule {
							t.Fatalf("%s: hasFinding=%t, want %t (%+v)", state.name, has, state.wantRule, gotFP.Findings)
						}
					}
					_ = VerifyFileRemediationWithTrees(rel, []byte(wfBody), []byte(wfBody), []model.RuleID{policy.RuleSupplyChainUnpinnedAction}, pol, cached, cached)
				}
				if ct.boundedReads != 1 || ct.unboundedReads != 0 {
					t.Fatalf("%s: boundedReads=%d unboundedReads=%d, want 1 and 0", state.name, ct.boundedReads, ct.unboundedReads)
				}
			})
		}
	})
}

type countingBoundedTree struct {
	*MapSSHTree
	boundedReads   int
	unboundedReads int
}

func (c *countingBoundedTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	c.unboundedReads++
	return c.MapSSHTree.ReadEntry(rel)
}

func (c *countingBoundedTree) ReadEntryBounded(rel string, maxBytes int64) ([]byte, bool, string, error) {
	c.boundedReads++
	return c.MapSSHTree.ReadEntryBounded(rel, maxBytes)
}

func TestPreCommitConfigPinning(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		body      string
		wantLines []int
	}{
		{
			name: "mutable_tags_and_branch_flagged_while_sha_local_meta_skipped",
			body: "repos:\n" +
				"  - repo: https://github.com/pre-commit/pre-commit-hooks\n" +
				"    rev: v4.6.0\n" +
				"    hooks:\n" +
				"      - id: end-of-file-fixer\n" +
				"  - repo: https://github.com/astral-sh/ruff-pre-commit\n" +
				"    rev: " + scTestSHA1 + "\n" +
				"    hooks:\n" +
				"      - id: ruff\n" +
				"  - repo: https://github.com/org/custom-hooks\n" +
				"    rev: main\n" +
				"    hooks:\n" +
				"      - id: lint\n" +
				"  - repo: local\n" +
				"    hooks:\n" +
				"      - id: go-test\n" +
				"  - repo: meta\n" +
				"    hooks:\n" +
				"      - id: check-hooks-apply\n",
			wantLines: []int{3, 11},
		},
		{
			name:      "uppercase_and_short_sha_flagged",
			body:      "repos:\n  - repo: https://github.com/org/a\n    rev: " + strings.ToUpper(scTestSHA1) + "\n  - repo: https://github.com/org/b\n    rev: 0123456\n",
			wantLines: []int{3, 5},
		},
		{
			name:      "fully_pinned_and_local_meta_only",
			body:      "repos:\n  - repo: https://github.com/org/a\n    rev: " + scTestSHA2 + "\n  - repo: local\n    hooks: []\n  - repo: meta\n    hooks: []\n",
			wantLines: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := evalPackRules(t, model.PackSupplyChain, map[string][]byte{".pre-commit-config.yaml": []byte(tc.body)})
			var lines []int
			for _, f := range res.ActiveFindings {
				if f.RuleID != policy.RuleSupplyChainUnpinnedAction {
					t.Fatalf("unexpected rule %s", f.RuleID)
				}
				lines = append(lines, f.Line)
			}
			if !slices.Equal(lines, tc.wantLines) {
				t.Fatalf("got lines %v, want %v (findings=%+v)", lines, tc.wantLines, res.ActiveFindings)
			}
		})
	}
}

func TestNpxGitHubRemoteExec(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cmd  string
		want int
	}{
		{"npx_bare", "npx github:owner/tool", 1},
		{"npx_yes_flag", "npx -y github:owner/tool --check", 1},
		{"npx_long_yes_with_branch", "npx --yes github:owner/tool#main", 1},
		{"npx_package_flag", "npx -p github:owner/tool run-tool", 1},
		{"npx_package_equals", "npx --package=github:owner/tool#v1 run-tool", 1},
		{"pnpx_unpinned", "pnpx github:owner/tool", 1},
		{"bunx_unpinned", "bunx -y github:owner/tool", 1},
		{"pnpm_dlx_unpinned", "pnpm dlx github:owner/tool", 1},
		{"bun_x_unpinned", "bun x github:owner/tool#dev", 1},
		{"npm_install_github_unpinned", "npm install github:owner/tool", 1},
		{"uppercase_commit_pin_rejected", "npx -y github:owner/tool#" + strings.ToUpper(scTestSHA1), 1},
		{"short_commit_pin_rejected", "npx -y github:owner/tool#0123456", 1},
		{"npx_pinned_sha", "npx -y github:owner/tool#" + scTestSHA1, 0},
		{"pnpx_pinned_sha", "pnpx github:owner/tool#" + scTestSHA1, 0},
		{"bunx_pinned_sha", "bunx github:owner/tool#" + scTestSHA1, 0},
		{"npm_install_github_pinned", "npm install github:owner/tool#" + scTestSHA1, 0},
		{"github_ref_as_arg_to_registry_tool", "npx -y @scope/tool --repo github:owner/other", 0},
		{"env_prefix_and_quoted_spec_with_trailing_comment", `env FOO=1 npx -y "github:owner/tool#main" # trailing comment`, 1},
		{"sudo_prefix_with_quoted_package_flag", `sudo -E npx --package="github:owner/tool" run-tool`, 1},
		{"conditional_shell_clause_invoking_runner", `if true; then npx -y github:owner/tool; fi`, 1},
		{"quoted_pinned_spec_with_trailing_comment", `npx -y "github:owner/tool#` + scTestSHA1 + `" # pinned`, 0},
		{"double_quoted_echo_example_ignored", `echo "npx github:owner/tool"`, 0},
		{"single_quoted_printf_example_ignored", `printf '%s\n' 'bunx github:owner/tool'`, 0},
		{"inline_comment_after_command_ignored", `echo ok # npx github:owner/tool`, 0},
		{"quoted_hash_before_real_runner_command", `echo "note # keep" && pnpx github:owner/tool`, 1},
		{"path_qualified_npx_unpinned", `/usr/local/bin/npx github:owner/tool`, 1},
		{"path_qualified_env_and_npx_unpinned", `/usr/bin/env FOO=1 /usr/local/bin/npx -y github:owner/tool`, 1},
		{"path_qualified_sudo_and_pnpx_unpinned", `/usr/bin/sudo -E /opt/bin/pnpx github:owner/tool#main`, 1},
		{"path_qualified_pnpm_dlx_unpinned", `/usr/local/bin/pnpm dlx github:owner/tool`, 1},
		{"path_qualified_bun_x_unpinned", `/usr/local/bin/bun x github:owner/tool`, 1},
		{"path_qualified_npm_install_unpinned", `/usr/local/bin/npm install github:owner/tool`, 1},
		{"path_qualified_npx_pinned_sha", `/usr/local/bin/npx -y github:owner/tool#` + scTestSHA1, 0},
		{"path_qualified_quoted_echo_ignored", `echo "/usr/local/bin/npx github:owner/tool"`, 0},
		{"path_qualified_inline_comment_ignored", `echo ok # /usr/local/bin/npx github:owner/tool`, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			wf := "on: push\npermissions: {contents: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          " + tc.cmd + "\n"
			res := evalPackRules(t, model.PackSupplyChain, map[string][]byte{".github/workflows/ci.yml": []byte(wf)})
			got := 0
			for _, f := range res.ActiveFindings {
				if f.RuleID == policy.RuleSupplyChainUnsafeRemoteExec {
					got++
				}
			}
			if got != tc.want {
				t.Fatalf("%q: got %d LATIS-SC-004 findings, want %d (%+v)", tc.cmd, got, tc.want, res.ActiveFindings)
			}
		})
	}
}

func TestGitHubTemplateInjection(t *testing.T) {
	t.Parallel()

	untrustedExprs := []string{
		"github.event.issue.title",
		"github.event.issue.body",
		"github.event.pull_request.title",
		"github.event.pull_request.body",
		"github.event.comment.body",
		"github.event.review.body",
		"github.event.head_commit.message",
		"github.head_ref",
	}

	for _, expr := range untrustedExprs {
		t.Run("direct/"+expr, func(t *testing.T) {
			t.Parallel()
			wf := "on: pull_request\npermissions: {contents: read}\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo ok\n          printf '%s\\n' \"${{ " + expr + " }}\"\n"
			res := evalPackRules(t, model.PackSupplyChain, map[string][]byte{".github/workflows/t.yml": []byte(wf)})
			if len(res.ActiveFindings) != 1 {
				t.Fatalf("expected 1 finding for %s, got %+v", expr, res.ActiveFindings)
			}
			f := res.ActiveFindings[0]
			if f.RuleID != policy.RuleSupplyChainTemplateInjection || f.Severity != model.SeverityError || f.Line != 9 {
				t.Fatalf("unexpected finding for %s: %+v", expr, f)
			}
		})
	}

	t.Run("bracket_index_expressions_and_folded_scalar_line_numbers", func(t *testing.T) {
		t.Parallel()
		wf := "on: pull_request\n" +
			"permissions: {contents: read}\n" +
			"jobs:\n" +
			"  check:\n" +
			"    runs-on: ubuntu-latest\n" +
			"    steps:\n" +
			"      - run: |\n" +
			"          echo \"${{ github['event']['issue']['title'] }}\"\n" +
			"          echo \"${{ github.event['pull_request']['body'] }}\"\n" +
			"          echo \"${{ github['head_ref'] }}\"\n" +
			"          echo \"${{ github.event.commits[0]['message'] }}\"\n" +
			"          echo \"${{ github.event.issue.title != '' && github.event.issue.title }}\"\n" +
			"          echo \"${{ !github.event.issue.title || github.event.issue.body }}\"\n" +
			"          echo \"${{ format('a}} {0}', github.event.issue.title) }}\"\n" +
			"          echo \"${{ format('a''}} {0}', github.event.pull_request.body) }}\"\n" +
			"          echo \"${{ format('{0} {1}', github.event.pull_request.title == 'release', github.event.comment.body) }}\"\n" +
			"          echo \"${{ format('{0} {1}', -1, github.head_ref) }}\"\n" +
			"          echo \"${{ format('{0} {1} {2}', -2.5e-1, 0x1f, github.event.issue.title) }}\"\n" +
			"          echo \"${{ format('{0} {1}', @, github.head_ref) }}\"\n" +
			"      - run: >-\n" +
			"          echo first &&\n" +
			"          printf '%s\\n'\n" +
			"          \"${{ github.event.pull_request.title }}\"\n" +
			"      - run: >-2\n" +
			"            echo more_indented &&\n" +
			"          echo \"${{ github.event.issue.title }}\"\n" +
			"          echo \"${{ github.head_ref }}\"\n"
		res := evalPackRules(t, model.PackSupplyChain, map[string][]byte{".github/workflows/idx.yml": []byte(wf)})
		var gotLines []int
		for _, f := range res.ActiveFindings {
			if f.RuleID != policy.RuleSupplyChainTemplateInjection {
				t.Fatalf("unexpected rule %s", f.RuleID)
			}
			gotLines = append(gotLines, f.Line)
		}
		wantLines := []int{8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 23, 26, 27}
		if !slices.Equal(gotLines, wantLines) {
			t.Fatalf("got lines %v, want %v (findings=%+v)", gotLines, wantLines, res.ActiveFindings)
		}
	})

	t.Run("folded_scalar_crlf_blank_lines_and_explicit_indent", func(t *testing.T) {
		t.Parallel()
		wf := strings.Join([]string{
			"on: pull_request",
			"permissions: {contents: read}",
			"jobs:",
			"  check:",
			"    runs-on: ubuntu-latest",
			"    steps:",
			"      - run: >-",
			"          echo before",
			"",
			"          echo \"${{ github.event.pull_request.title }}\"",
			"      - name: explicit-indent-crlf",
			"        run: >2-",
			"            echo indented",
			"",
			"          echo \"${{ github.event.issue.body }}\"",
			"          echo \"${{ github.head_ref }}\"",
			"",
		}, "\r\n")
		res := evalPackRules(t, model.PackSupplyChain, map[string][]byte{".github/workflows/crlf.yml": []byte(wf)})
		var gotLines []int
		for _, f := range res.ActiveFindings {
			if f.RuleID != policy.RuleSupplyChainTemplateInjection {
				t.Fatalf("unexpected rule %s", f.RuleID)
			}
			gotLines = append(gotLines, f.Line)
		}
		wantLines := []int{10, 15, 16}
		if !slices.Equal(gotLines, wantLines) {
			t.Fatalf("CRLF folded lines = %v, want %v (findings=%+v)", gotLines, wantLines, res.ActiveFindings)
		}
	})

	t.Run("safe_env_binding_and_benign_expressions", func(t *testing.T) {
		t.Parallel()
		wf := `on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Check ${{ github.event.pull_request.title }}
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
          HEAD_REF: ${{ github.head_ref }}
        run: |
          printf '%s\n' "$PR_TITLE" "$HEAD_REF"
          echo "${{ github.sha }} ${{ github.repository }} ${{ github.event.pull_request.number }}"
          echo "${{ 'github.event.issue.title' }}"
          echo "${{ 'a}} github.event.issue.title' }}"
          echo "${{ format('field github.head_ref') }}"
          echo "${{ format('release={0}', github.event.pull_request.title == 'release') }}"
          echo "${{ format('{0}', contains(github.event.issue.body, 'ready')) }}"
          echo "${{ toJSON(github.head_ref != 'main') }}"
          echo "${{ github.event.pull_request.title == 'release' }}"
          echo "${{ github.head_ref != 'main' && github.event.issue.body != '' }}"
          echo "${{ !github.event.issue.title }}"
          echo "${{ github.head_ref == 'main' && 'prod' || 'staging' }}"
          if [ "${{ contains(github.event.issue.body, 'ready') }}" = "true" ]; then
            echo ready
          fi
`
		res := evalPackRules(t, model.PackSupplyChain, map[string][]byte{".github/workflows/safe.yml": []byte(wf)})
		if len(res.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings for safe env binding and boolean/literal expressions, got %+v", res.ActiveFindings)
		}
	})
}

func TestCheckoutPersistedCredentials(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		wf   string
		want int
	}{
		{
			name: "write_permission_job_missing_persist_credentials",
			wf:   "on: push\npermissions: {contents: read}\njobs:\n  release:\n    permissions: {contents: write}\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + scTestSHA1 + "\n      - run: echo release\n",
			want: 1,
		},
		{
			name: "readonly_job_with_third_party_step_missing_persist_credentials",
			wf:   "on: push\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + scTestSHA1 + "\n      - uses: third-party/tool@" + scTestSHA2 + "\n",
			want: 1,
		},
		{
			name: "readonly_job_with_upload_artifact_missing_persist_credentials",
			wf:   "on: push\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + scTestSHA1 + "\n      - uses: actions/upload-artifact@" + scTestSHA2 + "\n",
			want: 1,
		},
		{
			name: "write_permission_job_with_persist_credentials_false_clean",
			wf:   "on: push\npermissions: {contents: read}\njobs:\n  release:\n    permissions: {contents: write}\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + scTestSHA1 + "\n        with:\n          persist-credentials: false\n      - uses: third-party/tool@" + scTestSHA2 + "\n",
			want: 0,
		},
		{
			name: "readonly_job_with_first_party_setup_only_clean",
			wf:   "on: push\npermissions: {contents: read}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + scTestSHA1 + "\n      - uses: actions/setup-go@" + scTestSHA2 + "\n      - run: go test ./...\n",
			want: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := evalPackRules(t, model.PackSupplyChain, map[string][]byte{".github/workflows/ci.yml": []byte(tc.wf)})
			var hits []model.Finding
			for _, f := range res.ActiveFindings {
				if f.RuleID == policy.RuleSupplyChainPersistedCredentials {
					hits = append(hits, f)
					if f.Severity != model.SeverityWarning {
						t.Errorf("LATIS-SC-007 severity = %s, want warning", f.Severity)
					}
				}
			}
			if len(hits) != tc.want {
				t.Fatalf("got %d LATIS-SC-007 findings, want %d (all=%+v)", len(hits), tc.want, res.ActiveFindings)
			}
		})
	}
}

func TestAgentSecCITriggerRefinements(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		wf   string
		want int
	}{
		{
			name: "schedule_and_dispatch_job_if_guard_skips_issue_comment",
			wf: `on:
  issue_comment:
    types: [created]
  schedule:
    - cron: '0 0 * * *'
  workflow_dispatch:
permissions:
  issues: write
jobs:
  nightly:
    if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'
    runs-on: ubuntu-latest
    steps:
      - run: echo triage
`,
			want: 0,
		},
		{
			name: "maintainer_author_association_guard_allows_claude_comment_job",
			wf: `on:
  issue_comment:
    types: [created]
permissions:
  contents: write
  pull-requests: write
jobs:
  assist:
    if: |
      contains(github.event.comment.body, '@claude') &&
      (github.event.comment.author_association == 'OWNER' ||
       github.event.comment.author_association == 'MEMBER' ||
       github.event.comment.author_association == 'COLLABORATOR')
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@` + scTestSHA1 + `
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
`,
			want: 0,
		},
		{
			name: "fromjson_maintainer_list_guard_allows_job",
			wf: `on: issue_comment
permissions:
  issues: write
jobs:
  triage:
    if: contains(fromJSON('["OWNER", "MEMBER", "COLLABORATOR"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - run: echo triage
`,
			want: 0,
		},
		{
			name: "arbitrary_named_actor_not_trusted_without_policy",
			wf: `on: issue_comment
permissions:
  contents: write
jobs:
  bot:
    if: github.actor == 'release-maintainer'
    runs-on: ubuntu-latest
    steps:
      - run: codex exec "check"
`,
			want: 1,
		},
		{
			name: "issue_comment_repository_owner_actor_guard_allows_job",
			wf: `on: issue_comment
permissions:
  contents: write
jobs:
  bot:
    if: github.actor == github.repository_owner
    runs-on: ubuntu-latest
    steps:
      - run: codex exec "check"
`,
			want: 0,
		},
		{
			name: "triggering_actor_rerun_initiator_does_not_guard_issue_comment",
			wf: `on: issue_comment
permissions:
  contents: write
jobs:
  bot:
    if: github.triggering_actor == github.repository_owner
    runs-on: ubuntu-latest
    steps:
      - run: codex exec "check"
`,
			want: 1,
		},
		{
			name: "cross_event_issue_author_association_does_not_guard_issue_comment",
			wf: `on: issue_comment
permissions:
  contents: write
jobs:
  bot:
    if: github.event.issue.author_association == 'OWNER'
    runs-on: ubuntu-latest
    steps:
      - run: echo comment
`,
			want: 1,
		},
		{
			name: "cross_event_comment_author_association_does_not_guard_pull_request_target",
			wf: `on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    if: github.event.comment.author_association == 'OWNER'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
`,
			want: 1,
		},
		{
			name: "pull_request_target_pr_author_association_guard_allows_job",
			wf: `on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    if: github.event.pull_request.author_association == 'MEMBER'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
`,
			want: 0,
		},
		{
			name: "pull_request_target_repository_owner_actor_still_flagged",
			wf: `on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    if: github.actor == github.repository_owner
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
`,
			want: 1,
		},
		{
			name: "workflow_level_secret_inherited_by_pull_request_target_job",
			wf: `on: pull_request_target
permissions:
  contents: read
env:
  DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
jobs:
  notify:
    runs-on: ubuntu-latest
    steps:
      - run: printf '%s\n' "${{ github.event['pull_request']['title'] }}"
`,
			want: 1,
		},
		{
			name: "workflow_level_ai_secret_inherited_and_job_override_suppresses",
			wf: `on: pull_request_target
permissions:
  contents: read
env:
  ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
jobs:
  exposed:
    runs-on: ubuntu-latest
    steps:
      - run: echo run
  overridden_at_job:
    env:
      ANTHROPIC_API_KEY: ""
    runs-on: ubuntu-latest
    steps:
      - run: echo safe
  overridden_at_step:
    runs-on: ubuntu-latest
    steps:
      - env:
          ANTHROPIC_API_KEY: ""
        run: echo safe
`,
			want: 1,
		},
		{
			name: "pull_request_target_boolean_comparison_not_treated_as_untrusted_data",
			wf: `on: pull_request_target
permissions:
  contents: read
env:
  DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title == 'release' }}"
      - run: echo "${{ format('release={0}', github.event.pull_request.title == 'release') }}"
`,
			want: 0,
		},
		{
			name: "pull_request_target_bracket_index_checkout_and_secrets_flagged",
			wf: `on: pull_request_target
permissions:
  contents: read
jobs:
  checkout_sha:
    permissions:
      contents: write
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          ref: ${{ github['event']['pull_request']['head']['sha'] }}
          persist-credentials: false
  checkout_repo:
    permissions:
      contents: write
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          repository: ${{ github['event']['pull_request']['head']['repo']['full_name'] }}
          persist-credentials: false
  bracket_secret_data:
    env:
      DEPLOY_TOKEN: ${{ secrets['DEPLOY_TOKEN'] }}
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ format('x}} {0}', github.event.pull_request.title) }}"
  bracket_ai_secret:
    env:
      AI_KEY: ${{ secrets['ANTHROPIC_API_KEY'] }}
    runs-on: ubuntu-latest
    steps:
      - run: echo run
  compound_secret_expr:
    env:
      TOKEN: ${{ secrets.DEPLOY_TOKEN || github.token }}
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
`,
			want: 5,
		},
		{
			name: "pull_request_target_quoted_literal_checkout_and_secret_strings_clean",
			wf: `on: pull_request_target
permissions:
  contents: read
env:
  DEPLOY_TOKEN: ${{ 'secrets.DEPLOY_TOKEN' }}
jobs:
  safe_checkout:
    permissions:
      contents: write
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          ref: ${{ 'github.event.pull_request.head.sha' }}
          repository: ${{ 'github.event.pull_request.head.repo.full_name' }}
          persist-credentials: false
  safe_literal_secret:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
`,
			want: 0,
		},
		{
			name: "nested_secrets_property_not_treated_as_secrets_context",
			wf: `on: pull_request_target
permissions:
  contents: read
jobs:
  nested_step_output:
    runs-on: ubuntu-latest
    steps:
      - env:
          MODEL: ${{ steps.secrets.outputs.openai_model }}
          ALT_MODEL: ${{ steps['secrets'].outputs.openai_model }}
        run: echo "${{ github.event.pull_request.title }}"
  real_dot_secret:
    runs-on: ubuntu-latest
    steps:
      - env:
          API_KEY: ${{ secrets.API_KEY }}
        run: echo "${{ github.event.pull_request.title }}"
  real_bracket_secret:
    runs-on: ubuntu-latest
    steps:
      - env:
          API_KEY: ${{ secrets['API_KEY'] }}
        run: echo "${{ github.event.pull_request.title }}"
`,
			want: 2,
		},
		{
			name: "bypass_or_branch_allows_issue_comment_still_flagged",
			wf: `on:
  issue_comment:
  schedule:
    - cron: '0 0 * * *'
permissions:
  issues: write
jobs:
  triage:
    if: github.event_name == 'schedule' || github.event_name == 'issue_comment'
    runs-on: ubuntu-latest
    steps:
      - run: echo triage
`,
			want: 1,
		},
		{
			name: "contributor_association_or_negation_still_flagged",
			wf: `on: issue_comment
permissions:
  contents: write
jobs:
  a:
    if: github.event.comment.author_association == 'OWNER' || github.event.comment.author_association == 'CONTRIBUTOR'
    runs-on: ubuntu-latest
    steps:
      - run: echo a
  b:
    if: !(github.event.comment.author_association == 'OWNER')
    runs-on: ubuntu-latest
    steps:
      - run: echo b
`,
			want: 2,
		},
		{
			name: "dec2026_benign_pull_request_target_labeler_clean",
			wf: `on:
  pull_request_target:
    types: [opened, synchronize]
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@` + scTestSHA1 + `
`,
			want: 0,
		},
		{
			name: "pull_request_target_head_checkout_with_write_flagged",
			wf: `on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - run: make test
`,
			want: 1,
		},
		{
			name: "pull_request_target_head_checkout_same_repo_guard_clean",
			wf: `on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
`,
			want: 0,
		},
		{
			name: "pull_request_target_untrusted_pr_data_with_secret_flagged",
			wf: `on: pull_request_target
permissions:
  contents: read
jobs:
  notify:
    runs-on: ubuntu-latest
    steps:
      - env:
          WEBHOOK_TOKEN: ${{ secrets.DEPLOY_HOOK_TOKEN }}
        run: printf '%s\n' "${{ github.event.pull_request.title }}"
`,
			want: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := evalPackRules(t, model.PackAgentSec, map[string][]byte{".github/workflows/ci.yml": []byte(tc.wf)})
			got := len(matchingAgentSecFindings(res.ActiveFindings, policy.RuleAgentSecCITrigger))
			if got != tc.want {
				t.Fatalf("got %d LATIS-AGENT-005 findings, want %d (%+v)", got, tc.want, res.ActiveFindings)
			}
		})
	}
}

func TestSupplyChain2026RealRepoPatterns(t *testing.T) {
	t.Parallel()

	t.Run("python_sdk_self_ref_precommit_and_claude_workflow", func(t *testing.T) {
		t.Parallel()
		files := map[string][]byte{
			".github/workflows/main.yml":   []byte("on: push\npermissions: {contents: read}\njobs:\n  test:\n    uses: $/.github/workflows/test.yml\n"),
			".pre-commit-config.yaml":      []byte("repos:\n  - repo: https://github.com/pre-commit/pre-commit-hooks\n    rev: v5.0.0\n  - repo: local\n    hooks:\n      - id: pytest\n"),
			".github/workflows/claude.yml": []byte("on: issue_comment\npermissions: {contents: write, pull-requests: write}\njobs:\n  claude:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@" + scTestSHA1 + "\n        with:\n          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}\n"),
		}
		scRes := evalPackRules(t, model.PackSupplyChain, files)
		var sc001Files []string
		for _, f := range scRes.ActiveFindings {
			if f.RuleID == policy.RuleSupplyChainUnpinnedAction {
				sc001Files = append(sc001Files, f.File)
			}
		}
		if !slices.Equal(sc001Files, []string{".pre-commit-config.yaml"}) {
			t.Fatalf("expected LATIS-SC-001 only on .pre-commit-config.yaml (not $/ self-ref), got %v", sc001Files)
		}
		agRes := evalPackRules(t, model.PackAgentSec, files)
		if got := len(matchingAgentSecFindings(agRes.ActiveFindings, policy.RuleAgentSecCITrigger)); got != 1 {
			t.Fatalf("expected 1 LATIS-AGENT-005 on unguarded claude.yml, got %d", got)
		}
	})

	t.Run("fastmcp_npx_github_and_precommit", func(t *testing.T) {
		t.Parallel()
		files := map[string][]byte{
			".github/workflows/ts-conformance-nightly.yml": []byte("on: schedule\npermissions: {contents: read}\njobs:\n  conformance:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx -y github:modelcontextprotocol/conformance --suite server\n      - run: npx -y github:modelcontextprotocol/conformance#" + scTestSHA1 + " --suite client\n"),
			".pre-commit-config.yaml":                      []byte("repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n    rev: v0.8.0\n"),
		}
		res := evalPackRules(t, model.PackSupplyChain, files)
		want := []model.RuleID{policy.RuleSupplyChainUnsafeRemoteExec, policy.RuleSupplyChainUnpinnedAction}
		if got := findingRuleIDs(res.ActiveFindings); !slices.Equal(got, want) {
			t.Fatalf("fastmcp pattern: got %v, want %v", got, want)
		}
	})

	t.Run("cli_scheduled_triage_aw_lock_and_nested_prompts", func(t *testing.T) {
		t.Parallel()
		files := map[string][]byte{
			".github/aw/actions-lock.json":                              []byte(`{"containers":{"build":{"image":"alpine"},"lint":{"image":"golang:1.27"}}}`),
			".github/workflows/scripts/spam-detection/eval-prompts.yml": []byte("text: |\n  GH_TOKEN: TOKEN\n"),
			".github/workflows/triage-scheduled-tasks.yml": []byte(`on:
  issue_comment:
    types: [created]
  schedule:
    - cron: '0 6 * * *'
permissions:
  issues: write
jobs:
  scheduled:
    if: github.event_name == 'schedule'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + scTestSHA1 + `
        with:
          persist-credentials: false
      - run: echo scheduled
`),
		}
		agRes := evalPackRules(t, model.PackAgentSec, files)
		if len(agRes.ActiveFindings) != 0 {
			t.Fatalf("cli agent-sec pattern should have 0 findings, got %+v", agRes.ActiveFindings)
		}
		scRes := evalPackRules(t, model.PackSupplyChain, files)
		for _, f := range scRes.ActiveFindings {
			if f.RuleID == policy.RuleSupplyChainUnpinnedImage || f.RuleID == policy.RuleSupplyChainTokenExposure || f.RuleID == policy.RuleSupplyChainPersistedCredentials {
				t.Fatalf("unexpected supply-chain finding on cli pattern: %+v", f)
			}
		}
	})

	t.Run("servers_template_injection_and_persisted_creds", func(t *testing.T) {
		t.Parallel()
		files := map[string][]byte{
			".github/workflows/python.yml": []byte("on: pull_request\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + scTestSHA1 + "\n      - uses: astral-sh/setup-uv@" + scTestSHA2 + "\n      - run: echo \"branch=${{ github.head_ref }}\"\n"),
		}
		res := evalPackRules(t, model.PackSupplyChain, files)
		want := []model.RuleID{policy.RuleSupplyChainPersistedCredentials, policy.RuleSupplyChainTemplateInjection}
		if got := findingRuleIDs(res.ActiveFindings); !slices.Equal(got, want) {
			t.Fatalf("servers pattern: got %v, want %v", got, want)
		}
	})

	t.Run("mcp_go_unpinned_action_remediated_by_actions_lock_and_persist_false", func(t *testing.T) {
		t.Parallel()
		wf := "on: push\npermissions: {contents: read}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: golangci/golangci-lint-action@v6\n"
		before := evalPackRules(t, model.PackSupplyChain, map[string][]byte{".github/workflows/ci.yml": []byte(wf)})
		wantBefore := []model.RuleID{policy.RuleSupplyChainUnpinnedAction, policy.RuleSupplyChainPersistedCredentials, policy.RuleSupplyChainUnpinnedAction}
		if got := findingRuleIDs(before.ActiveFindings); !slices.Equal(got, wantBefore) {
			t.Fatalf("mcp-go before: got %v, want %v", got, wantBefore)
		}
		wfHardened := strings.Replace(wf, "- uses: actions/checkout@v4\n", "- uses: actions/checkout@v4\n        with:\n          persist-credentials: false\n", 1)
		lock := "version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\n    - 'golangci/golangci-lint-action@v6'\ndependencies:\n  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + scTestSHA1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n  'golangci/golangci-lint-action@v6':\n    ref: 'v6'\n    commit: 'sha1-" + scTestSHA2 + "'\n    owner_id: 56522460\n    repo_id: 215609172\n"
		after := evalPackRules(t, model.PackSupplyChain, map[string][]byte{
			".github/workflows/ci.yml":       []byte(wfHardened),
			".github/workflows/actions.lock": []byte(lock),
		})
		if len(after.ActiveFindings) != 0 {
			t.Fatalf("mcp-go after lock+persist-credentials: expected 0 findings, got %+v", after.ActiveFindings)
		}
	})
}

func TestAuditScopeUpgradeReevaluatesSupplyChainAndAgentSec(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	wfDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o750); err != nil {
		t.Fatal(err)
	}
	preCommit := []byte("repos:\n  - repo: https://github.com/pre-commit/pre-commit-hooks\n    rev: v5.0.0\n")
	workflow := []byte("on: pull_request_target\n" +
		"permissions: {contents: read}\n" +
		"env:\n" +
		"  DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}\n" +
		"jobs:\n" +
		"  ci:\n" +
		"    runs-on: ubuntu-latest\n" +
		"    steps:\n" +
		"      - uses: actions/checkout@" + scTestSHA1 + "\n" +
		"      - uses: third-party/tool@" + scTestSHA2 + "\n" +
		"      - run: printf '%s\\n' \"${{ github.event.pull_request.title }}\"\n")

	if err := os.WriteFile(filepath.Join(repo, ".pre-commit-config.yaml"), preCommit, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), workflow, 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed a base-era audit ledger marking both files clean under the previous scope keys.
	ledger := policy.NewAuditStateLedger()
	for _, scope := range []string{"nsa-hybrid-2026+supply-chain-v1", "nsa-hybrid-2026+all-v3", "nsa-hybrid-2026+agent-sec"} {
		for rel, data := range map[string][]byte{
			".pre-commit-config.yaml":  preCommit,
			".github/workflows/ci.yml": workflow,
		} {
			if err := ledger.RecordFile(policy.AuditedFileRecord{
				File:          rel,
				ContentSHA256: policy.ContentSHA256(data),
				Policy:        scope,
				Clean:         true,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := ledger.Save(repo); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		pack      model.PackID
		wantRules []model.RuleID
	}{
		{
			pack: model.PackSupplyChain,
			wantRules: []model.RuleID{
				policy.RuleSupplyChainPersistedCredentials,
				policy.RuleSupplyChainTemplateInjection,
				policy.RuleSupplyChainUnpinnedAction,
			},
		},
		{
			pack: model.PackAll,
			wantRules: []model.RuleID{
				policy.RuleAgentSecCITrigger,
				policy.RuleSupplyChainPersistedCredentials,
				policy.RuleSupplyChainTemplateInjection,
				policy.RuleSupplyChainUnpinnedAction,
			},
		},
		{
			pack:      model.PackAgentSec,
			wantRules: []model.RuleID{policy.RuleAgentSecCITrigger},
		},
	} {
		t.Run(string(tc.pack), func(t *testing.T) {
			pol, err := policy.Default("")
			if err != nil {
				t.Fatal(err)
			}
			pol.Pack = tc.pack
			res, err := ScanRepoWithOptions(t.Context(), repo, pol, ScanOptions{UseAuditState: true})
			if err != nil {
				t.Fatal(err)
			}
			if res.AuditSkipped != 0 {
				t.Fatalf("pack %s skipped %d files from stale base-era audit scope", tc.pack, res.AuditSkipped)
			}
			got := findingRuleIDs(res.ActiveFindings)
			for _, want := range tc.wantRules {
				if !slices.Contains(got, want) {
					t.Fatalf("pack %s missing %s (got=%v)", tc.pack, want, got)
				}
			}
		})
	}
}
