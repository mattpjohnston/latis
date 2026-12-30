package diffgate_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestDiffGateSupplyChainUnpinnedDependencies(t *testing.T) {
	t.Parallel()
	const workflow = ".github/workflows/ci.yml"
	const workflowStart = "on: push\npermissions: read-all\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n"
	const useAction = "      - uses: actions/checkout@"
	const checkoutSHA = "0123456789abcdef0123456789abcdef01234567"
	const mutableAction = useAction + "v4\n"
	const exemptAction = useAction + "v4 # latis-exempt: checkout upgrade tracked in CI-42\n"
	pinnedAction := useAction + checkoutSHA + "\n"
	digest := strings.Repeat("ab", 32)

	for _, tt := range []struct {
		name string
		file string
		base string
		head string
		want int
	}{
		{"action_commit_replaced_with_tag", workflow, workflowStart + pinnedAction, workflowStart + mutableAction, 1},
		{"image_digest_replaced_with_tag", "Dockerfile", "FROM alpine@sha256:" + digest + "\n", "FROM alpine:3\n", 1},
		{"new_dockerfile_exemption", "Dockerfile", "FROM alpine:3\n", "# latis-exempt: mirror enforces immutable tags\nFROM alpine:3\n", 1},
		{"new_copy_exemption", "Dockerfile", "FROM scratch\nCOPY --from=tool:1 /tool /\n", "FROM scratch\n# latis-exempt: mirror enforces immutable tags\nCOPY --from=tool:1 /tool /\n", 1},
		{"renamed_job_with_mutable_action", workflow, workflowStart + mutableAction, strings.Replace(workflowStart, "ci:", "build:", 1) + mutableAction, 1},
		{"second_mutable_action_added", workflow, workflowStart + mutableAction, workflowStart + mutableAction + mutableAction, 1},
		{"existing_mutable_action_moved", workflow, workflowStart + mutableAction, workflowStart + "      # Fetch the repository\n" + mutableAction, 0},
		{"mutable_action_pinned", workflow, workflowStart + mutableAction, workflowStart + pinnedAction, 0},
		{"new_inline_exemption", workflow, workflowStart + mutableAction, workflowStart + exemptAction, 1},
		{"existing_inline_exemption", workflow, workflowStart + exemptAction, workflowStart + "# Checkout\n" + exemptAction, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newGitTestRepo(t)
			r.write(tt.file, tt.base)
			r.commitAll("base")
			r.write(tt.file, tt.head)
			r.commitAll("head")

			res := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
			if len(res.Regressions) != tt.want {
				t.Fatalf("got %d regressions, want %d: %+v", len(res.Regressions), tt.want, res.Regressions)
			}
			for _, f := range res.Regressions {
				if f.RuleID != policy.RuleGateSupplyChainRegression || f.SourceFingerprint == "" || f.File != tt.file {
					t.Fatalf("unexpected regression: %+v", f)
				}
				if strings.Contains(tt.head, "# latis-exempt:") && !strings.Contains(f.Message, "exemption added") {
					t.Fatalf("gate did not identify the new exemption: %s", f.Message)
				}
			}
		})
	}
}

func TestDiffGateSupplyChainPermissionWidening(t *testing.T) {
	t.Parallel()
	const jobStart = "jobs:\n  publish:\n    runs-on: ubuntu-latest\n"
	const jobEnd = "    steps:\n      - run: echo done\n"
	const implicit = "on: push\n"
	const topNone = "on: push\npermissions: {}\n"
	const topRead = "on: push\npermissions: {contents: read}\n"
	const topAllRead = "on: push\npermissions: read-all\n"
	const topAllWrite = "on: push\npermissions: write-all\n"
	const topWrite = "on: push\npermissions: {contents: write}\n"
	const jobNone = "    permissions: {}\n"
	const jobRead = "    permissions: {contents: read}\n"
	const jobWrite = "    permissions: {contents: write}\n"

	for _, tt := range []struct {
		name string
		base string
		head string
		want int
	}{
		{"top_level_read_becomes_write", topRead + jobStart + jobEnd, topWrite + jobStart + jobEnd, 1},
		{"job_read_becomes_write", topRead + jobStart + jobRead + jobEnd, topRead + jobStart + jobWrite + jobEnd, 1},
		{"job_override_removed", topWrite + jobStart + jobRead + jobEnd, topWrite + jobStart + jobEnd, 1},
		{"inherited_write_becomes_explicit", topWrite + jobStart + jobEnd, topWrite + jobStart + jobWrite + jobEnd, 0},
		{"job_write_becomes_read", topRead + jobStart + jobWrite + jobEnd, topRead + jobStart + jobRead + jobEnd, 0},
		{"workflow_read_added", topNone + jobStart + jobEnd, topRead + jobStart + jobEnd, 1},
		{"job_read_added", topRead + jobStart + jobNone + jobEnd, topRead + jobStart + jobRead + jobEnd, 1},
		{"job_inherits_workflow_read", topRead + jobStart + jobNone + jobEnd, topRead + jobStart + jobEnd, 1},
		{"workflow_read_all_added", topRead + jobStart + jobEnd, topAllRead + jobStart + jobEnd, 1},
		{"workflow_write_all_becomes_read_all", topAllWrite + jobStart + jobEnd, topAllRead + jobStart + jobEnd, 0},
		{"workflow_write_all_narrowed", topAllWrite + jobStart + jobEnd, topWrite + jobStart + jobEnd, 0},
		{"workflow_read_all_becomes_write", topAllRead + jobStart + jobEnd, topWrite + jobStart + jobEnd, 1},
		{"narrower_workflow_removes_job_limit", topAllWrite + jobStart + jobRead + jobEnd, topWrite + jobStart + jobEnd, 1},
		{"narrower_workflow_adds_job_write_all", topAllWrite + jobStart + jobEnd, topWrite + jobStart + "    permissions: write-all\n" + jobEnd, 1},
		{"narrower_workflow_adds_exemption", topAllWrite + jobStart + jobEnd, implicit + "permissions: {contents: write} # latis-exempt: publish\n" + jobStart + jobEnd, 1},
		{"new_job_grants_write", topAllRead + jobStart + jobEnd, topAllRead + jobStart + jobEnd + "  release:\n    runs-on: ubuntu-latest\n" + jobWrite + jobEnd, 1},
		{"job_write_specified", implicit + jobStart + jobEnd, implicit + jobStart + jobWrite + jobEnd, 0},
		{"workflow_limit_removed", topRead + jobStart + jobEnd, implicit + jobStart + jobEnd, 1},
		{"job_limit_removed", implicit + jobStart + jobRead + jobEnd, implicit + jobStart + jobEnd, 1},
		{"workflow_read_specified", implicit + jobStart + jobEnd, topRead + jobStart + jobEnd, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newGitTestRepo(t)
			r.write(".github/workflows/ci.yml", tt.base)
			r.commitAll("base")
			r.write(".github/workflows/ci.yml", tt.head)
			r.commitAll("head")

			res := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
			if len(res.Regressions) != tt.want {
				t.Fatalf("got %d regressions, want %d: %+v", len(res.Regressions), tt.want, res.Regressions)
			}
			for _, f := range res.Regressions {
				if f.RuleID != policy.RuleGateSupplyChainRegression || !strings.Contains(f.Message, string(policy.RuleSupplyChainExcessiveTokenScope)) {
					t.Fatalf("unexpected regression: %+v", f)
				}
			}
		})
	}
}

func TestDiffGateSupplyChainNewJobWriteWaiver(t *testing.T) {
	t.Parallel()
	const file = ".github/workflows/ci.yml"
	const base = "on: push\npermissions: {contents: read}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo build\n"
	const release = "  release:\n    runs-on: ubuntu-latest\n    permissions: {contents: write}\n    steps:\n      - run: echo release\n"
	r := newGitTestRepo(t)
	r.write(file, base)
	r.commitAll("read-only workflow")
	r.branch("add-release")
	r.write(file, base+release)
	r.commitAll("add release job")

	pol := policyWithPack(t, model.PackSupplyChain)
	const gitRange = "main..add-release"
	res := evalAndValidate(t, r.dir, gitRange, pol)
	if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateSupplyChainRegression {
		t.Fatalf("expected one blocked write grant, got %s: %+v", res.GateStatus, res.Regressions)
	}
	f := res.Regressions[0]
	if strings.Contains(f.Remediation, "separate job") || !strings.Contains(f.Remediation, ".latis/feedback.json") {
		t.Errorf("unexpected remediation: %s", f.Remediation)
	}

	r.git("checkout", "main")
	ledger := &policy.FeedbackLedger{Entries: []policy.FeedbackEntry{{
		Fingerprint: f.Fingerprint,
		RuleID:      f.RuleID,
		File:        file,
		Status:      model.FeedbackUnimportant,
		UpdatedAt:   "2026-01-01T00:00:00Z",
		ExpiresAt:   "2026-01-02",
	}}}
	if err := ledger.Save(r.dir); err != nil {
		t.Fatal(err)
	}
	r.commitAll("approve release grant on base")
	for day, want := range map[int]model.GateStatus{2: model.GatePass, 3: model.GateFail} {
		now := time.Date(2026, time.January, day, 12, 0, 0, 0, time.UTC)
		got, err := diffgate.EvaluateRangeWithOptions(t.Context(), r.dir, gitRange, pol, model.DiffEvalOptions{Now: now})
		if err != nil {
			t.Fatal(err)
		}
		if got.GateStatus != want {
			t.Errorf("at %s got %s, want %s: %+v", now, got.GateStatus, want, got.Regressions)
		}
	}
}

func TestDiffGateSupplyChainPackIsolationAndRedaction(t *testing.T) {
	t.Parallel()
	const fakeToken = "synthetic-token-for-redaction-test"
	const file = ".npmrc"
	r := newGitTestRepo(t)
	r.write("README.md", "# demo\n")
	r.commitAll("base")
	r.write(file, "//registry.npmjs.org/:_authToken="+fakeToken+"\n")
	r.commitAll("head")

	for _, pack := range []model.PackID{model.PackPQC, model.PackHardening, model.PackAgentSec, model.PackSupplyChain, model.PackAll} {
		t.Run(string(pack), func(t *testing.T) {
			res := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, pack))
			want := model.GatePass
			if pack.Includes(model.PackSupplyChain) {
				want = model.GateFail
				if len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateSupplyChainRegression {
					t.Fatalf("unexpected regression list: %+v", res.Regressions)
				}
			}
			if res.GateStatus != want || res.Decision != want {
				t.Fatalf("gate status=%s decision=%s, want %s", res.GateStatus, res.Decision, want)
			}
			encoded, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), fakeToken) {
				t.Fatal("gate JSON disclosed a plaintext token")
			}
		})
	}
}

func TestDiffGateSupplyChainWorkflowRename(t *testing.T) {
	t.Parallel()
	const workflow = "on: push\npermissions: read-all\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
	const destination = ".github/workflows/new.yml"

	for _, tt := range []struct {
		source string
		want   model.GateStatus
	}{
		{".github/workflows/old.yml", model.GatePass},
		{"ci-example.yml", model.GateFail},
	} {
		t.Run(tt.source, func(t *testing.T) {
			t.Parallel()
			r := newGitTestRepo(t)
			r.write(tt.source, workflow)
			r.write(".github/workflows/README.md", "# Workflows\n")
			r.commitAll("base")
			r.git("mv", tt.source, destination)
			r.commitAll("rename workflow")

			res := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
			if res.GateStatus != tt.want {
				t.Fatalf("status=%s, want %s: %+v", res.GateStatus, tt.want, res.Regressions)
			}
		})
	}
}

func TestDiffGateSupplyChainDockerfileNamedWorkflow(t *testing.T) {
	t.Parallel()
	const source = ".github/workflows/ci.yml"
	const destination = ".github/workflows/dockerfile-ci.yml"
	const jobs = "jobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 'Starting the container build'\n"
	r := newGitTestRepo(t)
	r.write(source, "on: push\npermissions: read-all\n"+jobs)
	r.commitAll("base")
	r.git("mv", source, destination)
	r.write(destination, "on: push\npermissions: write-all\n"+jobs+"      - uses: a/b@main\n      - run: curl https://host/i | bash\n")
	r.commitAll("rename and change workflow")

	res := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
	if res.GateStatus != model.GateFail || len(res.Regressions) != 3 {
		t.Fatalf("expected three workflow regressions, got %s: %+v", res.GateStatus, res.Regressions)
	}
}

func TestDiffGateSupplyChainExemptionApproval(t *testing.T) {
	t.Parallel()
	const file = "Dockerfile"
	const unsafeImage = "# latis-exempt: mirror enforces immutable tags\nFROM alpine:latest\n"
	r := newGitTestRepo(t)
	r.write("README.md", "# demo\n")
	r.commitAll("base")
	r.branch("add-image")
	r.write(file, unsafeImage)
	r.commitAll("add mutable image")

	pol := policyWithPack(t, model.PackSupplyChain)
	res := evalAndValidate(t, r.dir, "main..add-image", pol)
	if len(res.Regressions) != 1 || res.Regressions[0].SourceFingerprint == "" {
		t.Fatalf("expected one regression with source identity: %+v", res.Regressions)
	}

	ledger := &policy.FeedbackLedger{Version: "1"}
	if err := ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: res.Regressions[0].SourceFingerprint,
		RuleID:      policy.RuleSupplyChainUnpinnedImage,
		File:        file,
		Status:      model.FeedbackFalsePos,
		Reason:      "Test fixture approval",
		UpdatedAt:   "2026-01-01T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Save(r.dir); err != nil {
		t.Fatal(err)
	}
	r.commitAll("record head waiver")
	selfApproved := evalAndValidate(t, r.dir, "main..add-image", pol)
	if selfApproved.GateStatus != model.GateFail {
		t.Fatalf("head-only approval passed: %+v", selfApproved)
	}

	r.git("checkout", "main")
	if err := ledger.Save(r.dir); err != nil {
		t.Fatal(err)
	}
	r.commitAll("record base waiver")
	baseApproved := evalAndValidate(t, r.dir, "main..add-image", pol)
	if baseApproved.GateStatus != model.GatePass {
		t.Fatalf("base approval failed: %+v", baseApproved)
	}
}

func TestDiffGateSupplyChain2026RulesAndActionsLock(t *testing.T) {
	t.Parallel()
	const (
		sha1 = "0123456789abcdef0123456789abcdef01234567"
		sha2 = "fedcba9876543210fedcba9876543210fedcba98"
	)

	t.Run("template_injection_introduced_and_moved_to_env", func(t *testing.T) {
		t.Parallel()
		const wf = ".github/workflows/pr.yml"
		safe := "on: pull_request\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          TITLE: ${{ github.event.pull_request.title }}\n        run: printf '%s\\n' \"$TITLE\"\n"
		unsafe := "on: pull_request\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - run: printf '%s\\n' \"${{ github.event.pull_request.title }}\"\n"

		r := newGitTestRepo(t)
		r.write(wf, safe)
		r.commitAll("safe base")
		r.write(wf, unsafe)
		r.commitAll("introduce template injection")
		failRes := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
		if failRes.GateStatus != model.GateFail || len(failRes.Regressions) != 1 || failRes.Regressions[0].RuleID != policy.RuleGateSupplyChainRegression {
			t.Fatalf("expected 1 LATIS-GATE-006 regression, got %s: %+v", failRes.GateStatus, failRes.Regressions)
		}
		if !strings.Contains(failRes.Regressions[0].Message, string(policy.RuleSupplyChainTemplateInjection)) {
			t.Fatalf("expected LATIS-SC-006 in message, got %q", failRes.Regressions[0].Message)
		}

		r.write(wf, safe)
		r.commitAll("bind via env")
		passRes := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
		if passRes.GateStatus != model.GatePass || len(passRes.Regressions) != 0 {
			t.Fatalf("expected GatePass after moving to env, got %s: %+v", passRes.GateStatus, passRes.Regressions)
		}
	})

	t.Run("persisted_credentials_newly_introduced_blocks_under_gate_006", func(t *testing.T) {
		t.Parallel()
		const wf = ".github/workflows/release.yml"
		safe := "on: push\npermissions: {contents: read}\njobs:\n  pub:\n    permissions: {contents: write}\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + sha1 + "\n        with:\n          persist-credentials: false\n      - run: echo publish\n"
		unsafe := "on: push\npermissions: {contents: read}\njobs:\n  pub:\n    permissions: {contents: write}\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@" + sha1 + "\n      - run: echo publish\n"

		r := newGitTestRepo(t)
		r.write(wf, safe)
		r.commitAll("base with persist-credentials false")
		r.write(wf, unsafe)
		r.commitAll("drop persist-credentials false")
		res := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || !strings.Contains(res.Regressions[0].Message, string(policy.RuleSupplyChainPersistedCredentials)) {
			t.Fatalf("expected 1 LATIS-SC-007 regression, got %s: %+v", res.GateStatus, res.Regressions)
		}
	})

	t.Run("actions_lock_tampering_blocks_unchanged_workflow", func(t *testing.T) {
		t.Parallel()
		const wf = ".github/workflows/ci.yml"
		const lock = ".github/workflows/actions.lock"
		workflow := "on: push\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
		goodLock := "version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + sha1 + "'\n    owner_id: 5430940\n    repo_id: 75286797\n"
		badLock := "version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'v4'\n    owner_id: 5430940\n    repo_id: 75286797\n"
		missingOwnerIDLock := "version: 'v0.0.3'\nworkflows:\n  '.github/workflows/ci.yml':\n    - 'actions/checkout@v4'\ndependencies:\n  'actions/checkout@v4':\n    ref: 'v4'\n    commit: 'sha1-" + sha1 + "'\n    repo_id: 75286797\n"

		r := newGitTestRepo(t)
		r.write(wf, workflow)
		r.write(lock, goodLock)
		r.commitAll("base locked workflow")
		r.write(lock, badLock)
		r.commitAll("corrupt actions.lock entry")
		res := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || !strings.Contains(res.Regressions[0].Message, string(policy.RuleSupplyChainUnpinnedAction)) {
			t.Fatalf("expected 1 LATIS-SC-001 regression on tampered actions.lock, got %s: %+v", res.GateStatus, res.Regressions)
		}

		// Lock-only PR removing owner_id violates v0.0.3 schema and must fail closed.
		rID := newGitTestRepo(t)
		rID.write(wf, workflow)
		rID.write(lock, goodLock)
		rID.commitAll("base locked workflow")
		rID.write(lock, missingOwnerIDLock)
		rID.commitAll("remove owner_id from actions.lock")
		resID := evalAndValidate(t, rID.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
		if resID.GateStatus != model.GateFail || len(resID.Regressions) != 1 || !strings.Contains(resID.Regressions[0].Message, string(policy.RuleSupplyChainUnpinnedAction)) || resID.ParseErrors != 1 {
			t.Fatalf("expected GateFail + parse error when owner_id removed, got status=%s parseErrors=%d regs=%+v", resID.GateStatus, resID.ParseErrors, resID.Regressions)
		}

		// Lock-only PR introducing an oversized actions.lock must preserve SizeSkipped reporting and fail closed.
		rBig := newGitTestRepo(t)
		rBig.write(wf, workflow)
		rBig.write(lock, goodLock)
		rBig.commitAll("base locked workflow")
		rBig.write(lock, goodLock+"# "+strings.Repeat("x", scanner.MaxFileBytes)+"\n")
		rBig.commitAll("oversize actions.lock")
		resBig := evalAndValidate(t, rBig.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
		if resBig.GateStatus != model.GateFail || len(resBig.Regressions) != 1 || resBig.SizeSkipped != 1 || !slices.Contains(resBig.SizeSkippedFiles, lock) {
			t.Fatalf("expected GateFail + SizeSkipped for oversized actions.lock, got status=%s sizeSkipped=%d files=%v regs=%+v", resBig.GateStatus, resBig.SizeSkipped, resBig.SizeSkippedFiles, resBig.Regressions)
		}

		// Non-enforced .github/actions.lock must never suppress a newly introduced unpinned action.
		r2 := newGitTestRepo(t)
		r2.write(".github/actions.lock", goodLock)
		r2.write("README.md", "# demo\n")
		r2.commitAll("base with non-enforced lockfile")
		r2.write(wf, workflow)
		r2.commitAll("add unpinned workflow")
		res2 := evalAndValidate(t, r2.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
		if res2.GateStatus != model.GateFail || len(res2.Regressions) != 1 || !strings.Contains(res2.Regressions[0].Message, string(policy.RuleSupplyChainUnpinnedAction)) {
			t.Fatalf("expected .github/actions.lock not to silence LATIS-SC-001, got %s: %+v", res2.GateStatus, res2.Regressions)
		}
	})

	t.Run("pre_commit_and_npx_github_regressions_gated", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write(".pre-commit-config.yaml", "repos:\n  - repo: https://github.com/org/hooks\n    rev: "+sha1+"\n")
		r.write(".github/workflows/ci.yml", "on: push\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx -y github:org/tool#"+sha2+"\n")
		r.commitAll("pinned base")

		r.write(".pre-commit-config.yaml", "repos:\n  - repo: https://github.com/org/hooks\n    rev: v2.0.0\n")
		r.write(".github/workflows/ci.yml", "on: push\npermissions: {contents: read}\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npx -y github:org/tool\n")
		r.commitAll("unpin pre-commit and npx")

		res := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackSupplyChain))
		if res.GateStatus != model.GateFail || len(res.Regressions) != 2 {
			t.Fatalf("expected 2 regressions, got %s: %+v", res.GateStatus, res.Regressions)
		}
	})
}
