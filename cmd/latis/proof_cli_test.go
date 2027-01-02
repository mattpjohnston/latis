package main_test

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/sshdiff"
	"github.com/mattpjohnston/latis/internal/tofudiff"
)

func TestCLIProofRejectsRetiredSubcommands(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	for _, sub := range []string{"lrat", "smt-cert", "lean", "quint", "verus", "kani", "policy-diff"} {
		res := runLatis(t, tmp, "proof", sub)
		assertExitCode(t, res, 2)
		if !strings.Contains(res.stderr, "unknown proof subcommand") {
			t.Errorf("proof %s: expected unknown proof subcommand on stderr, got:\n%s", sub, res.stderr)
		}
	}
}

func TestCLIProofSSHDDiff(t *testing.T) {
	t.Parallel()
	if _, lookErr := exec.LookPath("sshd"); lookErr != nil {
		t.Skip("sshd binary not available on host")
	}

	tmp := t.TempDir()
	repo := filepath.Join(tmp, "ssh-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms curve25519-sha256\nPermitRootLogin no\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline sshd")

	mustGit("checkout", "-b", "pqc-good")
	writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nPermitRootLogin no\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "add hybrid ML-KEM KEX")

	mustGit("checkout", "main")
	mustGit("checkout", "-b", "root-regress")
	writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms curve25519-sha256\nPermitRootLogin yes\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "allow root login")
	mustGit("checkout", "main")

	// Clean PQC strengthening exits 0 (text + JSON).
	goodText := runLatis(t, tmp, "proof", "sshd-diff", repo, "--config", "ssh/sshd_config", "--base", "main", "--head", "pqc-good")
	assertExitCode(t, goodText, 0)
	if !strings.Contains(goodText.stdout, "PROVEN") {
		t.Fatalf("expected PROVEN in sshd-diff text output, got:\n%s", goodText.stdout)
	}

	goodJSON := runLatis(t, tmp, "proof", "sshd-diff", repo, "--config", "ssh/sshd_config", "--base", "main", "--head", "pqc-good", "--json")
	assertExitCode(t, goodJSON, 0)
	var goodParsed sshdiff.Result
	if err := json.Unmarshal([]byte(goodJSON.stdout), &goodParsed); err != nil {
		t.Fatalf("unmarshal good sshd-diff JSON: %v\n%s", err, goodJSON.stdout)
	}
	if goodParsed.Outcome != model.OutcomeProven || goodParsed.Obligation.Evidence.Kind != model.EvidenceReplayableObligation {
		t.Fatalf("unexpected good sshd-diff JSON: %+v", goodParsed)
	}

	// Regression exits 1 with disproven + counterexample.
	badJSON := runLatis(t, tmp, "proof", "sshd-diff", repo, "--config", "ssh/sshd_config", "--base", "main", "--head", "root-regress", "--json")
	assertExitCode(t, badJSON, 1)
	var badParsed sshdiff.Result
	if err := json.Unmarshal([]byte(badJSON.stdout), &badParsed); err != nil {
		t.Fatalf("unmarshal bad sshd-diff JSON: %v\n%s", err, badJSON.stdout)
	}
	if badParsed.Outcome != model.OutcomeDisproven || badParsed.Counterexample == nil {
		t.Fatalf("expected disproven with counterexample, got %+v", badParsed)
	}

	// Missing --config exits 2.
	assertExitCode(t, runLatis(t, tmp, "proof", "sshd-diff", repo), 2)
}

func TestCLIProofTofuDiffAndVerifyStepReplay(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	narrowJSON := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["0.0.0.0/0"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after_unknown":{}}}]}`
	widenJSON := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["0.0.0.0/0"]}]},"after_unknown":{}}}]}`
	unknownJSON := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443}]},"after_unknown":{"ingress":[{"cidr_blocks":true}]}}}]}`

	narrowPath := writeTestFile(t, tmp, "narrow.json", narrowJSON)
	widenPath := writeTestFile(t, tmp, "widen.json", widenJSON)
	unknownPath := writeTestFile(t, tmp, "unknown.json", unknownJSON)

	// Help returns exit 0.
	assertExitCode(t, runLatis(t, tmp, "help", "proof", "tofu-diff"), 0)

	// Missing required flags and missing file paths exit 2.
	assertExitCode(t, runLatis(t, tmp, "proof", "tofu-diff"), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "tofu-diff", "--base-plan", narrowPath), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "tofu-diff", "--plan", filepath.Join(tmp, "does-not-exist.json")), 2)

	// Narrow plan exits 0 (proven) in both text and JSON modes.
	goodText := runLatis(t, tmp, "proof", "tofu-diff", "--plan", narrowPath)
	assertExitCode(t, goodText, 0)
	if !strings.Contains(goodText.stdout, "OpenTofu plan diff: PROVEN") {
		t.Fatalf("unexpected tofu-diff text:\n%s", goodText.stdout)
	}
	goodJSON := runLatis(t, tmp, "proof", "tofu-diff", "--plan", narrowPath, "--json")
	assertExitCode(t, goodJSON, 0)
	var goodParsed tofudiff.Result
	if err := json.Unmarshal([]byte(goodJSON.stdout), &goodParsed); err != nil {
		t.Fatalf("unmarshal good tofu-diff JSON: %v\n%s", err, goodJSON.stdout)
	}
	if goodParsed.Outcome != model.OutcomeProven || goodParsed.Obligation.Evidence.Kind != model.EvidenceReplayableObligation {
		t.Fatalf("unexpected good tofu-diff result: %+v", goodParsed)
	}

	// Widened plan exits 1 (disproven) with counterexample.
	badJSON := runLatis(t, tmp, "proof", "tofu-diff", "--plan", widenPath, "--json")
	assertExitCode(t, badJSON, 1)
	var badParsed tofudiff.Result
	if err := json.Unmarshal([]byte(badJSON.stdout), &badParsed); err != nil {
		t.Fatalf("unmarshal bad tofu-diff JSON: %v\n%s", err, badJSON.stdout)
	}
	if badParsed.Outcome != model.OutcomeDisproven || badParsed.Counterexample == nil || !badParsed.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("unexpected bad tofu-diff result: %+v", badParsed)
	}

	// after_unknown exits 1 (unknown/incomplete_inputs).
	unkJSON := runLatis(t, tmp, "proof", "tofu-diff", "--plan", unknownPath, "--json")
	assertExitCode(t, unkJSON, 1)
	var unkParsed tofudiff.Result
	if err := json.Unmarshal([]byte(unkJSON.stdout), &unkParsed); err != nil {
		t.Fatalf("unmarshal unknown tofu-diff JSON: %v\n%s", err, unkJSON.stdout)
	}
	if unkParsed.Outcome != model.OutcomeUnknown || unkParsed.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("unexpected unknown tofu-diff result: %+v", unkParsed)
	}

	// Committed plan wired through verify-step --no-exec + receipt verify --replay --require-verified.
	repo := filepath.Join(tmp, "repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx.conf", cliReceiptBadNginx)
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline nginx")
	mustGit("checkout", "-b", "fix-tofu")
	writeTestFile(t, repo, "nginx.conf", cliReceiptGoodNginx)
	writeTestFile(t, repo, "infra/plan.json", narrowJSON)
	mustGit("add", ".")
	mustGit("commit", "-m", "harden nginx and attach tofu plan")
	mustGit("checkout", "main")

	rcptPath := filepath.Join(tmp, "tofu.receipt.json")
	vsRes := runLatis(t, tmp,
		"verify-step", repo,
		"--pack", "hardening",
		"--base", "main",
		"--head", "fix-tofu",
		"--no-exec",
		"--tofu-plan", "infra/plan.json",
		"--tofu-obligation-id", "tofu.e2e.web",
		"--receipt", rcptPath,
	)
	assertExitCode(t, vsRes, 0)

	verRes := runLatis(t, tmp,
		"receipt", "verify", rcptPath,
		"--repo", repo,
		"--replay",
		"--require-verified",
	)
	assertExitCode(t, verRes, 0)
	if !strings.Contains(verRes.stdout, "Change accepted:    yes") ||
		!strings.Contains(verRes.stdout, "Replay:             matched") {
		t.Fatalf("expected Change accepted: yes and Replay: matched, got:\n%s", verRes.stdout)
	}

	// Git-mode missing plan path exits 2 (IO/git read error).
	assertExitCode(t, runLatis(t, tmp, "proof", "tofu-diff", "--repo", repo, "--base", "main", "--head", "fix-tofu", "--plan", "infra/does-not-exist.json"), 2)
}
