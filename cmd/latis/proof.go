package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/sshdiff"
	"github.com/mattpjohnston/latis/internal/tofudiff"
)

func printProofUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  latis proof sshd-diff [repo] --config <rel-path> [--base <ref>] [--head <ref>] [--policy <name>] [--strict-alg-subset] [--match-context <ctx>] [--obligation-id <id>] [--json]
  latis proof tofu-diff [--plan <file> | --base-plan <file> --head-plan <file>] [--repo <dir>] [--base <ref>] [--head <ref>] [--obligation-id <id>] [--no-exec] [--json]`)
}

func runProof(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		printProofUsage(os.Stderr)
		return 2, errors.New("proof subcommand is required (valid: sshd-diff, tofu-diff)")
	}
	switch args[0] {
	case "-h", "--help", "help":
		printProofUsage(os.Stdout)
		return 0, nil
	case "sshd-diff":
		return runProofSSHDDiff(ctx, args[1:])
	case "tofu-diff":
		return runProofTofuDiff(ctx, args[1:])
	default:
		return 2, fmt.Errorf("unknown proof subcommand %q (valid: sshd-diff, tofu-diff)", args[0])
	}
}

func proofExitCode(outcome model.CheckOutcome) int {
	if outcome == model.OutcomeProven {
		return 0
	}
	return 1
}

func parseSingleOptionalPositional(fs *flag.FlagSet, args []string, subcmd string) (pos string, explicit bool, err error) {
	if len(args) > 0 && args[0] == "help" {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return "", false, flag.ErrHelp
	}
	all, parseErr := parseInterleavedFlags(fs, args)
	if parseErr != nil {
		return "", false, parseErr
	}
	if len(all) > 1 {
		return "", false, fmt.Errorf("unexpected positional arguments to proof %s: %v", subcmd, all[1:])
	}
	if len(all) == 1 {
		if strings.TrimSpace(all[0]) == "" {
			return "", false, fmt.Errorf("positional argument to proof %s must not be empty", subcmd)
		}
		return all[0], true, nil
	}
	return "", false, nil
}

func writeJSONFileAtomic(destPath string, v any) error {
	if strings.TrimSpace(destPath) == "" || strings.ContainsRune(destPath, 0) {
		return errors.New("invalid output JSON file path")
	}
	payload, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode JSON for %q: %w", destPath, err)
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(destPath)
	if mkErr := os.MkdirAll(dir, 0o750); mkErr != nil {
		return fmt.Errorf("create output directory %q: %w", dir, mkErr)
	}
	tmp, tmpErr := os.CreateTemp(dir, ".latis-obligation-*.tmp")
	if tmpErr != nil {
		return fmt.Errorf("create temp output file: %w", tmpErr)
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp output file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp output file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp output file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("move output file to %q: %w", destPath, err)
	}
	ok = true
	return nil
}

func validateOptionalProofFlags(fs *flag.FlagSet, names ...string) error {
	for _, name := range names {
		value := fs.Lookup(name).Value.String()
		if value != "" && strings.TrimSpace(value) == "" {
			return fmt.Errorf("invalid --%s: must not be whitespace-only", name)
		}
	}
	return nil
}

func validateProofGitRef(flagName, raw string) (string, error) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return "", fmt.Errorf("%s must not be empty", flagName)
	}
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("invalid %s %q: leading '-' is not allowed", flagName, raw)
	}
	for _, r := range ref {
		if r == 0 || r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "", fmt.Errorf("invalid %s %q: contains control or whitespace character", flagName, raw)
		}
	}
	return ref, nil
}

func resolveProofGitCommit(ctx context.Context, repoRoot, flagName, rawRef string) (string, error) {
	ref, err := validateProofGitRef(flagName, rawRef)
	if err != nil {
		return "", err
	}
	cmd := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if runErr := cmd.Run(); runErr != nil {
		return "", fmt.Errorf("resolve %s %q: %w", flagName, ref, gitutil.FormatHelperError("git rev-parse", runErr, stderr.String(), ""))
	}
	sha := strings.TrimSpace(stdout.String())
	if sha == "" {
		return "", fmt.Errorf("resolve %s %q: empty commit SHA", flagName, ref)
	}
	return sha, nil
}

func proofDirectory(label, dir string) (string, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve %s %q: %w", label, dir, err)
	}
	if info, statErr := os.Stat(root); statErr != nil || !info.IsDir() {
		return "", fmt.Errorf("%s path %q must be an existing directory", label, dir)
	}
	return root, nil
}

// Pin both inputs so the verdict and rerun refer to the same snapshots.
func resolveProofRange(ctx context.Context, repo, base, head string) (root, baseSHA, headSHA string, err error) {
	root, err = proofDirectory("repository", repo)
	if err != nil {
		return "", "", "", err
	}
	baseSHA, headSHA, err = proofCommits(ctx, root, base, head)
	return root, baseSHA, headSHA, err
}

func proofCommits(ctx context.Context, root, base, head string) (string, string, error) {
	if base == "" {
		base = "main"
	}
	if head == "" {
		head = "HEAD"
	}
	baseSHA, err := resolveProofGitCommit(ctx, root, "--base", base)
	if err != nil {
		return "", "", err
	}
	headSHA, err := resolveProofGitCommit(ctx, root, "--head", head)
	return baseSHA, headSHA, err
}

func runProofSSHDDiff(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("proof sshd-diff", "latis proof sshd-diff [repo] --config <rel-path> [--base <ref>] [--head <ref>] [--policy <name>] [--strict-alg-subset] [--match-context <ctx>] [--obligation-id <id>] [--json]")
	configRel := fs.String("config", "", "repository-relative path to sshd_config (required)")
	baseRef := fs.String("base", "main", "base git ref or commit SHA")
	headRef := fs.String("head", "HEAD", "head git ref or commit SHA")
	polName := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | quantum-leap-2027 | cnsa-2.0)")
	strictAlgSubset := fs.Bool("strict-alg-subset", false, "require strict algorithm subset (H ⊆ B) without policy-aware PQC additions")
	matchCtx := fs.String("match-context", "", "optional sshd -T -C match context")
	obligationID := fs.String("obligation-id", "", "optional obligation ID (default: "+sshdiff.DefaultObligationID+")")
	jsonOut := fs.Bool("json", false, "print structured JSON result to stdout")

	pos, posExplicit, err := parseSingleOptionalPositional(fs, args, "sshd-diff")
	if err != nil {
		return 2, err
	}
	if err := validateExplicitPolicyAndPackFlags(fs); err != nil {
		return 2, err
	}
	repo := "."
	if posExplicit {
		repo = pos
	}
	if strings.TrimSpace(*configRel) == "" {
		return 2, errors.New("--config is required (for example --config etc/ssh/sshd_config)")
	}
	if strings.TrimSpace(*baseRef) == "" {
		return 2, errors.New("invalid --base: must not be empty")
	}
	if strings.TrimSpace(*headRef) == "" {
		return 2, errors.New("invalid --head: must not be empty")
	}
	if err := validateOptionalProofFlags(fs, "match-context", "obligation-id"); err != nil {
		return 2, err
	}
	pol, polErr := policy.Default(*polName)
	if polErr != nil {
		return 2, polErr
	}

	absRepo, baseSHA, headSHA, rangeErr := resolveProofRange(ctx, repo, *baseRef, *headRef)
	if rangeErr != nil {
		return 2, rangeErr
	}
	res := sshdiff.EvaluateGitRange(ctx, sshdiff.RangeOptions{
		RepoRoot:              absRepo,
		RelPath:               *configRel,
		BaseSHA:               baseSHA,
		HeadSHA:               headSHA,
		Policy:                pol,
		MatchContext:          strings.TrimSpace(*matchCtx),
		StrictAlgorithmSubset: *strictAlgSubset,
		ObligationID:          strings.TrimSpace(*obligationID),
		LatisVersion:          version,
	})
	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(sshdiff.RenderText(res))
	}
	return proofExitCode(res.Outcome), nil
}

func runProofTofuDiff(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("proof tofu-diff", "latis proof tofu-diff [--plan <file> | --base-plan <file> --head-plan <file>] [--repo <dir>] [--base <ref>] [--head <ref>] [--obligation-id <id>] [--no-exec] [--json]")
	planPath := fs.String("plan", "", "path to rendered OpenTofu/Terraform JSON plan or binary .tfplan (or repo-relative path with --base/--head/--repo)")
	basePlan := fs.String("base-plan", "", "path to baseline rendered OpenTofu/Terraform JSON plan or state (paired with --head-plan)")
	headPlan := fs.String("head-plan", "", "path to head rendered OpenTofu/Terraform JSON plan or state (paired with --base-plan)")
	repoDir := fs.String("repo", "", "optional git repository root for committed plan comparison")
	baseRef := fs.String("base", "", "optional base git ref or commit SHA for committed plan comparison")
	headRef := fs.String("head", "", "optional head git ref or commit SHA for committed plan comparison (default: HEAD in git mode)")
	obligationID := fs.String("obligation-id", "", "optional obligation ID (default: "+tofudiff.DefaultObligationID+")")
	noExec := fs.Bool("no-exec", false, "disable invoking `tofu show -json` on binary .tfplan inputs (fails closed as unknown/exec_disabled)")
	jsonOut := fs.Bool("json", false, "print structured JSON result to stdout")

	if len(args) > 0 && args[0] == "help" {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return 0, nil
	}
	posArgs, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if len(posArgs) > 0 {
		return 2, fmt.Errorf("unexpected positional arguments to proof tofu-diff: %v", posArgs)
	}
	if err := validateOptionalProofFlags(fs, "plan", "base-plan", "head-plan", "repo", "base", "head", "obligation-id"); err != nil {
		return 2, err
	}
	twoPlanMode := *basePlan != "" || *headPlan != ""
	gitMode := *repoDir != "" || *baseRef != "" || *headRef != ""

	if twoPlanMode && *planPath != "" {
		return 2, errors.New("--plan cannot be combined with --base-plan or --head-plan")
	}
	if twoPlanMode && gitMode {
		return 2, errors.New("--base-plan/--head-plan cannot be combined with --repo/--base/--head")
	}
	if twoPlanMode && (*basePlan == "" || *headPlan == "") {
		return 2, errors.New("--base-plan and --head-plan must be specified together")
	}
	if !twoPlanMode && *planPath == "" {
		return 2, errors.New("either --plan <file> or --base-plan <file> --head-plan <file> is required")
	}

	opts := tofudiff.Options{
		Context:      ctx,
		ObligationID: strings.TrimSpace(*obligationID),
		LatisVersion: version,
		NoExec:       *noExec,
	}

	var res tofudiff.Result
	switch {
	case twoPlanMode:
		res = tofudiff.CompareTwoPlanFiles(*basePlan, *headPlan, opts)
	case gitMode:
		repo := strings.TrimSpace(*repoDir)
		if repo == "" {
			repo = "."
		}
		absRepo, baseSHA, headSHA, rangeErr := resolveProofRange(ctx, repo, *baseRef, *headRef)
		if rangeErr != nil {
			return 2, rangeErr
		}
		res = tofudiff.EvaluateGitRange(ctx, tofudiff.RangeOptions{
			RepoRoot:     absRepo,
			RelPath:      *planPath,
			BaseSHA:      baseSHA,
			HeadSHA:      headSHA,
			ObligationID: strings.TrimSpace(*obligationID),
			LatisVersion: version,
			NoExec:       *noExec,
		})
	default:
		res = tofudiff.ComparePlanFile(*planPath, opts)
	}

	if res.IOError {
		return 2, errors.New(res.Error)
	}

	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(tofudiff.RenderText(res))
	}
	return proofExitCode(res.Outcome), nil
}
