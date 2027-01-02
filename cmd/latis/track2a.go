package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/internal/mcp"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// resolveProspectivePath resolves existing symlink components strictly left-to-right
// before applying ".." segments, preserving verbatim names (including trailing spaces)
// and remaining accurate even when the leaf target does not exist yet.
func resolveProspectivePath(p string, maxHops int) string {
	sep := string(os.PathSeparator)
	var cur string
	var segs []string
	if filepath.IsAbs(p) {
		vol := filepath.VolumeName(p)
		cur = vol + sep
		segs = strings.Split(strings.TrimPrefix(p, vol), sep)
	} else {
		cwd, err := os.Getwd()
		if err != nil {
			return p
		}
		vol := filepath.VolumeName(cwd)
		cur = vol + sep
		segs = append(strings.Split(strings.TrimPrefix(cwd, vol), sep), strings.Split(p, sep)...)
	}

	hops := 0
	for len(segs) > 0 {
		seg := segs[0]
		segs = segs[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, seg)
		fi, lErr := os.Lstat(next)
		if lErr == nil && fi.Mode()&os.ModeSymlink != 0 && hops < maxHops {
			target, rErr := os.Readlink(next)
			if rErr == nil {
				hops++
				if filepath.IsAbs(target) {
					vol := filepath.VolumeName(target)
					cur = vol + sep
					target = strings.TrimPrefix(target, vol)
				}
				targetSegs := strings.Split(target, sep)
				segs = append(targetSegs, segs...)
				continue
			}
		}
		cur = next
	}
	return cur
}

func runVerifyStep(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("verify-step", "latis verify-step [path] [flags]")
	polName := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | quantum-leap-2027 | cnsa-2.0)")
	packName := fs.String("pack", string(model.PackPQC), "rule pack (pqc | hardening | agent-sec | supply-chain | all)")
	planPath := fs.String("plan", "", "optional JSON plan from 'latis plan'")
	stepID := fs.String("step", "", "step ID in --plan (or live plan)")
	baseRef := fs.String("base", "", "base git ref or commit SHA (default: step.BaseBranch or main)")
	headRef := fs.String("head", "HEAD", "head git ref or commit SHA")
	targetsCSV := fs.String("targets", "", "comma-separated target file paths or globs")
	rulesCSV := fs.String("rules", "", "comma-separated expected rule IDs")
	noExec := fs.Bool("no-exec", false, "skip working-dir build/test/custom verify commands (emits unknown with reason_code exec_disabled)")
	receiptPath := fs.String("receipt", "", "optional path to write a canonical latis-receipt/v1 verification receipt")
	requiredManifest := fs.String("required-manifest", "", "optional path to a latis-required-checks/v1 required-checks manifest")
	sshdSemanticDiff := fs.Bool("sshd-semantic-diff", false, "evaluate sshd -T semantic non-regression (H ⊆ B) on changed sshd_config files")
	sshdMatchContext := fs.String("sshd-match-context", "", "optional sshd -T -C match context for --sshd-semantic-diff")
	sshdStrictAlgSubset := fs.Bool("sshd-strict-alg-subset", false, "require strict algorithm subset without policy-aware PQC additions in --sshd-semantic-diff")
	tofuPlan := fs.String("tofu-plan", "", "optional path to rendered OpenTofu/Terraform JSON plan or binary .tfplan")
	tofuBasePlan := fs.String("tofu-base-plan", "", "optional path to baseline rendered OpenTofu/Terraform JSON plan or state paired with --tofu-plan")
	tofuObligationID := fs.String("tofu-obligation-id", "", "optional receipt obligation ID for OpenTofu plan non-regression")
	jsonOut := fs.Bool("json", true, "print structured latis-verify-step/v1 JSON to stdout (false prints Markdown)")

	repo, err := parseRepoFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if flagErr := validateExplicitPolicyAndPackFlags(fs); flagErr != nil {
		return 2, flagErr
	}

	pol, err := policy.Default(*polName)
	if err != nil {
		return 2, err
	}
	pack, err := policy.ParsePack(*packName)
	if err != nil {
		return 2, err
	}
	packExplicit := false
	rulesExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "pack":
			packExplicit = true
		case "rules":
			rulesExplicit = true
		}
	})
	if *planPath != "" && !packExplicit {
		pol.Pack = ""
	} else {
		pol.Pack = pack
	}

	var targets []string
	for _, tok := range strings.Split(*targetsCSV, ",") {
		if tok = strings.TrimSpace(tok); tok != "" {
			targets = append(targets, tok)
		}
	}
	var rules []model.RuleID
	if rulesExplicit {
		for _, tok := range strings.Split(*rulesCSV, ",") {
			rules = append(rules, model.RuleID(tok))
		}
	}

	if dirErr := requireDirectory("verify-step path", repo); dirErr != nil {
		return 2, dirErr
	}
	loadedPlan, planWarning, planErr := loadCheckedPlanFile(ctx, repo, *planPath)
	if planErr != nil {
		return 2, planErr
	}
	if planWarning != "" {
		fmt.Fprintln(os.Stderr, planWarning)
	}

	rep, err := migrate.RunVerifyStep(ctx, migrate.VerifyStepOptions{
		RepoRoot:             repo,
		Policy:               pol,
		PlanPath:             *planPath,
		LoadedPlan:           loadedPlan,
		StepID:               *stepID,
		BaseRef:              *baseRef,
		HeadRef:              *headRef,
		Targets:              targets,
		Rules:                rules,
		NoExec:               *noExec,
		RequiredManifestPath: *requiredManifest,
		ReceiptPath:          *receiptPath,
		LatisVersion:         version,
		SSHDSemanticDiff:     *sshdSemanticDiff,
		SSHDMatchContext:     *sshdMatchContext,
		SSHDStrictAlgSubset:  *sshdStrictAlgSubset,
		TofuPlanPath:         *tofuPlan,
		TofuBasePlanPath:     *tofuBasePlan,
		TofuObligationID:     *tofuObligationID,
	})
	if err != nil {
		if isGitRefError(err) {
			return 2, fmt.Errorf("%w (pass --base and --head refs that exist in %q)", err, repo)
		}
		return 2, err
	}

	if *jsonOut {
		writeJSON(rep)
	} else {
		fmt.Print(migrate.RenderVerifyStepMarkdown(rep))
	}
	if rep.Verdict == model.VerifyVerdictPassed {
		return 0, nil
	}
	return 1, nil
}

func runMCP(args []string) (int, error) {
	fs := newFlagSet("mcp", "latis mcp [flags]")
	repo := fs.String("repo", ".", "repository root to confine MCP tool calls")
	polName := fs.String("policy", string(policy.ProfileNSAHybrid2026), "default policy profile (nsa-hybrid-2026 | quantum-leap-2027 | cnsa-2.0)")
	packName := fs.String("pack", string(model.PackPQC), "default rule pack (pqc | hardening | agent-sec | supply-chain | all)")
	allowExec := fs.Bool("allow-exec", false, "permit callers to opt into executing repository verify commands in latis_verify_step")
	allowProbe := fs.Bool("allow-probe", false, "permit live network probing in latis_probe (default false refuses live probes with error_code network_disabled; enabled by --allow-probe=true or --allow-exec=true; lets callers request vantage=internal for loopback/RFC 1918 targets while default vantage=external blocks loopback/RFC 1918/CGNAT/DNS64 and cloud IMDS/link-local/multicast/unspecified stay unconditionally blocked)")
	maxReqBytes := fs.Int("max-request-bytes", mcp.DefaultMaxRequestBytes, "maximum incoming JSON-RPC request line size in bytes")

	posArgs, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if len(posArgs) > 0 {
		return 2, fmt.Errorf("unexpected positional arguments to mcp: %v", posArgs)
	}
	if flagErr := validateExplicitPolicyAndPackFlags(fs); flagErr != nil {
		return 2, flagErr
	}
	if *maxReqBytes <= 0 {
		return 2, fmt.Errorf("invalid --max-request-bytes %d (must be > 0)", *maxReqBytes)
	}
	pol, err := policy.Default(*polName)
	if err != nil {
		return 2, err
	}
	pack, err := policy.ParsePack(*packName)
	if err != nil {
		return 2, err
	}
	pol.Pack = pack

	srv, err := mcp.NewServer(mcp.Config{
		RepoRoot:        *repo,
		Policy:          pol,
		Pack:            pack,
		Version:         version,
		AllowExec:       *allowExec,
		AllowProbe:      *allowProbe,
		MaxRequestBytes: *maxReqBytes,
	})
	if err != nil {
		return 2, err
	}
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		return 1, err
	}
	return 0, nil
}
