package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/mcp"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func newCLIRunID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("run-%d-%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(b[:]))
}

func configureEventOutput(eventsFmt, eventsFile string, dryRun bool) (progress io.Writer, emitter *migrate.EventEmitter, ndjsonStderr bool, cleanup func(), err error) {
	cleanup = func() {}
	fmtNorm := strings.ToLower(strings.TrimSpace(eventsFmt))
	if fmtNorm != "" && fmtNorm != "ndjson" {
		return nil, nil, false, cleanup, fmt.Errorf("invalid --events %q (valid: ndjson)", eventsFmt)
	}
	if eventsFile != "" && strings.TrimSpace(eventsFile) == "" {
		return nil, nil, false, cleanup, errors.New("invalid --events-file path: must not be whitespace-only")
	}
	if eventsFile != "" {
		f, openErr := os.OpenFile(eventsFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if openErr != nil {
			return nil, nil, false, cleanup, fmt.Errorf("open --events-file %s: %w", eventsFile, openErr)
		}
		cleanup = func() { _ = f.Close() }
		emitter = migrate.NewEventEmitter(f, newCLIRunID())
		if !dryRun {
			progress = os.Stderr
		}
		return progress, emitter, false, cleanup, nil
	}
	if fmtNorm == "ndjson" {
		// Keep stderr strictly parseable NDJSON when streaming events without --events-file.
		return nil, migrate.NewEventEmitter(os.Stderr, newCLIRunID()), true, cleanup, nil
	}
	if !dryRun {
		progress = os.Stderr
	}
	return progress, nil, false, cleanup, nil
}

func detectNDJSONStderrMode(fs *flag.FlagSet, args []string) bool {
	type boolFlag interface {
		IsBoolFlag() bool
	}
	var eventsFmt, eventsFile string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		name := strings.TrimPrefix(arg, "-")
		name = strings.TrimPrefix(name, "-")
		if name == "" {
			continue
		}
		val := ""
		hasEq := false
		if eqIdx := strings.IndexByte(name, '='); eqIdx >= 0 {
			val = name[eqIdx+1:]
			name = name[:eqIdx]
			hasEq = true
		}
		f := fs.Lookup(name)
		consumedNext := false
		if !hasEq && f != nil {
			isBool := false
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				isBool = true
			}
			if !isBool && i+1 < len(args) {
				i++
				val = args[i]
				consumedNext = true
			}
		}
		switch name {
		case "events":
			if hasEq || consumedNext {
				eventsFmt = val
			}
		case "events-file":
			if hasEq || consumedNext {
				eventsFile = val
			}
		}
	}
	return strings.EqualFold(strings.TrimSpace(eventsFmt), "ndjson") && strings.TrimSpace(eventsFile) == ""
}

func validateReportAndEventsPaths(reportPath, eventsFile string) error {
	if reportPath != "" && strings.TrimSpace(reportPath) == "" {
		return errors.New("invalid --report path: must not be whitespace-only")
	}
	if eventsFile != "" && strings.TrimSpace(eventsFile) == "" {
		return errors.New("invalid --events-file path: must not be whitespace-only")
	}
	return rejectCollidingOutputs(outputPath{"--report", reportPath}, outputPath{"--events-file", eventsFile})
}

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

func emitCLIErrorEvent(emitter *migrate.EventEmitter, scope string, err error) {
	if emitter == nil {
		emitter = migrate.NewEventEmitter(os.Stderr, newCLIRunID())
	}
	emitter.Emit(migrate.EventRunCompleted, "", "", 0, map[string]any{
		"scope":           scope,
		"status":          "error",
		"error":           err.Error(),
		"stream_complete": true,
	})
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
	approveModelChanges := fs.Bool("approve-model-changes", false, "explicitly approve disclosed proof model changes since base for this verification")
	challenger := fs.String("challenger", "", "optional fresh-context adversarial challenger agent")
	challengerCmd := fs.String("challenger-cmd", "", "optional custom adversarial challenger command template")
	challengerModel := fs.String("challenger-model", "", "optional model override for the adversarial challenger agent")
	agentTimeout := fs.Duration("agent-timeout", migrate.DefaultAgentTimeout, "timeout for optional challenger execution")
	receiptPath := fs.String("receipt", "", "optional path to write a canonical latis-receipt/v1 verification receipt")
	requiredManifest := fs.String("required-manifest", "", "optional path to a latis-required-checks/v1 required-checks manifest")
	lratCNF := fs.String("lrat-cnf", "", "optional path to DIMACS CNF formula paired with --lrat-proof")
	lratProof := fs.String("lrat-proof", "", "optional path to ASCII LRAT proof paired with --lrat-cnf")
	lratObligationID := fs.String("lrat-obligation-id", "", "optional receipt obligation ID for LRAT verification")
	smtProblem := fs.String("smt-problem", "", "optional path to SMT-LIB2 problem paired with --smt-proof")
	smtProof := fs.String("smt-proof", "", "optional path to Alethe or CPC proof paired with --smt-problem")
	smtFormat := fs.String("smt-format", "", "optional SMT proof format (auto | alethe | cpc)")
	smtObligationID := fs.String("smt-obligation-id", "", "optional receipt obligation ID for SMT proof verification")
	leanDir := fs.String("lean-dir", "", "optional repository-relative Lean 4 project directory (use '.' for repo root)")
	leanAxiomsCSV := fs.String("lean-axioms", "", "optional comma-separated approved Lean 4 axioms")
	quintDir := fs.String("quint-dir", "", "optional repository-relative Quint spec directory (use '.' for repo root)")
	quintInvariantsCSV := fs.String("quint-invariants", "", "optional comma-separated Quint invariant names to guard and verify")
	quintMaxSteps := fs.Int("quint-max-steps", 0, "optional maximum trace steps passed to quint verify (0 uses quint default)")
	quintInductiveInv := fs.String("quint-inductive-invariant", "", "optional Quint inductive invariant name passed to quint verify")
	verusDir := fs.String("verus-dir", "", "optional repository-relative Verus crate directory (use '.' for repo root)")
	verusEntriesCSV := fs.String("verus-entries", "", "optional comma-separated .rs entry files relative to --verus-dir")
	kaniDir := fs.String("kani-dir", "", "optional repository-relative Kani crate directory (use '.' for repo root)")
	kaniHarnessesCSV := fs.String("kani-harnesses", "", "optional comma-separated Kani harness names to guard and verify")
	sshdSemanticDiff := fs.Bool("sshd-semantic-diff", false, "evaluate sshd -T semantic non-regression (H ⊆ B) on changed sshd_config files")
	sshdMatchContext := fs.String("sshd-match-context", "", "optional sshd -T -C match context for --sshd-semantic-diff")
	sshdStrictAlgSubset := fs.Bool("sshd-strict-alg-subset", false, "require strict algorithm subset without policy-aware PQC additions in --sshd-semantic-diff")
	tofuPlan := fs.String("tofu-plan", "", "optional path to rendered OpenTofu/Terraform JSON plan or binary .tfplan")
	tofuBasePlan := fs.String("tofu-base-plan", "", "optional path to baseline rendered OpenTofu/Terraform JSON plan or state paired with --tofu-plan")
	tofuObligationID := fs.String("tofu-obligation-id", "", "optional receipt obligation ID for OpenTofu plan non-regression")
	policyDiffPath := fs.String("policy-diff-path", "", "optional repository-relative .cedar/.rego file or directory for policy containment diff (H ⊆ B)")
	policyDiffFormat := fs.String("policy-diff-format", "", "optional policy format for --policy-diff-path (auto | cedar | rego)")
	policyDiffObligationID := fs.String("policy-diff-obligation-id", "", "optional receipt obligation ID for policy containment diff")
	jsonOut := fs.Bool("json", true, "print structured latis-verify-step/v1 JSON to stdout (false prints Markdown)")

	repo, err := parseRepoFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if flagErr := validateExplicitPolicyAndPackFlags(fs); flagErr != nil {
		return 2, flagErr
	}
	if *agentTimeout <= 0 {
		return 2, fmt.Errorf("invalid --agent-timeout %s (must be > 0)", *agentTimeout)
	}
	if *noExec && (strings.TrimSpace(*challenger) != "" || strings.TrimSpace(*challengerCmd) != "") {
		return 2, fmt.Errorf("--no-exec cannot be combined with --challenger or --challenger-cmd")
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
	leanAxiomsExplicit := false
	quintInvariantsExplicit := false
	verusEntriesExplicit := false
	kaniHarnessesExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "pack":
			packExplicit = true
		case "rules":
			rulesExplicit = true
		case "lean-axioms":
			leanAxiomsExplicit = true
		case "quint-invariants":
			quintInvariantsExplicit = true
		case "verus-entries":
			verusEntriesExplicit = true
		case "kani-harnesses":
			kaniHarnessesExplicit = true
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
	var leanAxioms []string
	if leanAxiomsExplicit {
		var axErr error
		leanAxioms, axErr = parseCommaListStrict("--lean-axioms", *leanAxiomsCSV)
		if axErr != nil {
			return 2, axErr
		}
	}
	var quintInvariants []string
	if quintInvariantsExplicit {
		var invErr error
		quintInvariants, invErr = parseCommaListStrict("--quint-invariants", *quintInvariantsCSV)
		if invErr != nil {
			return 2, invErr
		}
	}
	var verusEntries []string
	if verusEntriesExplicit {
		var veErr error
		verusEntries, veErr = parseCommaListStrict("--verus-entries", *verusEntriesCSV)
		if veErr != nil {
			return 2, veErr
		}
	}
	var kaniHarnesses []string
	if kaniHarnessesExplicit {
		var khErr error
		kaniHarnesses, khErr = parseCommaListStrict("--kani-harnesses", *kaniHarnessesCSV)
		if khErr != nil {
			return 2, khErr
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
		RepoRoot:                repo,
		Policy:                  pol,
		PlanPath:                *planPath,
		LoadedPlan:              loadedPlan,
		StepID:                  *stepID,
		BaseRef:                 *baseRef,
		HeadRef:                 *headRef,
		Targets:                 targets,
		Rules:                   rules,
		NoExec:                  *noExec,
		ApproveModelChanges:     *approveModelChanges,
		Challenger:              *challenger,
		ChallengerCmd:           *challengerCmd,
		ChallengerModel:         *challengerModel,
		AgentTimeout:            *agentTimeout,
		RequiredManifestPath:    *requiredManifest,
		ReceiptPath:             *receiptPath,
		LatisVersion:            version,
		LRATCNFPath:             *lratCNF,
		LRATProofPath:           *lratProof,
		LRATObligationID:        *lratObligationID,
		SMTProblemPath:          *smtProblem,
		SMTProofPath:            *smtProof,
		SMTFormat:               *smtFormat,
		SMTObligationID:         *smtObligationID,
		LeanDir:                 *leanDir,
		LeanApprovedAxioms:      leanAxioms,
		QuintDir:                *quintDir,
		QuintInvariants:         quintInvariants,
		QuintMaxSteps:           *quintMaxSteps,
		QuintInductiveInvariant: *quintInductiveInv,
		VerusDir:                *verusDir,
		VerusEntries:            verusEntries,
		KaniDir:                 *kaniDir,
		KaniHarnesses:           kaniHarnesses,
		SSHDSemanticDiff:        *sshdSemanticDiff,
		SSHDMatchContext:        *sshdMatchContext,
		SSHDStrictAlgSubset:     *sshdStrictAlgSubset,
		TofuPlanPath:            *tofuPlan,
		TofuBasePlanPath:        *tofuBasePlan,
		TofuObligationID:        *tofuObligationID,
		PolicyDiffPath:          *policyDiffPath,
		PolicyDiffFormat:        *policyDiffFormat,
		PolicyDiffObligationID:  *policyDiffObligationID,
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
