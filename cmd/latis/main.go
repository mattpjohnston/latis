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
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/mattpjohnston/latis/internal/adapters"
	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/rollup"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/verify"
)

var version = "0.1.0-dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) < 1 {
		printTopLevelUsage(os.Stderr)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var err error
	var exitCode int

	switch args[0] {
	case "scan":
		exitCode, err = runScan(ctx, args[1:])
	case "diff":
		exitCode, err = runDiff(ctx, args[1:])
	case "verify":
		exitCode, err = runVerify(ctx, args[1:])
	case "verify-step":
		verifyStepCtx, verifyStepCancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer verifyStepCancel()
		exitCode, err = runVerifyStep(verifyStepCtx, args[1:])
	case "receipt":
		receiptCtx, receiptCancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer receiptCancel()
		exitCode, err = runReceipt(receiptCtx, args[1:])
	case "proof":
		proofCtx, proofCancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer proofCancel()
		exitCode, err = runProof(proofCtx, args[1:])
	case "mcp":
		exitCode, err = runMCP(args[1:])
	case "probe":
		exitCode, err = runProbe(ctx, args[1:])
	case "plan":
		exitCode, err = runPlan(ctx, args[1:])
	case "migrate":
		migrateCtx, migrateCancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer migrateCancel()
		exitCode, err = runMigrate(migrateCtx, args[1:])
	case "fleet":
		fleetCtx, fleetCancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer fleetCancel()
		exitCode, err = runFleet(fleetCtx, args[1:])
	case "init":
		exitCode, err = runInit(args[1:])
	case "skill":
		exitCode, err = runSkill(args[1:])
	case "feedback":
		exitCode, err = runFeedback(args[1:])
	case "audit":
		exitCode, err = runAudit(ctx, args[1:])
	case "rollup":
		exitCode, err = runRollup(args[1:])
	case "version", "-v", "--version":
		fmt.Printf("latis %s\n", version)
		return 0
	case "help", "-h", "--help":
		if args[0] == "help" {
			return dispatchHelp(args[1:])
		}
		printTopLevelUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printTopLevelUsage(os.Stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		if exitCode == 0 {
			return 1
		}
		return exitCode
	}
	return exitCode
}

func runScan(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("scan", "latis scan [path] [flags]")
	polName := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | quantum-leap-2027 | cnsa-2.0)")
	packName := fs.String("pack", string(model.PackPQC), "rule pack (pqc | hardening | agent-sec | supply-chain | all)")
	cbomPath := fs.String("cbom", "", "write CycloneDX 1.7 CBOM JSON to path")
	sarifPath := fs.String("sarif", "", "write SARIF 2.1.0 JSON to path")
	flagTests := fs.Bool("include-tests", false, "include findings in test files")
	useAuditState := fs.Bool("use-audit-state", false, "skip unchanged clean non-asset files recorded in .latis/audit-state.json")
	saveAuditState := fs.Bool("save-audit-state", false, "persist coverage and finding states to .latis/audit-state.json")
	failOnError := fs.Bool("fail-on-error", false, "exit 1 if any error-severity finding is active")
	jsonOut := fs.Bool("json", true, "print JSON summary to stdout")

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
	pol.Pack = pack
	pol.FlagTestFiles = *flagTests

	if collideErr := rejectCollidingOutputs(outputPath{"--cbom", *cbomPath}, outputPath{"--sarif", *sarifPath}); collideErr != nil {
		return 2, collideErr
	}
	if dirErr := requireDirectory("scan path", repo); dirErr != nil {
		return 1, dirErr
	}

	res, err := scanner.ScanRepoWithOptions(ctx, repo, pol, scanner.ScanOptions{
		UseAuditState:  *useAuditState,
		SaveAuditState: *saveAuditState,
	})
	if err != nil {
		return 1, err
	}

	if err := writeScanArtifacts(res, *cbomPath, *sarifPath); err != nil {
		return 1, err
	}

	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(output.RenderScanText(res))
	}

	if *failOnError {
		for _, f := range res.ActiveFindings {
			if f.Severity == model.SeverityError {
				return 1, nil
			}
		}
	}
	return 0, nil
}

func runDiff(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("diff", "latis diff [path] [flags]")
	polName := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | quantum-leap-2027 | cnsa-2.0)")
	packName := fs.String("pack", string(model.PackPQC), "rule pack (pqc | hardening | agent-sec | supply-chain | all)")
	gitRange := fs.String("range", "main..HEAD", "git range (base..head or base...head)")
	sarifPath := fs.String("sarif", "", "write SARIF 2.1.0 JSON to path")
	prComment := fs.String("pr-comment", "", "write zero-GHAS Markdown PR comment to path")
	failOnCompat := fs.Bool("fail-on-compat", false, "exit 1 on cross-file runtime compatibility warnings too")
	jsonOut := fs.Bool("json", true, "print JSON diff result to stdout (false prints human summary)")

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
	pol.Pack = pack

	if collideErr := rejectCollidingOutputs(outputPath{"--sarif", *sarifPath}, outputPath{"--pr-comment", *prComment}); collideErr != nil {
		return 2, collideErr
	}
	if dirErr := requireDirectory("diff path", repo); dirErr != nil {
		return 2, dirErr
	}

	res, err := diffgate.EvaluateRangeWithOptions(ctx, repo, *gitRange, pol, model.DiffEvalOptions{
		FailOnCompat: *failOnCompat,
	})
	if err != nil {
		if isGitRefError(err) {
			return 2, fmt.Errorf("%w (pass --range base..head with refs that exist in %q)", err, repo)
		}
		return 1, err
	}

	if *sarifPath != "" {
		combined := append([]model.Finding{}, res.Regressions...)
		combined = append(combined, res.CompatIssues...)
		if err := writeSARIFArtifactWithOptions(combined, *sarifPath, output.SARIFOptions{
			Pack:      res.Pack,
			CommitSHA: res.HeadSHA,
			BaseSHA:   res.BaseSHA,
		}); err != nil {
			return 1, err
		}
	}

	humanRes := res
	if *prComment != "" || !*jsonOut {
		humanRes = withPlanSteps(res)
	}

	if *prComment != "" {
		md := output.RenderPRMarkdown(humanRes)
		if err := os.WriteFile(*prComment, []byte(md), 0o600); err != nil {
			return 1, err
		}
	}

	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(output.RenderDiffText(humanRes))
	}

	if res.Decision == model.GateFail {
		return 1, nil
	}
	return 0, nil
}

// withPlanSteps returns a copy of res whose findings name the plan step that remediates them.
// Only human output uses it, so the JSON contract keeps reporting what the gate recorded.
func withPlanSteps(res *model.DiffResult) *model.DiffResult {
	linked := *res
	link := func(findings []model.Finding) []model.Finding {
		out := slices.Clone(findings)
		for i := range out {
			out[i].PlanStepID = plan.StepIDForGateFinding(out[i])
		}
		return out
	}
	linked.Regressions = link(res.Regressions)
	linked.CompatIssues = link(res.CompatIssues)
	return &linked
}

func runVerify(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("verify", "latis verify [flags]")
	tlsTargets := fs.String("tls", "", "comma-separated host:port endpoints to probe with native Go ML-KEM TLS 1.3")
	insecure := fs.Bool("insecure", false, "skip TLS certificate chain verification for internal/self-signed probes")
	sshConfigs := fs.String("sshd-config", "", "comma-separated sshd_config paths to verify offline with rootless sshd -T")
	loopback := fs.Bool("loopback", true, "run native Go loopback X25519MLKEM768 + downgrade self-test when no targets passed")
	jsonOut := fs.Bool("json", true, "print JSON report to stdout (false prints human summary)")

	posArgs, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if len(posArgs) > 0 {
		return 2, fmt.Errorf("unexpected positional arguments to verify: %v (pass targets via --tls example.com:443 or --sshd-config etc/ssh/sshd_config)", posArgs)
	}

	tlsExplicit := false
	sshConfigsExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tls":
			tlsExplicit = true
		case "sshd-config":
			sshConfigsExplicit = true
		}
	})

	start := time.Now()
	rep := verify.Report{}
	failed := false

	if tlsExplicit {
		var tlsList []string
		for _, t := range strings.Split(*tlsTargets, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			tlsList = append(tlsList, t)
		}
		if len(tlsList) == 0 {
			return 2, errors.New("empty target argument for --tls (expected host:port)")
		}
		for _, t := range tlsList {
			r := verify.ProbeTLSWithOptions(ctx, t, verify.ProbeTLSOptions{
				InsecureSkipVerify:     *insecure,
				Timeout:                5 * time.Second,
				CheckCleartextFallback: false,
			})
			rep.TLSProbes = append(rep.TLSProbes, r)
			if r.Error != "" || !r.PQCKEXActive {
				failed = true
			}
		}
	}

	if sshConfigsExplicit {
		var sshPaths []string
		for _, p := range strings.Split(*sshConfigs, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			sshPaths = append(sshPaths, p)
		}
		if len(sshPaths) == 0 {
			return 2, errors.New("empty path argument for --sshd-config")
		}
		for _, p := range sshPaths {
			r := verify.SSHConfig(ctx, p)
			rep.SSHChecks = append(rep.SSHChecks, r)
			if r.Error != "" || !r.PQCKEXActive {
				failed = true
			}
		}
	}

	if *loopback && !tlsExplicit && !sshConfigsExplicit {
		pqcRes, classicRes, err := verify.LoopbackSelfTest(ctx)
		if err != nil {
			return 1, err
		}
		rep.LoopbackPQC = &pqcRes
		rep.LoopbackClassic = &classicRes
		if !pqcRes.PQCKEXActive || classicRes.PQCKEXActive {
			failed = true
		}
	}

	if len(rep.TLSProbes) == 0 && len(rep.SSHChecks) == 0 && rep.LoopbackPQC == nil {
		return 2, errors.New("no verification checks ran (pass --tls example.com:443, --sshd-config etc/ssh/sshd_config, or --loopback=true)")
	}

	rep.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	if *jsonOut {
		writeJSON(rep)
	} else {
		fmt.Print(renderVerifyText(rep, !failed))
	}
	if failed {
		return 1, nil
	}
	return 0, nil
}

func renderVerifyText(rep verify.Report, passed bool) string {
	verdict := "FAIL"
	if passed {
		verdict = "PASS"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "latis verify: %s (%.1f ms)\n", verdict, rep.ElapsedMS)
	writeCheck := func(ok bool, name, detail string) {
		mark := "FAIL"
		if ok {
			mark = "PASS"
		}
		fmt.Fprintf(&b, "  [%s] %s: %s\n", mark, model.SanitizeDisplayText(name), model.SanitizeDisplayText(detail))
	}
	tlsDetail := func(r verify.TLSProbeResult) string {
		if r.Error != "" {
			return r.Error
		}
		detail := fmt.Sprintf("%s, group %s", r.TLSVersion, r.NegotiatedGroup)
		if !r.PQCKEXActive {
			detail += " (not post-quantum)"
		}
		return detail
	}
	if r := rep.LoopbackPQC; r != nil {
		writeCheck(r.PQCKEXActive, "loopback PQC handshake", tlsDetail(*r))
	}
	if r := rep.LoopbackClassic; r != nil {
		detail := "classical-only peer detected as not post-quantum"
		if r.PQCKEXActive {
			detail = "classical-only peer was misreported as post-quantum"
		}
		writeCheck(!r.PQCKEXActive, "loopback downgrade detection", detail)
	}
	for _, r := range rep.TLSProbes {
		writeCheck(r.Error == "" && r.PQCKEXActive, "tls "+r.Target, tlsDetail(r))
	}
	for _, r := range rep.SSHChecks {
		detail := "KEX " + strings.Join(r.EffectiveKEX, ", ")
		if r.Error != "" {
			detail = r.Error
		}
		writeCheck(r.Error == "" && r.PQCKEXActive, "sshd-config "+r.File, detail)
	}
	return b.String()
}

func runProbe(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("probe", "latis probe [targets...] [flags]")
	targetCSV := fs.String("target", "", "comma-separated endpoints (tls://host:port, ssh://host:port, jwks://host/path, oidc://host, or host:port)")
	jwksCSV := fs.String("jwks", "", "comma-separated JWKS or OIDC discovery URLs (https://..., jwks://..., oidc://...)")
	targetsFile := fs.String("targets", "", "newline-delimited file of live probe targets")
	discoverPath := fs.String("discover", "", "directory to scan for zero-config live TLS/SSH endpoints")
	discoverOnly := fs.Bool("discover-only", false, "print discovered endpoints without dialing the network and exit 0")
	estateName := fs.String("name", "live-estate", "estate label written to CBOM metadata")
	polName := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | quantum-leap-2027 | cnsa-2.0)")
	packName := fs.String("pack", string(model.PackPQC), "rule pack (pqc | hardening | agent-sec | supply-chain | all)")
	vantageName := fs.String("vantage", string(probe.VantageExternal), "probe network vantage (external | internal)")
	insecure := fs.Bool("insecure", false, "skip TLS certificate chain verification for internal/self-signed targets")
	timeout := fs.Duration("timeout", 5*time.Second, "per-endpoint dial and handshake timeout")
	concurrency := fs.Int("concurrency", 8, "maximum concurrent live probes")
	cbomPath := fs.String("cbom", "", "write CycloneDX 1.7 CBOM JSON to path")
	sarifPath := fs.String("sarif", "", "write SARIF 2.1.0 JSON to path")
	saveAuditStateRepo := fs.String("save-audit-state", "", "optional repository root to persist wire-confirmed probe findings in .latis/audit-state.json")
	failOnError := fs.Bool("fail-on-error", false, "exit 1 if any error-severity finding is active")
	jsonOut := fs.Bool("json", true, "print JSON report to stdout")

	posTargets, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if flagErr := validateExplicitPolicyAndPackFlags(fs); flagErr != nil {
		return 2, flagErr
	}
	if *timeout <= 0 {
		return 2, fmt.Errorf("invalid --timeout %s (must be > 0)", *timeout)
	}
	if *concurrency <= 0 {
		return 2, fmt.Errorf("invalid --concurrency %d (must be > 0)", *concurrency)
	}

	if collideErr := rejectCollidingOutputs(outputPath{"--cbom", *cbomPath}, outputPath{"--sarif", *sarifPath}); collideErr != nil {
		return 2, collideErr
	}

	if strings.TrimSpace(*saveAuditStateRepo) != "" {
		if *discoverOnly {
			return 2, fmt.Errorf("--save-audit-state cannot be combined with --discover-only")
		}
		info, statErr := os.Stat(*saveAuditStateRepo)
		if statErr != nil || !info.IsDir() {
			return 2, fmt.Errorf("--save-audit-state path %q must be an existing directory", *saveAuditStateRepo)
		}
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
	vantage := probe.Vantage(strings.ToLower(strings.TrimSpace(*vantageName)))
	if !vantage.IsValid() {
		return 2, fmt.Errorf("invalid --vantage %q (valid: external, internal)", *vantageName)
	}

	var discovered []probe.DiscoveredTarget
	discRoot := *discoverPath
	if *discoverOnly && discRoot == "" {
		discRoot = "."
	}
	if discRoot != "" {
		var discErr error
		discovered, discErr = (probe.DiscoverOptions{Pack: pack}).Discover(discRoot)
		if discErr != nil {
			return 1, discErr
		}
	}

	if *discoverOnly {
		if *jsonOut {
			writeJSON(struct {
				Root       string                   `json:"root"`
				Count      int                      `json:"count"`
				Discovered []probe.DiscoveredTarget `json:"discovered"`
			}{
				Root:       discRoot,
				Count:      len(discovered),
				Discovered: discovered,
			})
		} else {
			if len(discovered) == 0 {
				fmt.Println("Discovered 0 endpoints")
			}
			for _, d := range discovered {
				fmt.Println(formatDiscoveredTarget(d))
			}
		}
		return 0, nil
	}

	var targets []probe.Target
	seenTarget := map[string]bool{}
	appendTarget := func(t probe.Target) {
		key := t.CanonicalKey()
		if key == "" {
			key = t.String()
		}
		if seenTarget[key] {
			return
		}
		seenTarget[key] = true
		targets = append(targets, t)
	}

	if *targetsFile != "" {
		loaded, loadErr := probe.LoadTargetsFile(*targetsFile)
		if loadErr != nil {
			return 2, loadErr
		}
		for _, t := range loaded {
			appendTarget(t)
		}
	}
	if *targetCSV != "" {
		for _, item := range strings.Split(*targetCSV, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			t, parseErr := probe.ParseTarget(item)
			if parseErr != nil {
				return 2, parseErr
			}
			appendTarget(t)
		}
	}
	if *jwksCSV != "" {
		for _, item := range strings.Split(*jwksCSV, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			t, parseErr := probe.ParseJWKSTarget(item)
			if parseErr != nil {
				return 2, parseErr
			}
			appendTarget(t)
		}
	}
	for _, arg := range posTargets {
		t, parseErr := probe.ParseTarget(arg)
		if parseErr != nil {
			return 2, parseErr
		}
		appendTarget(t)
	}
	for _, d := range discovered {
		appendTarget(d.Target)
	}
	if len(targets) == 0 {
		if discRoot != "" {
			return 2, fmt.Errorf("no probe targets found via positional args, --target, --targets, or --discover %q", discRoot)
		}
		return 2, fmt.Errorf("at least one target is required via positional args, --target, --targets, or --discover")
	}

	rep, err := probe.Run(ctx, targets, probe.Options{
		Name:               *estateName,
		InsecureSkipVerify: *insecure,
		Timeout:            *timeout,
		Concurrency:        *concurrency,
		Discovered:         discovered,
		Vantage:            vantage,
	}, pol)
	if err != nil {
		return 1, err
	}
	if len(discovered) > 0 {
		rep.Discovered = discovered
	}

	if err := writeScanArtifacts(rep.Scan, *cbomPath, *sarifPath); err != nil {
		return 1, err
	}

	if strings.TrimSpace(*saveAuditStateRepo) != "" {
		if _, updateErr := policy.UpdateAuditState(*saveAuditStateRepo, func(auditLedger *policy.AuditStateLedger) error {
			auditLedger.RecordFindings(rep.Scan.ActiveFindings, "", "", time.Now().UTC())
			return nil
		}); updateErr != nil {
			return 1, updateErr
		}
	}

	if *jsonOut {
		writeJSON(rep)
	} else {
		fmt.Printf("latis probe (%s): %d targets (%d reachable, %d unreachable), %d findings, %d CBOM assets (%.1f ms)\n",
			rep.Scan.Policy, rep.TargetsProbed, rep.Reachable, rep.Unreachable, len(rep.Scan.ActiveFindings), len(rep.Scan.Assets), rep.Scan.ElapsedMS)
		for _, f := range rep.Scan.ActiveFindings {
			fmt.Printf("  [%s] %s (%s) %s\n", strings.ToUpper(string(f.Severity)), f.File, f.RuleID, f.Message)
		}
	}

	if *failOnError {
		for _, f := range rep.Scan.ActiveFindings {
			if f.Severity == model.SeverityError {
				return 1, nil
			}
		}
	}
	return 0, nil
}

func formatDiscoveredTarget(d probe.DiscoveredTarget) string {
	source := d.SourceFile
	if d.Line > 0 {
		source = fmt.Sprintf("%s:%d", source, d.Line)
	}
	cols := []string{d.Target.String(), source, d.SourceKind}
	if d.DeclaredExposure != "" {
		exposure := "exposure=" + string(d.DeclaredExposure)
		if d.ExposureLayer != "" {
			exposure += " (" + d.ExposureLayer + ")"
		}
		cols = append(cols, exposure)
	}
	if d.DeclaredCleartext {
		cols = append(cols, "cleartext")
	}
	for i, c := range cols {
		cols[i] = model.SanitizeDisplayText(c)
	}
	return strings.Join(cols, "\t")
}

func runPlan(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("plan", "latis plan [path] [flags]")
	polName := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | quantum-leap-2027 | cnsa-2.0)")
	packName := fs.String("pack", string(model.PackPQC), "rule pack (pqc | hardening | agent-sec | supply-chain | all)")
	baseBranch := fs.String("base", "main", "base git branch for Wave 1 pull requests")
	inputPath := fs.String("input", "", "optional JSON input from 'latis scan' or 'latis probe'")
	flagTests := fs.Bool("include-tests", false, "include findings in test files when scanning a repo")
	nextOnly := fs.Bool("next", false, "emit only dependency-ready claimable steps")
	completedCSV := fs.String("completed", "", "comma-separated completed step IDs (requires --next)")
	stateDir := fs.String("state-dir", "", "fleet state directory to exclude active unexpired leases (requires --next)")
	includeLive := fs.Bool("include-live", false, "include live-infra steps in --next output (requires --next)")
	markdownPath := fs.String("markdown", "", "write Markdown remediation checklist to path")
	jsonOut := fs.Bool("json", true, "print JSON remediation plan to stdout (false prints Markdown)")

	posArgs, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if len(posArgs) > 1 {
		return 2, fmt.Errorf("unexpected positional arguments: %v", posArgs[1:])
	}
	explicitRepo := ""
	repo := "."
	if len(posArgs) == 1 {
		if strings.TrimSpace(posArgs[0]) == "" {
			return 2, errors.New("repository path argument must not be empty")
		}
		explicitRepo = posArgs[0]
		repo = posArgs[0]
	}
	if flagErr := validateExplicitPolicyAndPackFlags(fs); flagErr != nil {
		return 2, flagErr
	}
	pack, err := policy.ParsePack(*packName)
	if err != nil {
		return 2, err
	}
	packExplicit := false
	nextFlagUsed := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "pack":
			packExplicit = true
		case "completed", "state-dir", "include-live":
			nextFlagUsed = true
		}
	})
	if !*nextOnly && nextFlagUsed {
		return 2, errors.New("--completed, --state-dir, and --include-live require --next")
	}

	var scanRes *model.ScanResult
	if *inputPath != "" {
		if explicitRepo != "" {
			if dirErr := requireDirectory("plan path", explicitRepo); dirErr != nil {
				return 1, dirErr
			}
		}
		loaded, loadErr := loadScanInput(*inputPath)
		if loadErr != nil {
			return 1, loadErr
		}
		if packExplicit {
			inputPack := loaded.Pack
			if inputPack == "" {
				inputPack = model.PackPQC
			}
			if inputPack != pack {
				return 2, fmt.Errorf("--pack %q conflicts with --input %s (recorded pack %q); omit --pack or re-run 'latis scan --pack %s'", pack, *inputPath, inputPack, pack)
			}
		}
		scanRes = loaded
	} else {
		pol, polErr := policy.Default(*polName)
		if polErr != nil {
			return 2, polErr
		}
		pol.Pack = pack
		pol.FlagTestFiles = *flagTests
		if dirErr := requireDirectory("plan path", repo); dirErr != nil {
			return 1, dirErr
		}
		scanned, scanErr := scanner.ScanRepo(ctx, repo, pol)
		if scanErr != nil {
			return 1, scanErr
		}
		scanRes = scanned
	}

	remPlan := plan.Build(scanRes, *baseBranch)
	if *nextOnly {
		completedMap := map[string]bool{}
		var completedList []string
		for _, tok := range strings.Split(*completedCSV, ",") {
			id := strings.TrimSpace(tok)
			if id == "" || completedMap[id] {
				continue
			}
			completedMap[id] = true
			completedList = append(completedList, id)
		}
		sort.Strings(completedList)

		activeLeaseMap := map[string]bool{}
		var activeLeaseList []string
		if strings.TrimSpace(*stateDir) != "" {
			ckpt, ckptErr := fleet.LoadCheckpoint(*stateDir)
			if ckptErr != nil && !errors.Is(ckptErr, os.ErrNotExist) {
				return 1, ckptErr
			}
			if ckpt != nil {
				repoBase := ""
				absPlanRepo := ""
				switch {
				case *inputPath == "":
					if absRepo, absErr := filepath.Abs(repo); absErr == nil {
						absPlanRepo = filepath.Clean(absRepo)
						repoBase = filepath.Base(absPlanRepo)
					}
				case explicitRepo != "":
					if absRepo, absErr := filepath.Abs(explicitRepo); absErr == nil {
						absPlanRepo = filepath.Clean(absRepo)
						repoBase = filepath.Base(absPlanRepo)
					}
				case remPlan.Repo != "":
					if filepath.IsAbs(remPlan.Repo) {
						absPlanRepo = filepath.Clean(remPlan.Repo)
					} else if absRepo, absErr := filepath.Abs(remPlan.Repo); absErr == nil {
						if _, statErr := os.Stat(absRepo); statErr == nil {
							absPlanRepo = filepath.Clean(absRepo)
						}
					}
					base := filepath.Base(remPlan.Repo)
					if base != "." && base != "/" && base != string(filepath.Separator) {
						repoBase = base
					}
				}
				activeLeaseSet := map[string]bool{}
				for _, lease := range ckpt.ActiveLeases(time.Now().UTC()) {
					matched := false
					if rc, hasRC := ckpt.Repos[lease.RepoID]; hasRC && rc.RepoPath != "" {
						// When the checkpoint binds repo_id to a concrete path, match strictly by
						// canonical cleaned path so distinct checkouts sharing a basename never collide.
						if absPlanRepo != "" {
							cleanRCPath := filepath.Clean(rc.RepoPath)
							if !filepath.IsAbs(cleanRCPath) {
								if absRC, absErr := filepath.Abs(cleanRCPath); absErr == nil {
									cleanRCPath = filepath.Clean(absRC)
								}
							}
							matched = cleanRCPath == absPlanRepo
						}
					} else if explicitRepo != "" {
						matched = repoBase != "" && lease.RepoID == repoBase
					} else {
						matched = lease.RepoID == remPlan.Repo || (repoBase != "" && lease.RepoID == repoBase)
					}
					if !matched {
						continue
					}
					if !activeLeaseSet[lease.StepID] {
						activeLeaseSet[lease.StepID] = true
						activeLeaseList = append(activeLeaseList, lease.StepID)
					}
					if lease.StepID == "repo" {
						for _, s := range remPlan.Steps {
							activeLeaseMap[s.ID] = true
						}
					} else {
						activeLeaseMap[lease.StepID] = true
					}
				}
				sort.Strings(activeLeaseList)
			}
		}

		nextSteps := plan.NextClaimableSteps(remPlan, completedMap, activeLeaseMap, *includeLive)
		nextOut := struct {
			SchemaVersion    string       `json:"schema_version"`
			Repo             string       `json:"repo"`
			Policy           string       `json:"policy"`
			Pack             model.PackID `json:"pack,omitempty"`
			CommitSHA        string       `json:"commit_sha,omitempty"`
			WorkingTreeDirty bool         `json:"working_tree_dirty,omitempty"`
			BaseBranch       string       `json:"base_branch"`
			SizeSkipped      int          `json:"size_skipped,omitempty"`
			SizeSkippedFiles []string     `json:"size_skipped_files,omitempty"`
			Completed        []string     `json:"completed,omitempty"`
			ActiveLeases     []string     `json:"active_leases,omitempty"`
			IncludeLive      bool         `json:"include_live,omitempty"`
			TotalSteps       int          `json:"total_steps"`
			Steps            []plan.Step  `json:"steps"`
		}{
			SchemaVersion:    "latis-plan-next/v1",
			Repo:             remPlan.Repo,
			Policy:           remPlan.Policy,
			Pack:             remPlan.Pack,
			CommitSHA:        remPlan.CommitSHA,
			WorkingTreeDirty: remPlan.WorkingTreeDirty,
			BaseBranch:       remPlan.BaseBranch,
			SizeSkipped:      remPlan.SizeSkipped,
			SizeSkippedFiles: remPlan.SizeSkippedFiles,
			Completed:        completedList,
			ActiveLeases:     activeLeaseList,
			IncludeLive:      *includeLive,
			TotalSteps:       len(nextSteps),
			Steps:            nextSteps,
		}
		md := renderNextPlanMarkdown(remPlan, nextSteps)
		if *markdownPath != "" {
			if err := os.WriteFile(*markdownPath, []byte(md), 0o600); err != nil {
				return 1, err
			}
		}
		if *jsonOut {
			writeJSON(nextOut)
		} else {
			fmt.Print(md)
		}
		return 0, nil
	}

	if *markdownPath != "" {
		if err := os.WriteFile(*markdownPath, []byte(plan.RenderMarkdown(remPlan)), 0o600); err != nil {
			return 1, err
		}
	}

	if *jsonOut {
		writeJSON(remPlan)
	} else {
		fmt.Print(plan.RenderMarkdown(remPlan))
	}
	return 0, nil
}

func renderNextPlanMarkdown(remPlan *plan.Plan, steps []plan.Step) string {
	var b strings.Builder
	noun := "steps"
	if len(steps) == 1 {
		noun = "step"
	}
	fmt.Fprintf(&b, "# Latis Next Claimable Steps\n\n")
	fmt.Fprintf(&b, "Claimable: %d %s for `%s`\n", len(steps), noun, model.SanitizeDisplayText(remPlan.Repo))
	if remPlan.CommitSHA != "" {
		rev := model.SanitizeDisplayText(remPlan.CommitSHA)
		if remPlan.WorkingTreeDirty {
			rev += " (dirty working tree)"
		}
		fmt.Fprintf(&b, "Revision: `%s`\n", rev)
	}
	if remPlan.SizeSkipped > 0 {
		fmt.Fprintf(&b, "Scan completeness: skipped %d oversized file(s)", remPlan.SizeSkipped)
		if len(remPlan.SizeSkippedFiles) > 0 {
			files := make([]string, len(remPlan.SizeSkippedFiles))
			for i, f := range remPlan.SizeSkippedFiles {
				files[i] = "`" + model.SanitizeDisplayText(f) + "`"
			}
			fmt.Fprintf(&b, " (%s)", strings.Join(files, ", "))
		}
		b.WriteByte('\n')
	}
	b.WriteString("\nSelection response (`latis-plan-next/v1`): execute steps using the original full plan from `latis plan`, not this filtered output.\n\n")
	if len(steps) == 0 {
		b.WriteString("No claimable steps are currently ready.\n")
		return b.String()
	}
	b.WriteString("| Wave | Step | Scope | Branch | Depends on | Findings |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, s := range steps {
		deps := "none"
		if len(s.DependsOn) > 0 {
			deps = strings.Join(s.DependsOn, ", ")
		}
		branch := "-"
		if s.Branch != "" {
			branch = "`" + model.SanitizeDisplayText(s.Branch) + "`"
		}
		fmt.Fprintf(&b, "| %d | `%s` | `%s` | %s | %s | %d |\n",
			s.Wave, model.SanitizeDisplayText(s.ID), model.SanitizeDisplayText(string(s.Scope)), branch, model.SanitizeDisplayText(deps), s.FindingCount)
	}
	return b.String()
}

func loadScanInput(path string) (*model.ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read plan input %s: %w", path, err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("parse plan input %s: %w", path, err)
	}
	if rawScan, hasScan := obj["scan"]; hasScan && len(bytes.TrimSpace(rawScan)) > 0 && string(bytes.TrimSpace(rawScan)) != "null" {
		var wrappedObj map[string]json.RawMessage
		if err := json.Unmarshal(rawScan, &wrappedObj); err != nil {
			return nil, fmt.Errorf("parse wrapped scan report in %s: %w", path, err)
		}
		return decodeValidatedScanObject(path, rawScan, wrappedObj)
	}
	return decodeValidatedScanObject(path, data, obj)
}

func decodeValidatedScanObject(path string, raw []byte, obj map[string]json.RawMessage) (*model.ScanResult, error) {
	if rawSchema, hasSchema := obj["schema"]; hasSchema {
		var schema string
		if json.Unmarshal(rawSchema, &schema) == nil && (schema == "latis-receipt/v1" || strings.HasPrefix(schema, "latis-receipt/")) {
			return nil, fmt.Errorf("plan input %s is a receipt bundle, not a scan or probe report; re-run with output from 'latis scan' or 'latis probe'", path)
		}
	}
	if hasAnyJSONKey(obj, "gate_status", "regressions", "compat_issues", "range") {
		return nil, fmt.Errorf("plan input %s is a diff gate report, not a scan or probe report; re-run with output from 'latis scan' or 'latis probe'", path)
	}
	if hasAnyJSONKey(obj, "runner", "max_retries") && hasAnyJSONKey(obj, "steps") {
		return nil, fmt.Errorf("plan input %s is a migration report, not a scan or probe report; re-run with output from 'latis scan' or 'latis probe'", path)
	}
	if hasAnyJSONKey(obj, "steps", "total_steps") {
		return nil, fmt.Errorf("plan input %s is a remediation plan report, not a scan or probe report; re-run with output from 'latis scan' or 'latis probe'", path)
	}
	if rawSchema, hasSchema := obj["schema_version"]; hasSchema {
		var schema string
		if json.Unmarshal(rawSchema, &schema) == nil && strings.HasPrefix(schema, "latis-verify-step/") {
			return nil, fmt.Errorf("plan input %s is a verify-step report, not a scan or probe report; re-run with output from 'latis scan' or 'latis probe'", path)
		}
	}
	if hasAnyJSONKey(obj, "checks") && hasAnyJSONKey(obj, "verdict") {
		return nil, fmt.Errorf("plan input %s is a verify-step report, not a scan or probe report; re-run with output from 'latis scan' or 'latis probe'", path)
	}
	if !hasAnyJSONKey(obj, "findings", "assets", "files_scanned", "certs_inspected") {
		return nil, fmt.Errorf("plan input %s does not contain a Latis scan or probe report; re-run with output from 'latis scan' or 'latis probe'", path)
	}
	var direct model.ScanResult
	if err := json.Unmarshal(raw, &direct); err != nil {
		return nil, fmt.Errorf("parse plan input %s: %w", path, err)
	}
	if direct.Repo == "" && direct.Policy == "" && len(direct.ActiveFindings) == 0 && len(direct.Assets) == 0 {
		return nil, fmt.Errorf("plan input %s does not contain a Latis scan or probe report; re-run with output from 'latis scan' or 'latis probe'", path)
	}
	if direct.Pack != "" && !direct.Pack.IsValid() {
		return nil, fmt.Errorf("plan input %s has invalid pack %q", path, direct.Pack)
	}
	return &direct, nil
}

func hasAnyJSONKey(obj map[string]json.RawMessage, keys ...string) bool {
	for _, k := range keys {
		if _, ok := obj[k]; ok {
			return true
		}
	}
	return false
}

func runMigrate(ctx context.Context, args []string) (int, error) {
	sigCtx, stopSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	fs := newFlagSet("migrate", "latis migrate [path] [flags]")
	polName := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | quantum-leap-2027 | cnsa-2.0)")
	packName := fs.String("pack", string(model.PackPQC), "rule pack (pqc | hardening | agent-sec | supply-chain | all)")
	baseBranch := fs.String("base", "main", "base git branch for Wave 1 stacked branches")
	planPath := fs.String("plan", "", "optional JSON plan from 'latis plan'")
	wave := fs.Int("wave", 0, "restrict execution to one wave (1, 2, or 3)")
	stepID := fs.String("step", "", "restrict execution to one plan step ID")
	targetsCSV := fs.String("targets", "", "comma-separated relative paths, directory prefixes, or globs to filter steps")
	dryRun := fs.Bool("dry-run", false, "emit factual-tier briefs and execution plan without editing files, creating branches, or invoking an agent")
	resume := fs.Bool("resume", false, "verify and reuse existing stacked step branches ahead of --base before invoking the agent")
	maxRetries := fs.Int("max-retries", migrate.DefaultMaxRetries, "maximum retries per step before plateau stop")
	agentTimeout := fs.Duration("agent-timeout", migrate.DefaultAgentTimeout, "per-attempt timeout for each agent invocation")
	openPRs := fs.Bool("open-prs", false, "open pull requests with 'gh pr create' against each step's base branch, only on verified steps")
	installGate := fs.Bool("install-gate", false, "install the Latis PR downgrade gate via latis init on pack-aware branch (pqc/install-gate, harden/install-gate, agent-sec/install-gate, supply-chain/install-gate, or security/install-gate)")
	gateReleaseVersion := fs.String("gate-release-version", "", "optional Latis release version pinned in --install-gate CI workflows (default "+adapters.DefaultReleaseVersion+"; minimum "+adapters.MinAgentSecReleaseVersion+" for --pack agent-sec or --pack all, "+adapters.MinSupplyChainReleaseVersion+" for --pack supply-chain and for running its checks with --pack all)")
	agent := fs.String("agent", "auto", "agent runner (auto | claude | codex | opencode | agy | pi | byok | openai | anthropic)")
	agentCmd := fs.String("agent-cmd", "", "custom agent command template (placeholders: {prompt_file}, {prompt}, {repo}, {step}, {wave}, {branch}, {base}, {model})")
	modelName := fs.String("model", "", "optional model override for the agent runner or BYOK API")
	challenger := fs.String("challenger", "", "optional fresh-context adversarial challenger agent (claude | codex | opencode | agy | pi | byok | openai | anthropic)")
	challengerCmd := fs.String("challenger-cmd", "", "optional custom adversarial challenger command template (placeholders: {prompt_file}, {prompt}, {repo}, {step}, {wave}, {branch}, {base}, {model})")
	challengerModel := fs.String("challenger-model", "", "optional model override for the adversarial challenger agent")
	promptFile := fs.String("prompt-file", "", "optional Markdown prompt override layered after .latis/prompts/remediate.md")
	reportPath := fs.String("report", "", "write full structured JSON migration report to path")
	receiptDir := fs.String("receipt-dir", "", "optional directory to write canonical latis-receipt/v1 verification receipts per verified step")
	requiredManifest := fs.String("required-manifest", "", "optional path to a latis-required-checks/v1 required-checks manifest")
	requireRuntimeVerified := fs.Bool("require-runtime-verified", false, "exit non-zero if any live-infra rollout step remains awaiting runtime verification")
	eventsFmt := fs.String("events", "", "optional structured event stream format (ndjson)")
	eventsFile := fs.String("events-file", "", "optional path to write structured NDJSON events")
	jsonOut := fs.Bool("json", true, "print structured JSON report to stdout (false prints Markdown)")

	earlyNDJSONStderr := detectNDJSONStderrMode(fs, args)
	if earlyNDJSONStderr {
		fs.SetOutput(io.Discard)
	}
	repo, err := parseRepoFlags(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, flag.ErrHelp
		}
		if earlyNDJSONStderr {
			emitCLIErrorEvent(nil, "migrate", err)
			return 2, nil
		}
		return 2, err
	}

	if valErr := validateReportAndEventsPaths(*reportPath, *eventsFile); valErr != nil {
		if earlyNDJSONStderr {
			emitCLIErrorEvent(nil, "migrate", valErr)
			return 2, nil
		}
		return 2, valErr
	}

	progress, emitter, ndjsonStderr, closeEvents, err := configureEventOutput(*eventsFmt, *eventsFile, *dryRun)
	if err != nil {
		if earlyNDJSONStderr {
			emitCLIErrorEvent(nil, "migrate", err)
			return 2, nil
		}
		return 2, err
	}
	defer closeEvents()

	failValidation := func(valErr error) (int, error) {
		if ndjsonStderr || emitter != nil {
			emitCLIErrorEvent(emitter, "migrate", valErr)
		}
		if ndjsonStderr {
			return 2, nil
		}
		return 2, valErr
	}

	if *wave < 0 || *wave > 3 {
		return failValidation(fmt.Errorf("invalid --wave %d (valid: 1, 2, 3)", *wave))
	}
	if *dryRun && *requireRuntimeVerified {
		return failValidation(errors.New("--require-runtime-verified cannot be combined with --dry-run"))
	}
	if *maxRetries < 0 {
		return failValidation(fmt.Errorf("invalid --max-retries %d (must be >= 0)", *maxRetries))
	}
	if *agentTimeout <= 0 {
		return failValidation(fmt.Errorf("invalid --agent-timeout %s (must be > 0)", *agentTimeout))
	}
	if strings.TrimSpace(*challenger) != "" && strings.TrimSpace(*challengerCmd) != "" {
		return failValidation(fmt.Errorf("--challenger and --challenger-cmd are mutually exclusive"))
	}
	if strings.TrimSpace(*challengerModel) != "" && strings.TrimSpace(*challenger) == "" && strings.TrimSpace(*challengerCmd) == "" {
		return failValidation(fmt.Errorf("--challenger-model requires --challenger or --challenger-cmd"))
	}
	if *receiptDir != "" && strings.TrimSpace(*receiptDir) == "" {
		return failValidation(errors.New("invalid --receipt-dir path: must not be whitespace-only"))
	}
	if *requiredManifest != "" && strings.TrimSpace(*requiredManifest) == "" {
		return failValidation(errors.New("invalid --required-manifest path: must not be whitespace-only"))
	}
	if _, verErr := adapters.NormalizeReleaseVersion(*gateReleaseVersion); verErr != nil {
		return failValidation(verErr)
	}
	if flagErr := validateExplicitPolicyAndPackFlags(fs); flagErr != nil {
		return failValidation(flagErr)
	}

	pol, err := policy.Default(*polName)
	if err != nil {
		return failValidation(err)
	}
	pack, err := policy.ParsePack(*packName)
	if err != nil {
		return failValidation(err)
	}
	packExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "pack" {
			packExplicit = true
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

	if strings.TrimSpace(*agentCmd) == "" {
		if agentErr := migrate.ValidateAgentName(*agent); agentErr != nil {
			return failValidation(agentErr)
		}
	}
	loadedPlan, planWarning, planErr := loadCheckedPlanFile(sigCtx, repo, *planPath)
	if planErr != nil {
		if errors.Is(planErr, plan.ErrInvalidPlan) {
			return failValidation(planErr)
		}
		if ndjsonStderr || emitter != nil {
			emitCLIErrorEvent(emitter, "migrate", planErr)
		}
		if ndjsonStderr {
			return 1, nil
		}
		return 1, planErr
	}
	// --events ndjson without --events-file reserves stderr for parseable events.
	if planWarning != "" && !ndjsonStderr {
		fmt.Fprintln(os.Stderr, planWarning)
	}

	rep, err := migrate.Run(sigCtx, migrate.Options{
		RepoRoot:               repo,
		Policy:                 pol,
		BaseBranch:             *baseBranch,
		PlanPath:               *planPath,
		LoadedPlan:             loadedPlan,
		Wave:                   *wave,
		StepID:                 *stepID,
		Targets:                targets,
		DryRun:                 *dryRun,
		Resume:                 *resume,
		MaxRetries:             *maxRetries,
		AgentTimeout:           *agentTimeout,
		OpenPRs:                *openPRs,
		InstallGate:            *installGate,
		GateReleaseVersion:     *gateReleaseVersion,
		Agent:                  *agent,
		AgentCmd:               *agentCmd,
		Model:                  *modelName,
		Challenger:             *challenger,
		ChallengerCmd:          *challengerCmd,
		ChallengerModel:        *challengerModel,
		PromptFile:             *promptFile,
		ReportPath:             *reportPath,
		ReceiptDir:             *receiptDir,
		RequiredManifestPath:   *requiredManifest,
		RequireRuntimeVerified: *requireRuntimeVerified,
		LatisVersion:           version,
		Progress:               progress,
		Emitter:                emitter,
	})
	if err != nil {
		if errors.Is(err, migrate.ErrInvalidOption) {
			// migrate.Run already emitted the single terminal run_completed event.
			if ndjsonStderr {
				return 2, nil
			}
			return 2, err
		}
		if ndjsonStderr {
			return 1, nil
		}
		return 1, err
	}

	if *jsonOut {
		writeJSON(rep)
	} else {
		fmt.Print(migrate.RenderMarkdown(rep))
	}

	if rep.HasFailures() {
		return 1, nil
	}
	return 0, nil
}

func runInit(args []string) (int, error) {
	fs := newFlagSet("init", "latis init [path] [flags]")
	target := fs.String("target", "all", "adapter target ("+strings.Join(adapters.ValidTargets, " | ")+")")
	packName := fs.String("pack", string(model.PackPQC), "rule pack for generated CI gates (pqc | hardening | agent-sec | supply-chain | all)")
	releaseVersion := fs.String("release-version", "", "optional Latis release version pinned in generated CI workflows (e.g. "+adapters.DefaultReleaseVersion+")")
	hooks := fs.Bool("hooks", false, "write opt-in passive verification hook (.latis/hooks/pre-commit-verify.sh) and MCP config snippet (never overwrites existing .mcp.json)")
	force := fs.Bool("force", false, "overwrite existing adapter files that differ from generated templates (never overwrites .mcp.json)")

	repo, err := parseRepoFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if flagErr := validateExplicitPolicyAndPackFlags(fs); flagErr != nil {
		return 2, flagErr
	}
	pack, err := policy.ParsePack(*packName)
	if err != nil {
		return 2, err
	}
	if _, verErr := adapters.NormalizeReleaseVersion(*releaseVersion); verErr != nil {
		return 2, verErr
	}

	res, err := adapters.InitWithResult(repo, *target, adapters.InitOptions{
		Pack:           string(pack),
		ReleaseVersion: *releaseVersion,
		Hooks:          *hooks,
		Force:          *force,
	})
	if err != nil {
		return 1, err
	}
	noun := "files"
	if len(res.WrittenFiles) == 1 {
		noun = "file"
	}
	fmt.Printf("latis init (%s): wrote %d %s\n", *target, len(res.WrittenFiles), noun)
	for _, w := range res.WrittenFiles {
		fmt.Printf("  - %s\n", w)
	}
	if len(res.UnchangedFiles) > 0 {
		uNoun := "files"
		if len(res.UnchangedFiles) == 1 {
			uNoun = "file"
		}
		fmt.Printf("unchanged: %d %s\n", len(res.UnchangedFiles), uNoun)
	}
	if len(res.SkippedFiles) > 0 {
		var replaceable, protected []string
		for _, s := range res.SkippedFiles {
			if s == ".mcp.json" {
				protected = append(protected, s)
			} else {
				replaceable = append(replaceable, s)
			}
		}
		if len(replaceable) > 0 {
			sNoun := "files"
			if len(replaceable) == 1 {
				sNoun = "file"
			}
			fmt.Printf("skipped %d existing differing %s (re-run with --force to overwrite):\n", len(replaceable), sNoun)
			for _, s := range replaceable {
				fmt.Printf("  - %s\n", s)
			}
		}
		if len(protected) > 0 {
			fmt.Println("preserved existing .mcp.json (never overwritten; see .latis/mcp.example.json)")
		}
	}
	if res.HookActivationHint != "" {
		fmt.Printf("activate pre-commit hook:\n  %s\n", res.HookActivationHint)
	}
	return 0, nil
}

func runFeedback(args []string) (int, error) {
	if len(args) > 0 && isHelpArg(args[0]) {
		printCommands(os.Stdout, feedbackCommands)
		return 0, nil
	}
	if len(args) == 0 || args[0] != "set" {
		return 2, errors.New("expected 'latis feedback set' (run 'latis feedback set --help' for flags)")
	}
	fs := newFlagSet("feedback set", "latis feedback set --fingerprint <fp> --status <status> [flags]")
	repo := fs.String("repo", ".", "repository root")
	fp := fs.String("fingerprint", "", "finding fingerprint (required)")
	status := fs.String("status", "", "useful | false_positive | technically_correct_but_unimportant")
	rule := fs.String("rule", "", "rule ID")
	file := fs.String("file", "", "relative file path")
	reason := fs.String("reason", "", "triage or waiver rationale")
	expires := fs.String("expires", "", "optional expiry date (YYYY-MM-DD or RFC3339)")

	posArgs, err := parseInterleavedFlags(fs, args[1:])
	if err != nil {
		return 2, err
	}
	if len(posArgs) > 0 {
		return 2, fmt.Errorf("unexpected positional arguments to feedback set: %v", posArgs)
	}
	if *fp == "" || *status == "" {
		return 2, fmt.Errorf("--fingerprint and --status are required")
	}
	fingerprint, fpErr := parseFindingFingerprint(*fp)
	if fpErr != nil {
		return 2, fpErr
	}
	if expErr := rejectPastExpiry(*expires, time.Now()); expErr != nil {
		return 2, expErr
	}
	if dirErr := requireDirectory("--repo path", *repo); dirErr != nil {
		return 2, dirErr
	}

	entry := policy.FeedbackEntry{
		Fingerprint: fingerprint,
		RuleID:      model.RuleID(*rule),
		File:        *file,
		Status:      model.FeedbackStatus(*status),
		Reason:      *reason,
		ExpiresAt:   *expires,
	}
	if valErr := (&policy.FeedbackLedger{}).Upsert(entry); valErr != nil {
		return 2, valErr
	}
	if _, err := policy.UpdateFeedback(*repo, func(ledger *policy.FeedbackLedger) error {
		return ledger.Upsert(entry)
	}); err != nil {
		return 1, err
	}
	fmt.Printf("saved feedback for %s (%s) in %s\n", fingerprint, *status, policy.LedgerPath(*repo))
	return 0, nil
}

const auditEpistemicNote = "audit-state records combine static observations and caller-supplied assertions; they are not independently replayable verification receipts"

type auditStatusResponse struct {
	LedgerPath       string                      `json:"ledger_path"`
	Policy           string                      `json:"policy"`
	CommitSHA        string                      `json:"commit_sha"`
	UpdatedAt        string                      `json:"updated_at,omitempty"`
	TotalFiles       int                         `json:"total_files"`
	CleanFiles       int                         `json:"clean_files"`
	SkippableFiles   int                         `json:"skippable_files"`
	TotalFindings    int                         `json:"total_findings"`
	Confirmed        int                         `json:"confirmed"`
	NeedsValidation  int                         `json:"needs_validation"`
	Rejected         int                         `json:"rejected"`
	ManualAssertions int                         `json:"manual_assertions"`
	EpistemicNote    string                      `json:"epistemic_note"`
	Offset           int                         `json:"offset"`
	Limit            int                         `json:"limit"`
	Truncated        bool                        `json:"truncated"`
	Findings         []policy.AuditFindingRecord `json:"findings"`
}

func repoHeadSHA(ctx context.Context, repoRoot string) string {
	out, err := gitutil.Command(ctx, repoRoot, "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func formatAuditStatusFindingLine(rec policy.AuditFindingRecord) string {
	var parts []string
	parts = append(parts, model.SanitizeDisplayText(string(rec.Fingerprint)))
	var locParts []string
	if rec.RuleID != "" {
		locParts = append(locParts, model.SanitizeDisplayText(string(rec.RuleID)))
	}
	if rec.File != "" {
		locParts = append(locParts, model.SanitizeDisplayText(rec.File))
	}
	if len(locParts) > 0 {
		parts = append(parts, "["+strings.Join(locParts, " ")+"]")
	}
	head := strings.Join(parts, " ")
	ev := fmt.Sprintf("%s (%s)", model.SanitizeDisplayText(string(rec.Status)), model.SanitizeDisplayText(string(rec.EvidenceSource)))
	if rec.IsManualAssertion() {
		ev += " (manual assertion)"
		sha := rec.EvidenceCommitSHA
		if sha == "" {
			sha = rec.CommitSHA
		}
		if sha != "" {
			ev += " @ " + model.SanitizeDisplayText(sha)
		}
	} else if rec.EvidenceCommitSHA != "" {
		ev += " @ " + model.SanitizeDisplayText(rec.EvidenceCommitSHA)
	}
	line := fmt.Sprintf("  - %s: %s", head, ev)
	if rec.Reason != "" {
		line += " — " + model.SanitizeDisplayText(rec.Reason)
	}
	return line
}

func runAudit(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("audit subcommand is required (valid: status, set; run 'latis audit --help')")
	}
	if isHelpArg(args[0]) {
		printCommands(os.Stdout, auditCommands)
		return 0, nil
	}
	switch args[0] {
	case "status":
		fs := newFlagSet("audit status", "latis audit status [path] [flags]")
		repoFlag := fs.String("repo", "", "repository root (default \".\")")
		limit := fs.Int("limit", 50, "maximum finding records returned (1..200)")
		offset := fs.Int("offset", 0, "finding record pagination offset (>= 0)")
		jsonOut := fs.Bool("json", true, "print JSON summary to stdout")
		posArgs, err := parseInterleavedFlags(fs, args[1:])
		if err != nil {
			return 2, err
		}
		if len(posArgs) > 1 {
			return 2, fmt.Errorf("unexpected positional arguments to audit status: %v", posArgs[1:])
		}
		if *limit <= 0 || *limit > 200 {
			return 2, fmt.Errorf("invalid --limit %d (valid: 1..200)", *limit)
		}
		if *offset < 0 {
			return 2, fmt.Errorf("invalid --offset %d (must be >= 0)", *offset)
		}
		repo := strings.TrimSpace(*repoFlag)
		if repo != "" && len(posArgs) > 0 {
			return 2, fmt.Errorf("specify repository path either positionally or via --repo, not both")
		}
		if repo == "" {
			if len(posArgs) == 1 {
				repo = posArgs[0]
			} else {
				repo = "."
			}
		}
		if dirErr := requireDirectory("audit status path", repo); dirErr != nil {
			return 2, dirErr
		}
		ledger, err := policy.LoadAuditState(repo)
		if err != nil {
			return 1, err
		}
		sum := ledger.Summarize(repo)
		findings := make([]policy.AuditFindingRecord, 0, len(ledger.Findings))
		for _, rec := range ledger.Findings {
			findings = append(findings, rec)
		}
		sort.Slice(findings, func(i, j int) bool {
			return findings[i].Fingerprint < findings[j].Fingerprint
		})
		startIdx := min(*offset, len(findings))
		endIdx := min(startIdx+*limit, len(findings))
		pageFindings := findings[startIdx:endIdx]

		if *jsonOut {
			writeJSON(auditStatusResponse{
				LedgerPath:       sum.LedgerPath,
				Policy:           sum.Policy,
				CommitSHA:        sum.CommitSHA,
				UpdatedAt:        sum.UpdatedAt,
				TotalFiles:       sum.TotalFiles,
				CleanFiles:       sum.CleanFiles,
				SkippableFiles:   sum.SkippableFiles,
				TotalFindings:    sum.TotalFindings,
				Confirmed:        sum.Confirmed,
				NeedsValidation:  sum.NeedsValidation,
				Rejected:         sum.Rejected,
				ManualAssertions: sum.ManualAssertions,
				EpistemicNote:    auditEpistemicNote,
				Offset:           startIdx,
				Limit:            *limit,
				Truncated:        endIdx < len(findings),
				Findings:         pageFindings,
			})
		} else {
			polLabel := model.SanitizeDisplayText(sum.Policy)
			if polLabel == "" {
				polLabel = "no policy recorded"
				if _, ledgerErr := os.Lstat(policy.AuditStatePath(repo)); errors.Is(ledgerErr, os.ErrNotExist) {
					polLabel = "no ledger"
				}
			}
			findingSummary := fmt.Sprintf("%d confirmed, %d needs_validation, %d rejected",
				sum.Confirmed, sum.NeedsValidation, sum.Rejected)
			if sum.ManualAssertions > 0 {
				noun := "manual assertions"
				if sum.ManualAssertions == 1 {
					noun = "manual assertion"
				}
				findingSummary += fmt.Sprintf(", %d %s", sum.ManualAssertions, noun)
			}
			fmt.Printf("latis audit (%s): %d files (%d clean, %d skippable), %d findings (%s)\n",
				polLabel, sum.TotalFiles, sum.CleanFiles, sum.SkippableFiles, sum.TotalFindings, findingSummary)
			if sum.CommitSHA != "" {
				fmt.Printf("Revision: %s\n", model.SanitizeDisplayText(sum.CommitSHA))
			}
			for _, rec := range pageFindings {
				fmt.Println(formatAuditStatusFindingLine(rec))
			}
			if endIdx < len(findings) {
				fmt.Printf("  ... (%d of %d shown; pass --offset %d for more)\n", len(pageFindings), len(findings), endIdx)
			}
			if sum.TotalFindings > 0 {
				fmt.Printf("Note: %s\n", auditEpistemicNote)
			}
		}
		return 0, nil

	case "set":
		fs := newFlagSet("audit set", "latis audit set --fingerprint <fp> --status <status> [flags]")
		repo := fs.String("repo", ".", "repository root")
		fp := fs.String("fingerprint", "", "finding fingerprint (required)")
		status := fs.String("status", "", "confirmed | needs_validation | rejected")
		evidence := fs.String("evidence", string(model.EvidenceHuman), "static | wire | runtime | challenger | human")
		rule := fs.String("rule", "", "rule ID")
		file := fs.String("file", "", "relative file path or live target ref")
		reason := fs.String("reason", "", "verification or rejection rationale")
		posArgs, err := parseInterleavedFlags(fs, args[1:])
		if err != nil {
			return 2, err
		}
		if len(posArgs) > 0 {
			return 2, fmt.Errorf("unexpected positional arguments to audit set: %v", posArgs)
		}
		trimmedFP := strings.TrimSpace(*fp)
		if trimmedFP == "" || strings.TrimSpace(*status) == "" {
			return 2, fmt.Errorf("--fingerprint and --status are required")
		}
		fingerprint, fpErr := parseFindingFingerprint(trimmedFP)
		if fpErr != nil {
			return 2, fpErr
		}
		if dirErr := requireDirectory("--repo path", *repo); dirErr != nil {
			return 2, dirErr
		}
		headSHA := repoHeadSHA(ctx, *repo)
		rec := policy.AuditFindingRecord{
			Fingerprint:       fingerprint,
			RuleID:            model.RuleID(strings.TrimSpace(*rule)),
			File:              strings.TrimSpace(*file),
			Status:            model.AuditStatus(strings.TrimSpace(*status)),
			EvidenceSource:    model.EvidenceSource(strings.TrimSpace(*evidence)),
			ManualAssertion:   true,
			Origin:            "manual",
			EvidenceCommitSHA: headSHA,
			Reason:            strings.TrimSpace(*reason),
		}
		if valErr := policy.NewAuditStateLedger().UpsertFinding(rec); valErr != nil {
			return 2, valErr
		}
		if _, err := policy.UpdateAuditState(*repo, func(ledger *policy.AuditStateLedger) error {
			return ledger.UpsertFinding(rec)
		}); err != nil {
			return 1, err
		}
		fmt.Printf("saved audit state for %s (%s/%s) in %s\n", fingerprint, strings.TrimSpace(*status), strings.TrimSpace(*evidence), policy.AuditStatePath(*repo))
		return 0, nil

	default:
		return 2, fmt.Errorf("unknown audit subcommand %q (valid: status, set)", args[0])
	}
}

func runRollup(args []string) (int, error) {
	fs := newFlagSet("rollup", "latis rollup [files...] [flags]")
	dir := fs.String("dir", "", "directory containing *.json CycloneDX CBOM files")
	ndjsonPath := fs.String("ndjson", "", "write flat estate NDJSON for DuckDB read_json_auto")
	sqlPath := fs.String("sql", "", "write DuckDB SQL table and view definitions")
	jsonOut := fs.Bool("json", true, "print JSON estate summary to stdout (false prints human summary)")

	posArgs, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return 2, err
	}

	paths := append([]string{}, posArgs...)
	if *dir != "" {
		entries, readErr := os.ReadDir(*dir)
		if readErr != nil {
			return 1, readErr
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				paths = append(paths, filepath.Join(*dir, e.Name()))
			}
		}
	}

	paths, duplicates := dedupeInputFiles(paths)
	for _, p := range duplicates {
		fmt.Fprintf(os.Stderr, "warning: skipped %s (already listed)\n", model.SanitizeDisplayText(p))
	}

	sum, err := rollup.AggregateFiles(paths)
	if err != nil {
		return 2, err
	}

	if *ndjsonPath != "" {
		b, err := rollup.RenderNDJSON(sum.Assets)
		if err != nil {
			return 1, err
		}
		if err := os.WriteFile(*ndjsonPath, b, 0o600); err != nil {
			return 1, err
		}
	}
	if *sqlPath != "" {
		targetNDJSON := *ndjsonPath
		if targetNDJSON == "" {
			targetNDJSON = "estate-assets.ndjson"
		}
		if err := os.WriteFile(*sqlPath, []byte(rollup.RenderDuckDBSQL(targetNDJSON)), 0o600); err != nil {
			return 1, err
		}
	}

	if *jsonOut {
		writeJSON(sum)
	} else {
		fmt.Print(renderRollupText(sum))
	}
	return 0, nil
}

func renderRollupText(sum *rollup.Summary) string {
	readiness := func(available bool, pct float64) string {
		if !available {
			return "readiness n/a"
		}
		return fmt.Sprintf("%.1f%% ready", pct)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "latis rollup: %d repos, %d assets, %s\n", sum.TotalRepos, sum.TotalAssets, readiness(sum.ReadinessAvailable, sum.ReadinessPct))
	fmt.Fprintf(&b, "Posture: %d pqc-ready, %d stopgap, %d quantum-safe, %d quantum-vulnerable\n",
		sum.PQCReady, sum.Stopgap, sum.QuantumSafe, sum.QuantumVulnerable)
	if len(sum.Repos) > 0 {
		b.WriteString("Repos:\n")
	}
	for _, r := range sum.Repos {
		fmt.Fprintf(&b, "  - %s: %d assets, %d quantum-vulnerable, %s\n",
			model.SanitizeDisplayText(r.Repo), r.TotalAssets, r.QuantumVulnerable, readiness(r.ReadinessAvailable, r.ReadinessPct))
	}
	if len(sum.TopVulnerable) > 0 {
		b.WriteString("Top quantum-vulnerable algorithms:\n")
	}
	for _, v := range sum.TopVulnerable {
		fmt.Fprintf(&b, "  - %s: %d\n", model.SanitizeDisplayText(v.Name), v.Count)
	}
	return b.String()
}

func runFleet(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("fleet subcommand is required (valid: run, status, prs, verify-rollout, claim, renew, complete, release; run 'latis fleet --help')")
	}
	switch args[0] {
	case "-h", "--help", "help":
		printCommands(os.Stdout, fleetCommands)
		return 0, nil

	case "run":
		fs := newFlagSet("fleet run", "latis fleet run [flags]")
		manifestPath := fs.String("manifest", "", "path to fleet manifest JSON file")
		reposDir := fs.String("repos-dir", "", "directory containing child git repositories to auto-discover")
		reposCSV := fs.String("repos", "", "comma-separated local repository paths")
		tagsCSV := fs.String("tags", "", "optional comma-separated manifest repo tags filter")
		fleetName := fs.String("name", "", "optional fleet name label (defaults to manifest name or \"latis-fleet\")")
		stateDir := fs.String("state-dir", fleet.DefaultStateDir, "directory for resumable checkpoint, CBOMs, SARIFs, and DuckDB estate SQL")
		resume := fs.Bool("resume", false, "resume from existing checkpoint in --state-dir, skipping unchanged completed repos")
		polName := fs.String("policy", "", "default policy profile (overrides manifest default; per-repo manifest policy takes precedence)")
		packName := fs.String("pack", "", "default rule pack (pqc | hardening | agent-sec | supply-chain | all; overrides manifest default; per-repo manifest pack takes precedence)")
		baseBranch := fs.String("base", "", "default base git branch (defaults to manifest base_branch or \"main\")")
		includeTests := fs.Bool("include-tests", false, "include findings in test files")
		useAuditState := fs.Bool("use-audit-state", false, "skip unchanged clean non-asset files recorded in each repo's .latis/audit-state.json")
		saveAuditState := fs.Bool("save-audit-state", false, "persist coverage ledger in each repo's .latis/audit-state.json (inventory/dry-run only)")
		discoverEndpoints := fs.Bool("discover", true, "run zero-config endpoint discovery per repo")
		probeLive := fs.Bool("probe-live", false, "dial discovered live TLS/SSH/JWKS endpoints per repo")
		probeInsecure := fs.Bool("probe-insecure", false, "skip TLS cert verification when --probe-live is set")
		probeVantageName := fs.String("probe-vantage", string(probe.VantageExternal), "live probe network vantage (external | internal)")
		probeTimeout := fs.Duration("probe-timeout", 5*time.Second, "per-endpoint dial timeout when --probe-live is set")
		probeConcurrency := fs.Int("probe-concurrency", 8, "concurrent live probes per repo when --probe-live is set")
		concurrency := fs.Int("concurrency", 1, fmt.Sprintf("bounded parallel repo workers for migration (1..%d)", fleet.MaxConcurrency))
		doMigrate := fs.Bool("migrate", false, "execute wave-budgeted autonomous remediation across candidate repositories")
		dryRun := fs.Bool("dry-run", false, "emit remediation plans and briefs without editing files or creating branches")
		maxWave := fs.Int("max-wave", 0, "global wave ceiling (0 = all waves 1..3; 1..3 caps remediation wave)")
		maxRepos := fs.Int("max-repos", 0, "maximum repositories to migrate in this run (0 = unlimited)")
		maxSteps := fs.Int("max-steps", 0, "maximum total migration steps to execute across the fleet in this run (0 = unlimited)")
		maxOpenPRs := fs.Int("max-open-prs", 0, "maximum open PRs across the fleet when --open-prs is set (0 = unlimited)")
		maxRetries := fs.Int("max-retries", migrate.DefaultMaxRetries, "maximum retries per migration step before plateau stop")
		agentTimeout := fs.Duration("agent-timeout", migrate.DefaultAgentTimeout, "per-attempt timeout for each agent invocation")
		openPRs := fs.Bool("open-prs", false, "open pull requests with gh pr create on verified migration steps")
		installGate := fs.Bool("install-gate", false, "install the Latis PR downgrade gate on pack-aware branch (pqc/install-gate, harden/install-gate, agent-sec/install-gate, supply-chain/install-gate, or security/install-gate) per migrated repo")
		gateReleaseVersion := fs.String("gate-release-version", "", "optional Latis release version pinned in --install-gate CI workflows (default "+adapters.DefaultReleaseVersion+"; minimum "+adapters.MinAgentSecReleaseVersion+" for --pack agent-sec or --pack all, "+adapters.MinSupplyChainReleaseVersion+" for --pack supply-chain and for running its checks with --pack all)")
		agent := fs.String("agent", "auto", "agent runner (auto | claude | codex | opencode | agy | pi | byok | openai | anthropic)")
		agentCmd := fs.String("agent-cmd", "", "custom agent command template (placeholders: {prompt_file}, {prompt}, {repo}, {step}, {wave}, {branch}, {base}, {model})")
		modelName := fs.String("model", "", "optional model override for the agent runner or BYOK API")
		challenger := fs.String("challenger", "", "optional fresh-context adversarial challenger agent (claude | codex | opencode | agy | pi | byok | openai | anthropic)")
		challengerCmd := fs.String("challenger-cmd", "", "optional custom adversarial challenger command template (placeholders: {prompt_file}, {prompt}, {repo}, {step}, {wave}, {branch}, {base}, {model})")
		challengerModel := fs.String("challenger-model", "", "optional model override for the adversarial challenger agent")
		promptFile := fs.String("prompt-file", "", "optional Markdown prompt override layered on each migrated repo")
		failFast := fs.Bool("fail-fast", false, "stop processing remaining repos after the first failed or plateaued repo")
		reportPath := fs.String("report", "", "write full structured JSON fleet report to path")
		eventsFmt := fs.String("events", "", "optional structured event stream format (ndjson)")
		eventsFile := fs.String("events-file", "", "optional path to write structured NDJSON events")
		jsonOut := fs.Bool("json", true, "print structured JSON fleet report to stdout (false prints Markdown)")

		earlyNDJSONStderr := detectNDJSONStderrMode(fs, args[1:])
		if earlyNDJSONStderr {
			fs.SetOutput(io.Discard)
		}
		posArgs, parseErr := parseInterleavedFlags(fs, args[1:])
		if parseErr != nil {
			if errors.Is(parseErr, flag.ErrHelp) {
				return 0, flag.ErrHelp
			}
			if earlyNDJSONStderr {
				emitCLIErrorEvent(nil, "fleet", parseErr)
				return 2, nil
			}
			return 2, parseErr
		}

		if valErr := validateReportAndEventsPaths(*reportPath, *eventsFile); valErr != nil {
			if earlyNDJSONStderr {
				emitCLIErrorEvent(nil, "fleet", valErr)
				return 2, nil
			}
			return 2, valErr
		}

		progress, emitter, ndjsonStderr, closeEvents, err := configureEventOutput(*eventsFmt, *eventsFile, *dryRun)
		if err != nil {
			if earlyNDJSONStderr {
				emitCLIErrorEvent(nil, "fleet", err)
				return 2, nil
			}
			return 2, err
		}
		defer closeEvents()

		failValidation := func(valErr error) (int, error) {
			if ndjsonStderr || emitter != nil {
				emitCLIErrorEvent(emitter, "fleet", valErr)
			}
			if ndjsonStderr {
				return 2, nil
			}
			return 2, valErr
		}

		if len(posArgs) > 0 {
			return failValidation(fmt.Errorf("unexpected positional arguments to fleet run: %v", posArgs))
		}
		if *maxWave < 0 || *maxWave > 3 {
			return failValidation(fmt.Errorf("invalid --max-wave %d (valid: 0..3)", *maxWave))
		}
		if *maxRepos < 0 || *maxSteps < 0 || *maxOpenPRs < 0 {
			return failValidation(fmt.Errorf("--max-repos, --max-steps, and --max-open-prs must be >= 0"))
		}
		if *maxRetries < 0 {
			return failValidation(fmt.Errorf("invalid --max-retries %d (must be >= 0)", *maxRetries))
		}
		if *agentTimeout <= 0 {
			return failValidation(fmt.Errorf("invalid --agent-timeout %s (must be > 0)", *agentTimeout))
		}
		if *probeTimeout <= 0 {
			return failValidation(fmt.Errorf("invalid --probe-timeout %s (must be > 0)", *probeTimeout))
		}
		if *probeConcurrency <= 0 {
			return failValidation(fmt.Errorf("invalid --probe-concurrency %d (must be > 0)", *probeConcurrency))
		}
		if *concurrency < 1 || *concurrency > fleet.MaxConcurrency {
			return failValidation(fmt.Errorf("invalid --concurrency %d (valid: 1..%d)", *concurrency, fleet.MaxConcurrency))
		}
		if *probeLive && !*discoverEndpoints {
			return failValidation(fmt.Errorf("--probe-live requires --discover=true"))
		}
		if *probeInsecure && !*probeLive {
			return failValidation(fmt.Errorf("--probe-insecure requires --probe-live"))
		}
		probeVantage := probe.Vantage(strings.ToLower(strings.TrimSpace(*probeVantageName)))
		if !probeVantage.IsValid() {
			return failValidation(fmt.Errorf("invalid --probe-vantage %q (valid: external, internal)", *probeVantageName))
		}
		if (*openPRs || *installGate) && !*doMigrate {
			return failValidation(fmt.Errorf("--open-prs and --install-gate require --migrate"))
		}
		if _, verErr := adapters.NormalizeReleaseVersion(*gateReleaseVersion); verErr != nil {
			return failValidation(verErr)
		}
		if flagErr := validateExplicitPolicyAndPackFlags(fs); flagErr != nil {
			return failValidation(flagErr)
		}
		if *manifestPath != "" && strings.TrimSpace(*manifestPath) == "" {
			return failValidation(errors.New("invalid --manifest path: must not be whitespace-only"))
		}
		if strings.TrimSpace(*polName) != "" {
			if _, polErr := policy.Default(*polName); polErr != nil {
				return failValidation(polErr)
			}
		}
		var pack model.PackID
		if strings.TrimSpace(*packName) != "" {
			var packErr error
			pack, packErr = policy.ParsePack(*packName)
			if packErr != nil {
				return failValidation(packErr)
			}
		}
		if strings.TrimSpace(*challenger) != "" && strings.TrimSpace(*challengerCmd) != "" {
			return failValidation(fmt.Errorf("--challenger and --challenger-cmd are mutually exclusive"))
		}
		if strings.TrimSpace(*challengerModel) != "" && strings.TrimSpace(*challenger) == "" && strings.TrimSpace(*challengerCmd) == "" {
			return failValidation(fmt.Errorf("--challenger-model requires --challenger or --challenger-cmd"))
		}
		if *saveAuditState && *doMigrate && !*dryRun {
			return failValidation(fmt.Errorf("--save-audit-state cannot be combined with non-dry-run --migrate"))
		}

		var repoPaths []string
		for _, tok := range strings.Split(*reposCSV, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				repoPaths = append(repoPaths, tok)
			}
		}
		if strings.TrimSpace(*manifestPath) == "" && strings.TrimSpace(*reposDir) == "" && len(repoPaths) == 0 {
			return failValidation(fmt.Errorf("fleet run requires at least one of --manifest, --repos-dir, or --repos"))
		}
		if strings.TrimSpace(*manifestPath) != "" {
			if _, manifestErr := fleet.LoadManifest(*manifestPath); manifestErr != nil {
				return failValidation(manifestErr)
			}
		}
		var tags []string
		for _, tok := range strings.Split(*tagsCSV, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				tags = append(tags, tok)
			}
		}

		rep, err := fleet.Run(ctx, fleet.Options{
			ManifestPath:      *manifestPath,
			ReposDir:          *reposDir,
			RepoPaths:         repoPaths,
			Tags:              tags,
			FleetName:         *fleetName,
			StateDir:          *stateDir,
			Resume:            *resume,
			PolicyName:        *polName,
			Pack:              pack,
			BaseBranch:        *baseBranch,
			IncludeTests:      *includeTests,
			UseAuditState:     *useAuditState,
			SaveAuditState:    *saveAuditState,
			DiscoverEndpoints: *discoverEndpoints,
			ProbeLive:         *probeLive,
			ProbeInsecure:     *probeInsecure,
			ProbeVantage:      probeVantage,
			ProbeTimeout:      *probeTimeout,
			ProbeConcurrency:  *probeConcurrency,
			Concurrency:       *concurrency,
			Migrate:           *doMigrate,
			DryRun:            *dryRun,
			Budget: fleet.Budget{
				MaxWave:    *maxWave,
				MaxRepos:   *maxRepos,
				MaxSteps:   *maxSteps,
				MaxOpenPRs: *maxOpenPRs,
			},
			MaxRetries:         *maxRetries,
			AgentTimeout:       *agentTimeout,
			OpenPRs:            *openPRs,
			InstallGate:        *installGate,
			GateReleaseVersion: *gateReleaseVersion,
			Agent:              *agent,
			AgentCmd:           *agentCmd,
			Model:              *modelName,
			Challenger:         *challenger,
			ChallengerCmd:      *challengerCmd,
			ChallengerModel:    *challengerModel,
			PromptFile:         *promptFile,
			ReportPath:         *reportPath,
			FailFast:           *failFast,
			Version:            version,
			Progress:           progress,
			Emitter:            emitter,
		})
		if err != nil {
			if ndjsonStderr {
				return 1, nil
			}
			return 1, err
		}

		if *jsonOut {
			writeJSON(rep)
		} else {
			fmt.Print(fleet.RenderMarkdown(rep))
		}
		if rep.HasFailures() {
			return 1, nil
		}
		return 0, nil

	case "status":
		fs := newFlagSet("fleet status", "latis fleet status [flags]")
		stateDir := fs.String("state-dir", fleet.DefaultStateDir, "fleet state directory containing checkpoint.json")
		jsonOut := fs.Bool("json", true, "print structured JSON status to stdout (false prints Markdown)")
		posArgs, err := parseInterleavedFlags(fs, args[1:])
		if err != nil {
			return 2, err
		}
		if len(posArgs) > 0 {
			return 2, fmt.Errorf("unexpected positional arguments to fleet status: %v", posArgs)
		}
		rep, err := fleet.Status(*stateDir)
		if err != nil {
			return 1, err
		}
		if *jsonOut {
			writeJSON(rep)
		} else {
			fmt.Print(fleet.RenderMarkdown(rep))
		}
		return 0, nil

	case "prs":
		fs := newFlagSet("fleet prs", "latis fleet prs [flags]")
		stateDir := fs.String("state-dir", fleet.DefaultStateDir, "fleet state directory containing checkpoint.json")
		statusFilter := fs.String("status", "all", "filter PRs by status (all | local_branch | opened | merged | closed)")
		jsonOut := fs.Bool("json", true, "print JSON PR list to stdout (false prints Markdown table)")
		posArgs, err := parseInterleavedFlags(fs, args[1:])
		if err != nil {
			return 2, err
		}
		if len(posArgs) > 0 {
			return 2, fmt.Errorf("unexpected positional arguments to fleet prs: %v", posArgs)
		}
		filter := strings.ToLower(strings.TrimSpace(*statusFilter))
		if filter != "" && filter != "all" && !fleet.PRStatus(filter).IsValid() {
			return 2, fmt.Errorf("invalid --status %q (valid: all, local_branch, opened, merged, closed)", *statusFilter)
		}
		prs, err := fleet.ListPRs(*stateDir, filter)
		if err != nil {
			return 1, err
		}
		if *jsonOut {
			writeJSON(prs)
		} else {
			fmt.Print(fleet.RenderPRsMarkdown(prs))
		}
		return 0, nil

	case "verify-rollout":
		fs := newFlagSet("fleet verify-rollout", "latis fleet verify-rollout [flags]")
		stateDir := fs.String("state-dir", fleet.DefaultStateDir, "fleet state directory containing checkpoint.json")
		repoID := fs.String("repo", "", "optional repository ID to verify (defaults to all awaiting_rollout / runtime_verified repos)")
		maxAge := fs.Duration("max-age", fleet.DefaultObservationMaxAge, "maximum allowed age for live probe observations (must be >= 1s)")
		insecure := fs.Bool("insecure", false, "skip TLS cert verification during rollout probes")
		timeout := fs.Duration("timeout", 5*time.Second, "per-endpoint dial timeout during rollout probes")
		concurrency := fs.Int("concurrency", 8, "concurrent live probes per repo")
		vantageName := fs.String("vantage", "", "optional probe network vantage override (external | internal)")
		eventsFmt := fs.String("events", "", "optional structured event stream format (ndjson)")
		eventsFile := fs.String("events-file", "", "optional path to write structured NDJSON events")
		jsonOut := fs.Bool("json", true, "print structured JSON rollout report to stdout (false prints Markdown)")

		earlyNDJSONStderr := detectNDJSONStderrMode(fs, args[1:])
		if earlyNDJSONStderr {
			fs.SetOutput(io.Discard)
		}
		posArgs, parseErr := parseInterleavedFlags(fs, args[1:])
		if parseErr != nil {
			if errors.Is(parseErr, flag.ErrHelp) {
				return 0, flag.ErrHelp
			}
			if earlyNDJSONStderr {
				emitCLIErrorEvent(nil, "fleet-verify-rollout", parseErr)
				return 2, nil
			}
			return 2, parseErr
		}

		if valErr := validateReportAndEventsPaths("", *eventsFile); valErr != nil {
			if earlyNDJSONStderr {
				emitCLIErrorEvent(nil, "fleet-verify-rollout", valErr)
				return 2, nil
			}
			return 2, valErr
		}

		progress, emitter, ndjsonStderr, closeEvents, err := configureEventOutput(*eventsFmt, *eventsFile, false)
		if err != nil {
			if earlyNDJSONStderr {
				emitCLIErrorEvent(nil, "fleet-verify-rollout", err)
				return 2, nil
			}
			return 2, err
		}
		defer closeEvents()

		failValidation := func(valErr error) (int, error) {
			if ndjsonStderr || emitter != nil {
				emitCLIErrorEvent(emitter, "fleet-verify-rollout", valErr)
			}
			if ndjsonStderr {
				return 2, nil
			}
			return 2, valErr
		}

		if len(posArgs) > 0 {
			return failValidation(fmt.Errorf("unexpected positional arguments to fleet verify-rollout: %v", posArgs))
		}
		if *maxAge < time.Second {
			return failValidation(fmt.Errorf("invalid --max-age %s (must be >= 1s)", *maxAge))
		}
		if *maxAge%time.Second != 0 {
			return failValidation(fmt.Errorf("invalid --max-age %s (must be a whole number of seconds)", *maxAge))
		}
		if *timeout <= 0 {
			return failValidation(fmt.Errorf("invalid --timeout %s (must be > 0)", *timeout))
		}
		if *concurrency <= 0 {
			return failValidation(fmt.Errorf("invalid --concurrency %d (must be > 0)", *concurrency))
		}
		var vantage probe.Vantage
		if strings.TrimSpace(*vantageName) != "" {
			vantage = probe.Vantage(strings.ToLower(strings.TrimSpace(*vantageName)))
			if !vantage.IsValid() {
				return failValidation(fmt.Errorf("invalid --vantage %q (valid: external, internal)", *vantageName))
			}
		}

		rep, err := fleet.VerifyRollout(ctx, fleet.VerifyRolloutOptions{
			StateDir:    *stateDir,
			RepoID:      *repoID,
			MaxAge:      *maxAge,
			Insecure:    *insecure,
			Timeout:     *timeout,
			Concurrency: *concurrency,
			Vantage:     vantage,
			Version:     version,
			Progress:    progress,
			Emitter:     emitter,
		})
		if err != nil {
			if ndjsonStderr {
				return 1, nil
			}
			return 1, err
		}
		if *jsonOut {
			writeJSON(rep)
		} else {
			fmt.Print(fleet.RenderRolloutMarkdown(rep))
		}
		if rep.HasFailures() {
			return 1, nil
		}
		return 0, nil

	case "claim":
		fs := newFlagSet("fleet claim", "latis fleet claim --repo <id> --step <id> --owner <id> [flags]")
		stateDir := fs.String("state-dir", fleet.DefaultStateDir, "fleet state directory containing checkpoint.json")
		repoID := fs.String("repo", "", "repository ID (required)")
		stepID := fs.String("step", "", "step ID (required)")
		ownerID := fs.String("owner", "", "lease owner ID (required)")
		ttl := fs.Duration("ttl", fleet.DefaultLeaseTTL, "lease duration (must be > 0)")
		reserveRepos := fs.Int("reserve-repos", 1, "repos budget reservation (>= 0)")
		reserveSteps := fs.Int("reserve-steps", 1, "steps budget reservation (>= 0)")
		reservePRs := fs.Int("reserve-prs", 0, "open PRs budget reservation (>= 0)")
		worktree := fs.String("worktree", "", "optional worktree path associated with the lease")
		jsonOut := fs.Bool("json", true, "print claimed TaskLease JSON to stdout")
		posArgs, err := parseInterleavedFlags(fs, args[1:])
		if err != nil {
			return 2, err
		}
		if len(posArgs) > 0 {
			return 2, fmt.Errorf("unexpected positional arguments to fleet claim: %v", posArgs)
		}
		if strings.TrimSpace(*repoID) == "" || strings.TrimSpace(*stepID) == "" || strings.TrimSpace(*ownerID) == "" {
			return 2, errors.New("--repo, --step, and --owner are required")
		}
		if *ttl <= 0 || *ttl > fleet.MaxLeaseTTL {
			return 2, fmt.Errorf("invalid --ttl %s (must be > 0 and <= %s)", *ttl, fleet.MaxLeaseTTL)
		}
		if *reserveRepos < 0 || *reserveSteps < 0 || *reservePRs < 0 {
			return 2, errors.New("--reserve-repos, --reserve-steps, and --reserve-prs must be >= 0")
		}
		lease, err := fleet.ClaimTask(ctx, *stateDir, fleet.ClaimRequest{
			RepoID:        *repoID,
			StepID:        *stepID,
			OwnerID:       *ownerID,
			TTL:           *ttl,
			ReservedRepos: *reserveRepos,
			ReservedSteps: *reserveSteps,
			ReservedPRs:   *reservePRs,
			WorktreePath:  *worktree,
		}, time.Now)
		if err != nil {
			if errors.Is(err, fleet.ErrInvalidLeaseRequest) {
				return 2, err
			}
			return 1, err
		}
		if *jsonOut {
			writeJSON(lease)
		} else {
			fmt.Printf("claimed %s owner=%s token=%d expires_at=%s\n", lease.TaskID, lease.OwnerID, lease.FencingToken, lease.ExpiresAt)
		}
		return 0, nil

	case "renew":
		fs := newFlagSet("fleet renew", "latis fleet renew --repo <id> --step <id> --owner <id> --token <n> [flags]")
		stateDir := fs.String("state-dir", fleet.DefaultStateDir, "fleet state directory containing checkpoint.json")
		repoID := fs.String("repo", "", "repository ID (required)")
		stepID := fs.String("step", "", "step ID (required)")
		ownerID := fs.String("owner", "", "lease owner ID (required)")
		token := fs.Uint64("token", 0, "current fencing token (required, > 0)")
		ttl := fs.Duration("ttl", fleet.DefaultLeaseTTL, "extension duration from now (must be > 0)")
		jsonOut := fs.Bool("json", true, "print renewed TaskLease JSON to stdout")
		posArgs, err := parseInterleavedFlags(fs, args[1:])
		if err != nil {
			return 2, err
		}
		if len(posArgs) > 0 {
			return 2, fmt.Errorf("unexpected positional arguments to fleet renew: %v", posArgs)
		}
		if strings.TrimSpace(*repoID) == "" || strings.TrimSpace(*stepID) == "" || strings.TrimSpace(*ownerID) == "" || *token == 0 {
			return 2, errors.New("--repo, --step, --owner, and --token (> 0) are required")
		}
		if *ttl <= 0 || *ttl > fleet.MaxLeaseTTL {
			return 2, fmt.Errorf("invalid --ttl %s (must be > 0 and <= %s)", *ttl, fleet.MaxLeaseTTL)
		}
		lease, err := fleet.RenewLease(ctx, *stateDir, fleet.RenewRequest{
			RepoID:       *repoID,
			StepID:       *stepID,
			OwnerID:      *ownerID,
			FencingToken: *token,
			TTL:          *ttl,
		}, time.Now)
		if err != nil {
			if errors.Is(err, fleet.ErrInvalidLeaseRequest) {
				return 2, err
			}
			return 1, err
		}
		if *jsonOut {
			writeJSON(lease)
		} else {
			fmt.Printf("renewed %s owner=%s token=%d expires_at=%s\n", lease.TaskID, lease.OwnerID, lease.FencingToken, lease.ExpiresAt)
		}
		return 0, nil

	case "complete":
		fs := newFlagSet("fleet complete", "latis fleet complete --repo <id> --step <id> --owner <id> --token <n> [flags]")
		stateDir := fs.String("state-dir", fleet.DefaultStateDir, "fleet state directory containing checkpoint.json")
		repoID := fs.String("repo", "", "repository ID (required)")
		stepID := fs.String("step", "", "step ID (required)")
		ownerID := fs.String("owner", "", "lease owner ID (required)")
		token := fs.Uint64("token", 0, "current fencing token (required, > 0)")
		reposUsed := fs.Int("repos-used", 0, "actual repos used (switches from reserved counters to explicit counters)")
		stepsUsed := fs.Int("steps-used", 0, "actual steps used (switches from reserved counters to explicit counters)")
		prsUsed := fs.Int("prs-used", 0, "actual open PRs used (switches from reserved counters to explicit counters)")
		jsonOut := fs.Bool("json", true, "print completed TaskLease JSON to stdout")
		posArgs, err := parseInterleavedFlags(fs, args[1:])
		if err != nil {
			return 2, err
		}
		if len(posArgs) > 0 {
			return 2, fmt.Errorf("unexpected positional arguments to fleet complete: %v", posArgs)
		}
		if strings.TrimSpace(*repoID) == "" || strings.TrimSpace(*stepID) == "" || strings.TrimSpace(*ownerID) == "" || *token == 0 {
			return 2, errors.New("--repo, --step, --owner, and --token (> 0) are required")
		}
		explicitUsage := false
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "repos-used", "steps-used", "prs-used":
				explicitUsage = true
			}
		})
		if explicitUsage && (*reposUsed < 0 || *stepsUsed < 0 || *prsUsed < 0) {
			return 2, errors.New("--repos-used, --steps-used, and --prs-used must be >= 0")
		}
		var lease fleet.TaskLease
		if explicitUsage {
			lease, err = fleet.ReconcileTaskResult(ctx, *stateDir, fleet.ReconcileRequest{
				RepoID:       *repoID,
				StepID:       *stepID,
				OwnerID:      *ownerID,
				FencingToken: *token,
				ReposUsed:    *reposUsed,
				StepsUsed:    *stepsUsed,
				PRsUsed:      *prsUsed,
			}, time.Now)
		} else {
			lease, err = fleet.CompleteTask(ctx, *stateDir, fleet.CompleteRequest{
				RepoID:       *repoID,
				StepID:       *stepID,
				OwnerID:      *ownerID,
				FencingToken: *token,
			}, time.Now)
		}
		if err != nil {
			if errors.Is(err, fleet.ErrInvalidLeaseRequest) {
				return 2, err
			}
			return 1, err
		}
		if *jsonOut {
			writeJSON(lease)
		} else {
			fmt.Printf("completed %s owner=%s token=%d\n", lease.TaskID, lease.OwnerID, lease.FencingToken)
		}
		return 0, nil

	case "release":
		fs := newFlagSet("fleet release", "latis fleet release --repo <id> --step <id> --owner <id> --token <n> [flags]")
		stateDir := fs.String("state-dir", fleet.DefaultStateDir, "fleet state directory containing checkpoint.json")
		repoID := fs.String("repo", "", "repository ID (required)")
		stepID := fs.String("step", "", "step ID (required)")
		ownerID := fs.String("owner", "", "lease owner ID (required)")
		token := fs.Uint64("token", 0, "current fencing token (required, > 0)")
		jsonOut := fs.Bool("json", true, "print released TaskLease JSON to stdout")
		posArgs, err := parseInterleavedFlags(fs, args[1:])
		if err != nil {
			return 2, err
		}
		if len(posArgs) > 0 {
			return 2, fmt.Errorf("unexpected positional arguments to fleet release: %v", posArgs)
		}
		if strings.TrimSpace(*repoID) == "" || strings.TrimSpace(*stepID) == "" || strings.TrimSpace(*ownerID) == "" || *token == 0 {
			return 2, errors.New("--repo, --step, --owner, and --token (> 0) are required")
		}
		lease, err := fleet.ReleaseLease(ctx, *stateDir, fleet.ReleaseRequest{
			RepoID:       *repoID,
			StepID:       *stepID,
			OwnerID:      *ownerID,
			FencingToken: *token,
		}, time.Now)
		if err != nil {
			if errors.Is(err, fleet.ErrInvalidLeaseRequest) {
				return 2, err
			}
			return 1, err
		}
		if *jsonOut {
			writeJSON(lease)
		} else {
			fmt.Printf("released %s owner=%s token=%d\n", lease.TaskID, lease.OwnerID, lease.FencingToken)
		}
		return 0, nil

	default:
		return 2, fmt.Errorf("unknown fleet subcommand %q (valid: run, status, prs, verify-rollout, claim, renew, complete, release)", args[0])
	}
}

func writeScanArtifacts(res *model.ScanResult, cbomPath, sarifPath string) error {
	if cbomPath != "" {
		b, err := output.RenderCBOM(res, version)
		if err != nil {
			return err
		}
		if err := os.WriteFile(cbomPath, b, 0o600); err != nil {
			return err
		}
	}
	if sarifPath != "" {
		if err := writeSARIFArtifactWithOptions(res.ActiveFindings, sarifPath, output.SARIFOptions{
			Pack:             res.Pack,
			CommitSHA:        res.CommitSHA,
			WorkingTreeDirty: res.WorkingTreeDirty,
		}); err != nil {
			return err
		}
	}
	return nil
}

func writeSARIFArtifactWithOptions(findings []model.Finding, sarifPath string, opts output.SARIFOptions) error {
	b, err := output.RenderSARIFWithOptions(findings, version, opts)
	if err != nil {
		return err
	}
	return os.WriteFile(sarifPath, b, 0o600)
}

func parseInterleavedFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	type boolFlag interface {
		IsBoolFlag() bool
	}
	flagArgs := make([]string, 0, len(args))
	var posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			posArgs = append(posArgs, arg)
			continue
		}
		numMinuses := 1
		if arg[1] == '-' {
			numMinuses = 2
		}
		name := arg[numMinuses:]
		flagArgs = append(flagArgs, arg)
		if len(name) == 0 || name[0] == '-' || name[0] == '=' || strings.ContainsRune(name, '=') {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}
	if err := parseFlags(fs, flagArgs); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		posArgs = append(posArgs, fs.Args()...)
	}
	return posArgs, nil
}

func validateExplicitPolicyAndPackFlags(fs *flag.FlagSet) error {
	var err error
	fs.Visit(func(f *flag.Flag) {
		if err != nil {
			return
		}
		switch f.Name {
		case "policy":
			if strings.TrimSpace(f.Value.String()) == "" {
				err = fmt.Errorf("invalid --policy %q: must not be empty (valid: %s, %s, %s)",
					f.Value.String(), policy.ProfileNSAHybrid2026, policy.ProfileQuantumLeap2027, policy.ProfileCNSA20)
			}
		case "pack":
			if strings.TrimSpace(f.Value.String()) == "" {
				err = fmt.Errorf("invalid --pack %q: must not be empty (valid: %s, %s, %s, %s, %s)",
					f.Value.String(), model.PackPQC, model.PackHardening, model.PackAgentSec, model.PackSupplyChain, model.PackAll)
			}
		}
	})
	return err
}

func parseRepoFlags(fs *flag.FlagSet, args []string) (string, error) {
	posArgs, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return "", err
	}
	if len(posArgs) > 1 {
		return "", fmt.Errorf("unexpected positional arguments: %v", posArgs[1:])
	}
	if len(posArgs) == 1 {
		if strings.TrimSpace(posArgs[0]) == "" {
			return "", errors.New("repository path argument must not be empty")
		}
		return posArgs[0], nil
	}
	return ".", nil
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
