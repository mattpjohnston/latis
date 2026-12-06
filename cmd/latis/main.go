package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/latis-sh/latis/internal/adapters"
	"github.com/latis-sh/latis/internal/diffgate"
	"github.com/latis-sh/latis/internal/model"
	"github.com/latis-sh/latis/internal/output"
	"github.com/latis-sh/latis/internal/policy"
	"github.com/latis-sh/latis/internal/scanner"
	"github.com/latis-sh/latis/internal/verify"
)

const version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	var exitCode int

	switch os.Args[1] {
	case "scan":
		exitCode, err = runScan(os.Args[2:])
	case "diff":
		exitCode, err = runDiff(os.Args[2:])
	case "verify":
		exitCode, err = runVerify(os.Args[2:])
	case "init":
		exitCode, err = runInit(os.Args[2:])
	case "feedback":
		exitCode, err = runFeedback(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("latis %s\n", version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		if exitCode == 0 {
			exitCode = 1
		}
		os.Exit(exitCode)
	}
	os.Exit(exitCode)
}

func usage() {
	fmt.Fprintln(os.Stderr, `latis — deterministic post-quantum cryptography scanner, PR downgrade gate & wire verifier

Usage:
  latis scan [path] [flags]      Inventory repo into CycloneDX 1.7 CBOM + SARIF 2.1.0
  latis diff [path] [flags]      PR posture-delta downgrade gate (base..head)
  latis verify [flags]           Live native Go TLS 1.3 ML-KEM probe, loopback test & rootless sshd -T
  latis init [path] [flags]      Generate thin adapters (agentskills, codex, claude, agy, copilot, github-actions, gitlab, grok-build)
  latis feedback set [flags]     Record 3-state human triage/waiver in .latis/feedback.json
  latis version                  Print version`)
}

func runScan(args []string) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	pol := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | cnsa-2.0)")
	cbomPath := fs.String("cbom", "", "write CycloneDX 1.7 CBOM JSON to path")
	sarifPath := fs.String("sarif", "", "write SARIF 2.1.0 JSON to path")
	flagTests := fs.Bool("include-tests", false, "include findings in test files")
	failOnError := fs.Bool("fail-on-error", false, "exit 1 if any error-severity finding is active")
	jsonOut := fs.Bool("json", true, "print JSON summary to stdout")

	repo, rest := extractPositional(args, ".")
	if err := fs.Parse(rest); err != nil {
		return 2, err
	}
	if fs.NArg() > 0 {
		repo = fs.Arg(0)
	}

	cfg, err := policy.DefaultConfig(*pol)
	if err != nil {
		return 2, err
	}
	cfg.FlagTestFiles = *flagTests

	res, err := scanner.ScanRepo(repo, cfg)
	if err != nil {
		return 1, err
	}

	if *cbomPath != "" {
		b, err := output.RenderCBOM(res, version)
		if err != nil {
			return 1, err
		}
		if err := os.WriteFile(*cbomPath, b, 0o600); err != nil {
			return 1, err
		}
	}
	if *sarifPath != "" {
		b, err := output.RenderSARIF(res.ActiveFindings, version)
		if err != nil {
			return 1, err
		}
		if err := os.WriteFile(*sarifPath, b, 0o600); err != nil {
			return 1, err
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Printf("latis scan (%s): %d files, %d certs, %d active findings, %d CBOM assets (%.1f ms)\n",
			res.Policy, res.FilesScanned, res.CertsInspected, len(res.ActiveFindings), len(res.Assets), res.ElapsedMS)
		for _, f := range res.ActiveFindings {
			fmt.Printf("  [%s] %s:%d (%s) %s\n", strings.ToUpper(string(f.Severity)), f.File, f.Line, f.RuleID, f.Message)
		}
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

func runDiff(args []string) (int, error) {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	pol := fs.String("policy", string(policy.ProfileNSAHybrid2026), "policy profile (nsa-hybrid-2026 | cnsa-2.0)")
	gitRange := fs.String("range", "main..HEAD", "git range (base..head or base...head)")
	sarifPath := fs.String("sarif", "", "write SARIF 2.1.0 JSON to path")
	prComment := fs.String("pr-comment", "", "write zero-GHAS Markdown PR comment to path")
	failOnCompat := fs.Bool("fail-on-compat", false, "exit 1 on cross-file runtime compatibility warnings too")

	repo, rest := extractPositional(args, ".")
	if err := fs.Parse(rest); err != nil {
		return 2, err
	}
	if fs.NArg() > 0 {
		repo = fs.Arg(0)
	}

	cfg, err := policy.DefaultConfig(*pol)
	if err != nil {
		return 2, err
	}

	res, err := diffgate.EvaluateRange(repo, *gitRange, cfg)
	if err != nil {
		return 1, err
	}

	if *sarifPath != "" {
		combined := append([]model.Finding{}, res.Regressions...)
		combined = append(combined, res.CompatIssues...)
		b, err := output.RenderSARIF(combined, version)
		if err != nil {
			return 1, err
		}
		if err := os.WriteFile(*sarifPath, b, 0o600); err != nil {
			return 1, err
		}
	}
	if *prComment != "" {
		md := output.RenderPRMarkdown(res)
		if err := os.WriteFile(*prComment, []byte(md), 0o600); err != nil {
			return 1, err
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)

	if res.GateStatus == "FAIL" || (*failOnCompat && len(res.CompatIssues) > 0) {
		return 1, nil
	}
	return 0, nil
}

func runVerify(args []string) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	tlsTargets := fs.String("tls", "", "comma-separated host:port endpoints to probe with native Go ML-KEM TLS 1.3")
	insecure := fs.Bool("insecure", false, "skip TLS certificate chain verification for internal/self-signed probes")
	sshConfigs := fs.String("sshd-config", "", "comma-separated sshd_config paths to verify offline with rootless sshd -T")
	loopback := fs.Bool("loopback", true, "run native Go loopback X25519MLKEM768 + downgrade self-test when no targets passed")

	if err := fs.Parse(args); err != nil {
		return 2, err
	}

	start := time.Now()
	rep := verify.VerifyReport{}
	failed := false

	if *tlsTargets != "" {
		for _, t := range strings.Split(*tlsTargets, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			r := verify.ProbeTLS(t, *insecure, 5*time.Second)
			rep.TLSProbes = append(rep.TLSProbes, r)
			if r.Error != "" || !r.PQCKEXActive {
				failed = true
			}
		}
	}

	if *sshConfigs != "" {
		for _, p := range strings.Split(*sshConfigs, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			r := verify.VerifySSHConfig(p)
			rep.SSHChecks = append(rep.SSHChecks, r)
			if r.Error != "" || !r.PQCKEXActive {
				failed = true
			}
		}
	}

	if *loopback && *tlsTargets == "" && *sshConfigs == "" {
		pqcRes, classicRes, err := verify.LoopbackSelfTest()
		if err != nil {
			return 1, err
		}
		rep.LoopbackPQC = &pqcRes
		rep.LoopbackClassic = &classicRes
		if !pqcRes.PQCKEXActive || classicRes.PQCKEXActive {
			failed = true
		}
	}

	rep.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
	if failed {
		return 1, nil
	}
	return 0, nil
}

func runInit(args []string) (int, error) {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	target := fs.String("target", "all", "adapter target ("+strings.Join(adapters.ValidTargets, " | ")+")")

	repo, rest := extractPositional(args, ".")
	if err := fs.Parse(rest); err != nil {
		return 2, err
	}
	if fs.NArg() > 0 {
		repo = fs.Arg(0)
	}

	written, err := adapters.Init(repo, *target)
	if err != nil {
		return 1, err
	}
	fmt.Printf("latis init (%s): wrote %d file(s)\n", *target, len(written))
	for _, w := range written {
		fmt.Printf("  - %s\n", w)
	}
	return 0, nil
}

func runFeedback(args []string) (int, error) {
	if len(args) == 0 || args[0] != "set" {
		return 2, fmt.Errorf("usage: latis feedback set --repo . --fingerprint <fp> --status <useful|false_positive|technically_correct_but_unimportant> [--rule <id>] [--file <path>] [--expires YYYY-MM-DD] [--reason ...]")
	}
	fs := flag.NewFlagSet("feedback set", flag.ContinueOnError)
	repo := fs.String("repo", ".", "repository root")
	fp := fs.String("fingerprint", "", "finding fingerprint (required)")
	status := fs.String("status", "", "useful | false_positive | technically_correct_but_unimportant")
	rule := fs.String("rule", "", "rule ID")
	file := fs.String("file", "", "relative file path")
	reason := fs.String("reason", "", "triage or waiver rationale")
	expires := fs.String("expires", "", "optional expiry date (YYYY-MM-DD or RFC3339)")

	if err := fs.Parse(args[1:]); err != nil {
		return 2, err
	}
	if *fp == "" || *status == "" {
		return 2, fmt.Errorf("--fingerprint and --status are required")
	}

	ledger, err := policy.LoadFeedback(*repo)
	if err != nil {
		return 1, err
	}
	err = ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: *fp,
		RuleID:      *rule,
		File:        *file,
		Status:      policy.FeedbackStatus(*status),
		Reason:      *reason,
		ExpiresAt:   *expires,
	})
	if err != nil {
		return 2, err
	}
	if err := ledger.Save(*repo); err != nil {
		return 1, err
	}
	fmt.Printf("saved feedback for %s (%s) in %s\n", *fp, *status, policy.LedgerPath(*repo))
	return 0, nil
}

// extractPositional handles `latis scan /path --flag` as well as `latis scan --flag /path`.
func extractPositional(args []string, fallback string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return fallback, args
}
