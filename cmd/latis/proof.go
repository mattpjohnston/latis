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
	"github.com/mattpjohnston/latis/internal/lean4"
	"github.com/mattpjohnston/latis/internal/lrat"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/policydiff"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/rustproof"
	"github.com/mattpjohnston/latis/internal/smtcert"
	"github.com/mattpjohnston/latis/internal/sshdiff"
	"github.com/mattpjohnston/latis/internal/tofudiff"
)

func printProofUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  latis proof lrat --cnf <file> --proof <file> [--obligation-id <id>] [--max-steps <n>] [--receipt-obligation <out.json>] [--json]
  latis proof smt-cert --problem <file> --proof <file> [--format auto|alethe|cpc] [--base <ref>] [--head <ref>] [--repo <dir>] [--obligation-id <id>] [--no-exec] [--receipt-obligation <out.json>] [--json]
  latis proof lean [path] [--base <ref>] [--head <ref>] [--repo <dir>] [--axioms <csv>] [--obligation-id <id>] [--no-exec] [--json]
  latis proof quint [path] [--base <ref>] [--head <ref>] [--repo <dir>] [--invariants <csv>] [--max-steps <n>] [--inductive-invariant <name>] [--obligation-id <id>] [--no-exec] [--json]
  latis proof verus [path] [--base <ref>] [--head <ref>] [--repo <dir>] [--entries <csv>] [--obligation-id <id>] [--no-exec] [--json]
  latis proof kani [path] [--base <ref>] [--head <ref>] [--repo <dir>] [--harnesses <csv>] [--obligation-id <id>] [--no-exec] [--json]
  latis proof sshd-diff [repo] --config <rel-path> [--base <ref>] [--head <ref>] [--policy <name>] [--strict-alg-subset] [--match-context <ctx>] [--obligation-id <id>] [--json]
  latis proof tofu-diff [--plan <file> | --base-plan <file> --head-plan <file>] [--repo <dir>] [--base <ref>] [--head <ref>] [--obligation-id <id>] [--no-exec] [--json]
  latis proof policy-diff [repo] --path <rel> [--base <ref>] [--head <ref>] [--format auto|cedar|rego] [--obligation-id <id>] [--receipt-obligation <out.json>] [--json]
  latis proof policy-diff --base-file <f> --head-file <f> [--format auto|cedar|rego] [--obligation-id <id>] [--receipt-obligation <out.json>] [--json]`)
}

func runProof(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		printProofUsage(os.Stderr)
		return 2, errors.New("proof subcommand is required (valid: lrat, lean, sshd-diff, tofu-diff, smt-cert, quint, verus, kani, policy-diff)")
	}
	switch args[0] {
	case "-h", "--help", "help":
		printProofUsage(os.Stdout)
		return 0, nil
	case "lrat":
		return runProofLRAT(ctx, args[1:])
	case "smt-cert":
		return runProofSMTCert(ctx, args[1:])
	case "lean":
		return runProofLean(ctx, args[1:])
	case "quint":
		return runProofQuint(ctx, args[1:])
	case "verus":
		return runProofRust(ctx, rustproof.ModeVerus, args[1:])
	case "kani":
		return runProofRust(ctx, rustproof.ModeKani, args[1:])
	case "sshd-diff":
		return runProofSSHDDiff(ctx, args[1:])
	case "tofu-diff":
		return runProofTofuDiff(ctx, args[1:])
	case "policy-diff":
		return runProofPolicyDiff(ctx, args[1:])
	default:
		return 2, fmt.Errorf("unknown proof subcommand %q (valid: lrat, lean, sshd-diff, tofu-diff, smt-cert, quint, verus, kani, policy-diff)", args[0])
	}
}

func proofExitCode(outcome model.CheckOutcome) int {
	if outcome == model.OutcomeProven {
		return 0
	}
	return 1
}

func parseCommaListStrict(flagName, raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if strings.ContainsRune(part, 0) {
			return nil, fmt.Errorf("invalid %s: contains NUL byte", flagName)
		}
		tok := strings.TrimSpace(part)
		if tok == "" {
			return nil, fmt.Errorf("invalid %s: empty item in comma-separated list", flagName)
		}
		out = append(out, tok)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("invalid %s: must not be empty", flagName)
	}
	return out, nil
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
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return "", fmt.Errorf("resolve %s %q in %q: %w (%s)", flagName, ref, repoRoot, runErr, detail)
		}
		return "", fmt.Errorf("resolve %s %q in %q: %w", flagName, ref, repoRoot, runErr)
	}
	sha := strings.TrimSpace(stdout.String())
	if sha == "" {
		return "", fmt.Errorf("resolve %s %q: empty commit SHA", flagName, ref)
	}
	return sha, nil
}

func runProofLRAT(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("proof lrat", "latis proof lrat --cnf <file> --proof <file> [--obligation-id <id>] [--max-steps <n>] [--receipt-obligation <out.json>] [--json]")
	cnfPath := fs.String("cnf", "", "path to DIMACS CNF formula file (required)")
	proofPath := fs.String("proof", "", "path to ASCII LRAT proof file (required)")
	obligationID := fs.String("obligation-id", "", "optional obligation ID (default: "+lrat.DefaultObligationID+")")
	maxSteps := fs.Int("max-steps", 0, "optional maximum LRAT proof steps to verify (0 uses default limit)")
	receiptObPath := fs.String("receipt-obligation", "", "optional path to write receipt-compatible obligation JSON (0600)")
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
		return 2, fmt.Errorf("unexpected positional arguments to proof lrat: %v", posArgs)
	}
	if strings.TrimSpace(*cnfPath) == "" {
		return 2, errors.New("--cnf is required (path to a DIMACS CNF file)")
	}
	if strings.TrimSpace(*proofPath) == "" {
		return 2, errors.New("--proof is required (path to an ASCII LRAT proof)")
	}
	if *obligationID != "" && strings.TrimSpace(*obligationID) == "" {
		return 2, errors.New("invalid --obligation-id: must not be whitespace-only")
	}
	if *maxSteps < 0 {
		return 2, fmt.Errorf("invalid --max-steps %d (must be >= 0)", *maxSteps)
	}
	if *receiptObPath != "" && strings.TrimSpace(*receiptObPath) == "" {
		return 2, errors.New("invalid --receipt-obligation path: must not be whitespace-only")
	}

	res, err := lrat.VerifyFiles(*cnfPath, *proofPath, lrat.VerifyOptions{
		Context:      ctx,
		ObligationID: strings.TrimSpace(*obligationID),
		LatisVersion: version,
		MaxSteps:     *maxSteps,
	})
	if err != nil {
		return 2, err
	}

	if *receiptObPath != "" {
		if writeErr := writeJSONFileAtomic(*receiptObPath, res.Obligation); writeErr != nil {
			return 2, writeErr
		}
	}

	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(lrat.RenderText(res))
	}
	return proofExitCode(res.Outcome), nil
}

var errProofBlobTooLarge = errors.New("committed proof blob exceeds max size")

func readProofGitBlob(ctx context.Context, repoRoot, ref, relPath string, maxBytes int64, label string) ([]byte, bool, error) {
	if err := gitutil.VerifyRepoRoot(ctx, repoRoot); err != nil {
		return nil, false, err
	}
	norm := filepath.ToSlash(relPath)
	cmd := gitutil.Command(ctx, repoRoot, "ls-tree", "--full-tree", "-z", ref, "--", norm)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, false, fmt.Errorf("git ls-tree %s %s: %w (%s)", gitutil.ShortSHA(ref), norm, err, strings.TrimSpace(stderr.String()))
	}
	out := stdout.Bytes()
	if len(out) == 0 {
		return nil, false, nil
	}
	entry := bytes.SplitN(out, []byte{0}, 2)[0]
	tabIdx := bytes.IndexByte(entry, '\t')
	if tabIdx <= 0 {
		return nil, true, fmt.Errorf("malformed git ls-tree entry for %s %s at %s", label, norm, gitutil.ShortSHA(ref))
	}
	meta := strings.Fields(string(entry[:tabIdx]))
	if len(meta) < 2 || meta[1] != "blob" || (meta[0] != "100644" && meta[0] != "100755") {
		return nil, true, fmt.Errorf("%s %s at %s is not a regular file blob", label, norm, gitutil.ShortSHA(ref))
	}
	data, showErr := gitutil.ShowFileBounded(ctx, repoRoot, ref, norm, maxBytes)
	if errors.Is(showErr, gitutil.ErrTooLarge) {
		return nil, true, fmt.Errorf("%w: %s %s at %s exceeds max size of %d bytes", errProofBlobTooLarge, label, norm, gitutil.ShortSHA(ref), maxBytes)
	}
	if showErr != nil {
		return nil, true, fmt.Errorf("unable to read %s %s at %s: %w", label, norm, gitutil.ShortSHA(ref), showErr)
	}
	return data, true, nil
}

func cleanLexicalRepoRelPath(raw string) (string, bool) {
	if strings.TrimSpace(raw) == "" || strings.TrimSpace(raw) != raw ||
		strings.ContainsRune(raw, 0) || strings.ContainsRune(raw, '\\') {
		return "", false
	}
	if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
		return "", false
	}
	if strings.HasPrefix(raw, "/") || filepath.IsAbs(raw) {
		return "", false
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", false
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(raw)))
	if cleaned == "." || cleaned == "" || cleaned == ".." ||
		strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") ||
		cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return "", false
	}
	return cleaned, true
}

func resolveGitModeRepoPath(absRepo, raw, flagName string, resolveRelFromCWD bool) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("invalid %s: contains NUL byte", flagName)
	}
	if !filepath.IsAbs(raw) {
		if !resolveRelFromCWD {
			rel, ok := cleanLexicalRepoRelPath(filepath.ToSlash(raw))
			if !ok {
				return "", fmt.Errorf("%s %q must be a confined repository-relative path", flagName, raw)
			}
			return rel, nil
		}
		cwd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve working directory for %s: %w", flagName, err)
		}
		raw = filepath.Clean(filepath.Join(cwd, raw))
	}

	// Never follow symlinks inside absRepo; only allow canonicalizing absRepo itself if the raw prefix disagrees.
	cleanRepo := filepath.Clean(absRepo)
	cleanTarget := filepath.Clean(raw)
	rel, err := filepath.Rel(cleanRepo, cleanTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		if evalRepo, evalErr := filepath.EvalSymlinks(cleanRepo); evalErr == nil && evalRepo != cleanRepo {
			rel, err = filepath.Rel(evalRepo, cleanTarget)
		}
	}
	if err != nil {
		return "", fmt.Errorf("%s %q must be inside repository %q", flagName, raw, absRepo)
	}
	cleanRel, ok := cleanLexicalRepoRelPath(filepath.ToSlash(rel))
	if !ok {
		return "", fmt.Errorf("%s %q must be inside repository %q", flagName, raw, absRepo)
	}
	return cleanRel, nil
}

func smtBudgetExceededResult(opts smtcert.VerifyOptions, problemDigest, summary, unsupported string) smtcert.Result {
	id := strings.TrimSpace(opts.ObligationID)
	if id == "" {
		id = smtcert.DefaultObligationID
	}
	return smtcert.Result{
		Schema:        smtcert.SchemaVersion,
		Outcome:       model.OutcomeUnknown,
		ReasonCode:    model.ReasonSolverBudgetExhausted,
		Summary:       summary,
		ProblemSHA256: problemDigest,
		Obligation: receipt.ObligationEntry{
			ID:              id,
			ProvenanceClass: model.ProvenanceIndependentlyVerified,
			Method:          model.MethodSATSMT,
			Outcome:         model.OutcomeUnknown,
			ReasonCode:      model.ReasonSolverBudgetExhausted,
			Scope:           smtcert.ScopeID,
			SemanticsDigest: receipt.SHA256Digest([]byte(smtcert.ScopeID)),
			Engine: receipt.ObligationEngine{
				Name:    smtcert.StaticEngineName,
				Version: strings.TrimSpace(opts.LatisVersion),
			},
			Coverage: receipt.ObligationCoverage{
				CompleteForScope: false,
				Unsupported:      []string{unsupported},
			},
			Evidence: receipt.ObligationEvidence{
				Kind: model.EvidenceReplayableObligation,
			},
		},
	}
}

func findExistingNonSymlinkAncestor(rawDir string) string {
	clean := filepath.Clean(rawDir)
	vol := filepath.VolumeName(clean)
	rest := strings.TrimPrefix(clean, vol)
	cur := vol + string(os.PathSeparator)
	if !filepath.IsAbs(clean) {
		cur = "."
	}
	for _, seg := range strings.Split(rest, string(os.PathSeparator)) {
		if seg == "" || seg == "." {
			continue
		}
		next := filepath.Join(cur, seg)
		fi, err := os.Lstat(next)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			break
		}
		cur = next
	}
	return cur
}

func runProofSMTCert(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("proof smt-cert", "latis proof smt-cert --problem <file> --proof <file> [--format auto|alethe|cpc] [--base <ref>] [--head <ref>] [--repo <dir>] [--obligation-id <id>] [--no-exec] [--receipt-obligation <out.json>] [--json]")
	problemPath := fs.String("problem", "", "path to SMT-LIB2 problem file (required)")
	proofPath := fs.String("proof", "", "path to Alethe or CPC proof file (required)")
	formatFlag := fs.String("format", string(smtcert.FormatAuto), "proof format (auto | alethe | cpc)")
	baseRef := fs.String("base", "", "optional base git ref for SMT-LIB2 assertion anti-drift")
	headRef := fs.String("head", "", "optional head git ref to read committed problem and proof blobs")
	repoDir := fs.String("repo", "", "optional git repository root for anti-drift or committed blob reads")
	obligationID := fs.String("obligation-id", "", "optional obligation ID (default: "+smtcert.DefaultObligationID+")")
	noExec := fs.Bool("no-exec", false, "skip external carcara/ethos execution (still runs static pre-checks and anti-drift)")
	receiptObPath := fs.String("receipt-obligation", "", "optional path to write receipt-compatible obligation JSON (0600)")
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
		return 2, fmt.Errorf("unexpected positional arguments to proof smt-cert: %v", posArgs)
	}
	if strings.TrimSpace(*problemPath) == "" {
		return 2, errors.New("--problem is required (path to an SMT-LIB2 problem file)")
	}
	if strings.TrimSpace(*proofPath) == "" {
		return 2, errors.New("--proof is required (path to an Alethe or CPC proof file)")
	}
	format, fmtErr := smtcert.ParseFormat(*formatFlag)
	if fmtErr != nil {
		return 2, fmtErr
	}
	if *baseRef != "" && strings.TrimSpace(*baseRef) == "" {
		return 2, errors.New("invalid --base: must not be whitespace-only")
	}
	if *headRef != "" && strings.TrimSpace(*headRef) == "" {
		return 2, errors.New("invalid --head: must not be whitespace-only")
	}
	if *repoDir != "" && strings.TrimSpace(*repoDir) == "" {
		return 2, errors.New("invalid --repo: must not be whitespace-only")
	}
	if *obligationID != "" && (strings.TrimSpace(*obligationID) == "" || !receipt.IsValidSMTCertObligationID(*obligationID)) {
		return 2, fmt.Errorf("invalid --obligation-id %q: must be \"smt.cert.unsat\" or use prefix \"smt.cert.\" with a non-empty suffix", *obligationID)
	}
	if *receiptObPath != "" && strings.TrimSpace(*receiptObPath) == "" {
		return 2, errors.New("invalid --receipt-obligation path: must not be whitespace-only")
	}

	opts := smtcert.VerifyOptions{
		Context:      ctx,
		Format:       format,
		ObligationID: strings.TrimSpace(*obligationID),
		ProblemPath:  *problemPath,
		NoExec:       *noExec,
		LatisVersion: version,
	}

	gitMode := *baseRef != "" || *headRef != "" || *repoDir != ""
	var res smtcert.Result
	if !gitMode {
		var verifyErr error
		res, verifyErr = smtcert.VerifyFiles(*problemPath, *proofPath, opts)
		if verifyErr != nil {
			return 2, verifyErr
		}
	} else {
		var absRepo string
		resolveRelFromCWD := false
		if *repoDir != "" {
			var absErr error
			absRepo, absErr = filepath.Abs(*repoDir)
			if absErr != nil {
				return 2, fmt.Errorf("resolve --repo %q: %w", *repoDir, absErr)
			}
			info, statErr := os.Stat(absRepo)
			if statErr != nil || !info.IsDir() {
				return 2, fmt.Errorf("--repo path %q must be an existing directory", *repoDir)
			}
		} else {
			searchDir := "."
			if filepath.IsAbs(*problemPath) {
				searchDir = findExistingNonSymlinkAncestor(filepath.Dir(filepath.Clean(*problemPath)))
			} else {
				resolveRelFromCWD = true
			}
			var topErr error
			absRepo, topErr = gitTopLevelDir(ctx, searchDir)
			if topErr != nil {
				return 2, topErr
			}
		}

		probRel, probRelErr := resolveGitModeRepoPath(absRepo, *problemPath, "--problem", resolveRelFromCWD)
		if probRelErr != nil {
			return 2, probRelErr
		}
		proofRel, proofRelErr := resolveGitModeRepoPath(absRepo, *proofPath, "--proof", resolveRelFromCWD)
		if proofRelErr != nil {
			return 2, proofRelErr
		}
		opts.ProblemPath = probRel

		base := strings.TrimSpace(*baseRef)
		if base == "" {
			base = "main"
		}
		baseSHA, baseErr := resolveProofGitCommit(ctx, absRepo, "--base", base)
		if baseErr != nil {
			return 2, baseErr
		}
		baseBytes, basePresent, baseReadErr := readProofGitBlob(ctx, absRepo, baseSHA, probRel, smtcert.MaxProblemBytes, "base problem")
		switch {
		case errors.Is(baseReadErr, errProofBlobTooLarge):
			res = smtBudgetExceededResult(opts, "", baseReadErr.Error(), "base_problem_size_limit")
		case baseReadErr != nil:
			return 2, baseReadErr
		default:
			if basePresent {
				opts.BaseProblem = baseBytes
			}
			if *headRef != "" {
				headSHA, headErr := resolveProofGitCommit(ctx, absRepo, "--head", *headRef)
				if headErr != nil {
					return 2, headErr
				}
				headProbBytes, probPresent, probReadErr := readProofGitBlob(ctx, absRepo, headSHA, probRel, smtcert.MaxProblemBytes, "problem")
				switch {
				case errors.Is(probReadErr, errProofBlobTooLarge):
					res = smtBudgetExceededResult(opts, "", probReadErr.Error(), "problem_size_limit")
				case probReadErr != nil:
					return 2, probReadErr
				case !probPresent:
					return 2, fmt.Errorf("committed problem %s not found at %s", probRel, gitutil.ShortSHA(headSHA))
				default:
					headProofBytes, proofPresent, proofReadErr := readProofGitBlob(ctx, absRepo, headSHA, proofRel, smtcert.MaxProofBytes, "proof")
					switch {
					case errors.Is(proofReadErr, errProofBlobTooLarge):
						res = smtBudgetExceededResult(opts, receipt.SHA256Digest(headProbBytes), proofReadErr.Error(), "proof_size_limit")
					case proofReadErr != nil:
						return 2, proofReadErr
					case !proofPresent:
						return 2, fmt.Errorf("committed proof %s not found at %s", proofRel, gitutil.ShortSHA(headSHA))
					default:
						res = smtcert.VerifyBytes(headProbBytes, headProofBytes, opts)
					}
				}
			} else {
				headProbBytes, probReadErr := receipt.ReadConfinedFile(absRepo, probRel, smtcert.MaxProblemBytes)
				switch {
				case probReadErr != nil && strings.Contains(probReadErr.Error(), "exceeds max size"):
					res = smtBudgetExceededResult(opts, "", probReadErr.Error(), "problem_size_limit")
				case probReadErr != nil:
					return 2, fmt.Errorf("read problem %q: %w", probRel, probReadErr)
				default:
					headProofBytes, proofReadErr := receipt.ReadConfinedFile(absRepo, proofRel, smtcert.MaxProofBytes)
					switch {
					case proofReadErr != nil && strings.Contains(proofReadErr.Error(), "exceeds max size"):
						res = smtBudgetExceededResult(opts, receipt.SHA256Digest(headProbBytes), proofReadErr.Error(), "proof_size_limit")
					case proofReadErr != nil:
						return 2, fmt.Errorf("read proof %q: %w", proofRel, proofReadErr)
					default:
						res = smtcert.VerifyBytes(headProbBytes, headProofBytes, opts)
					}
				}
			}
		}
	}

	if *receiptObPath != "" {
		if writeErr := writeJSONFileAtomic(*receiptObPath, res.Obligation); writeErr != nil {
			return 2, writeErr
		}
	}
	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(smtcert.RenderText(res))
	}
	return proofExitCode(res.Outcome), nil
}

func evalPathWithFallback(p string) string {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	cur := filepath.Clean(p)
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(p)
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Join(parts...)
		}
	}
}

func resolveRelInsideRepo(repoRoot, candidate string) (string, bool) {
	evalRepo := evalPathWithFallback(repoRoot)
	evalCand := evalPathWithFallback(candidate)
	rel, err := filepath.Rel(evalRepo, evalCand)
	if err != nil {
		return "", false
	}
	if rel == "." {
		return "", true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

func gitTopLevelDir(ctx context.Context, dir string) (string, error) {
	cmd := gitutil.Command(ctx, dir, "rev-parse", "--show-toplevel")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return "", fmt.Errorf("locate git repository for %q: %w (%s)", dir, err, detail)
		}
		return "", fmt.Errorf("locate git repository for %q: %w", dir, err)
	}
	top := strings.TrimSpace(stdout.String())
	if top == "" {
		return "", fmt.Errorf("locate git repository for %q: empty toplevel", dir)
	}
	return filepath.Abs(top)
}

func gitCheckoutMatchesCommit(ctx context.Context, repoRoot, commitSHA string) bool {
	headOut, err := gitutil.Command(ctx, repoRoot, "rev-parse", "--verify", "--quiet", "HEAD^{commit}").Output()
	if err != nil || strings.TrimSpace(string(headOut)) != commitSHA {
		return false
	}
	dirty, ok := gitutil.WorkingTreeDirtyChecked(ctx, repoRoot)
	return ok && !dirty
}

func runProofLean(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("proof lean", "latis proof lean [path] [--base <ref>] [--head <ref>] [--repo <dir>] [--axioms <csv>] [--obligation-id <id>] [--no-exec] [--json]")
	baseRef := fs.String("base", "", "optional base git ref for theorem-signature anti-drift")
	headRef := fs.String("head", "", "optional head git ref for theorem-signature anti-drift (default: HEAD when git anti-drift is enabled)")
	repoDir := fs.String("repo", "", "optional git repository root for theorem-signature anti-drift")
	axiomsCSV := fs.String("axioms", "", "optional comma-separated approved Lean 4 axioms")
	obligationID := fs.String("obligation-id", "", "optional obligation ID (default: "+lean4.DefaultObligationID+")")
	noExec := fs.Bool("no-exec", false, "skip lake build and #print axioms (still runs static anti-drift and sorry/admit scan)")
	jsonOut := fs.Bool("json", false, "print structured JSON result to stdout")

	pos, posExplicit, err := parseSingleOptionalPositional(fs, args, "lean")
	if err != nil {
		return 2, err
	}
	if *baseRef != "" && strings.TrimSpace(*baseRef) == "" {
		return 2, errors.New("invalid --base: must not be whitespace-only")
	}
	if *headRef != "" && strings.TrimSpace(*headRef) == "" {
		return 2, errors.New("invalid --head: must not be whitespace-only")
	}
	if *repoDir != "" && strings.TrimSpace(*repoDir) == "" {
		return 2, errors.New("invalid --repo: must not be whitespace-only")
	}
	if *obligationID != "" && strings.TrimSpace(*obligationID) == "" {
		return 2, errors.New("invalid --obligation-id: must not be whitespace-only")
	}

	axiomsExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "axioms" {
			axiomsExplicit = true
		}
	})
	var axioms []string
	if axiomsExplicit {
		var axErr error
		axioms, axErr = parseCommaListStrict("--axioms", *axiomsCSV)
		if axErr != nil {
			return 2, axErr
		}
	}

	opts := lean4.Options{
		ApprovedAxioms: axioms,
		NoExec:         *noExec,
		ObligationID:   strings.TrimSpace(*obligationID),
		LatisVersion:   version,
	}

	gitMode := *baseRef != "" || *headRef != "" || *repoDir != ""
	if !gitMode {
		target := "."
		if posExplicit {
			target = pos
		}
		absTarget, absErr := filepath.Abs(target)
		if absErr != nil {
			return 2, fmt.Errorf("resolve lean project path %q: %w", target, absErr)
		}
		info, statErr := os.Stat(absTarget)
		if statErr != nil || !info.IsDir() {
			return 2, fmt.Errorf("lean project path %q must be an existing directory", target)
		}
		opts.ProjectDir = absTarget
	} else {
		var absRepo, relDir string
		if *repoDir != "" {
			var absErr error
			absRepo, absErr = filepath.Abs(*repoDir)
			if absErr != nil {
				return 2, fmt.Errorf("resolve --repo %q: %w", *repoDir, absErr)
			}
			info, statErr := os.Stat(absRepo)
			if statErr != nil || !info.IsDir() {
				return 2, fmt.Errorf("--repo path %q must be an existing directory", *repoDir)
			}
			if posExplicit && strings.TrimSpace(pos) != "." {
				absPos, posAbsErr := filepath.Abs(pos)
				if posAbsErr != nil {
					return 2, fmt.Errorf("resolve lean path %q: %w", pos, posAbsErr)
				}
				if rel, ok := resolveRelInsideRepo(absRepo, absPos); ok {
					relDir = rel
				} else if !filepath.IsAbs(pos) {
					joined := filepath.Join(absRepo, filepath.FromSlash(pos))
					rel, ok := resolveRelInsideRepo(absRepo, joined)
					if !ok {
						return 2, fmt.Errorf("lean path %q escapes repository %q", pos, absRepo)
					}
					relDir = rel
				} else {
					return 2, fmt.Errorf("lean path %q is outside repository %q", pos, absRepo)
				}
			}
		} else {
			target := "."
			if posExplicit {
				target = pos
			}
			absTarget, absErr := filepath.Abs(target)
			if absErr != nil {
				return 2, fmt.Errorf("resolve lean project path %q: %w", target, absErr)
			}
			info, statErr := os.Stat(absTarget)
			if statErr != nil || !info.IsDir() {
				return 2, fmt.Errorf("lean project path %q must be an existing directory", target)
			}
			var topErr error
			absRepo, topErr = gitTopLevelDir(ctx, absTarget)
			if topErr != nil {
				return 2, topErr
			}
			rel, ok := resolveRelInsideRepo(absRepo, absTarget)
			if !ok {
				return 2, fmt.Errorf("lean path %q is outside git repository %q", target, absRepo)
			}
			relDir = rel
		}

		base := strings.TrimSpace(*baseRef)
		if base == "" {
			base = "main"
		}
		head := strings.TrimSpace(*headRef)
		if head == "" {
			head = "HEAD"
		}
		baseSHA, baseErr := resolveProofGitCommit(ctx, absRepo, "--base", base)
		if baseErr != nil {
			return 2, baseErr
		}
		headSHA, headErr := resolveProofGitCommit(ctx, absRepo, "--head", head)
		if headErr != nil {
			return 2, headErr
		}

		workRoot := absRepo
		if !*noExec && !gitCheckoutMatchesCommit(ctx, absRepo, headSHA) {
			wtParent, mkErr := os.MkdirTemp("", "latis-proof-lean-wt-*")
			if mkErr != nil {
				return 2, fmt.Errorf("create temp worktree dir: %w", mkErr)
			}
			wtDir := filepath.Join(wtParent, "checkout")
			defer func() {
				_ = gitutil.Command(context.Background(), absRepo, "worktree", "remove", "--force", wtDir).Run()
				_ = os.RemoveAll(wtParent)
			}()
			if out, wtErr := gitutil.Command(ctx, absRepo, "worktree", "add", "--detach", wtDir, headSHA).CombinedOutput(); wtErr != nil {
				return 2, fmt.Errorf("checkout detached worktree at %s: %w (%s)", gitutil.ShortSHA(headSHA), wtErr, strings.TrimSpace(string(out)))
			}
			workRoot = wtDir
		}

		projectDir := workRoot
		if relDir != "" {
			projectDir = filepath.Join(workRoot, filepath.FromSlash(relDir))
		}
		opts.RepoRoot = absRepo
		opts.RelDir = relDir
		opts.BaseSHA = baseSHA
		opts.HeadSHA = headSHA
		opts.ProjectDir = projectDir
	}

	res := lean4.VerifyProject(ctx, opts)
	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(lean4.RenderText(res))
	}
	return proofExitCode(res.Outcome), nil
}

func runProofQuint(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("proof quint", "latis proof quint [path] [--base <ref>] [--head <ref>] [--repo <dir>] [--invariants <csv>] [--max-steps <n>] [--inductive-invariant <name>] [--obligation-id <id>] [--no-exec] [--json]")
	baseRef := fs.String("base", "", "optional base git ref for Quint spec anti-drift")
	headRef := fs.String("head", "", "optional head git ref for Quint spec anti-drift (default: HEAD when git anti-drift is enabled)")
	repoDir := fs.String("repo", "", "optional git repository root for Quint spec anti-drift")
	invariantsCSV := fs.String("invariants", "", "optional comma-separated Quint invariant names to guard and verify")
	maxSteps := fs.Int("max-steps", 0, "optional maximum trace steps passed to quint verify (0 uses quint default)")
	inductiveInv := fs.String("inductive-invariant", "", "optional Quint inductive invariant name passed to quint verify")
	obligationID := fs.String("obligation-id", "", "optional obligation ID (default: "+quintgate.DefaultObligationID+")")
	noExec := fs.Bool("no-exec", false, "skip quint typecheck and verify (still runs static anti-drift and vacuity checks)")
	jsonOut := fs.Bool("json", false, "print structured JSON result to stdout")

	pos, posExplicit, err := parseSingleOptionalPositional(fs, args, "quint")
	if err != nil {
		return 2, err
	}
	if *baseRef != "" && strings.TrimSpace(*baseRef) == "" {
		return 2, errors.New("invalid --base: must not be whitespace-only")
	}
	if *headRef != "" && strings.TrimSpace(*headRef) == "" {
		return 2, errors.New("invalid --head: must not be whitespace-only")
	}
	if *repoDir != "" && strings.TrimSpace(*repoDir) == "" {
		return 2, errors.New("invalid --repo: must not be whitespace-only")
	}
	if *maxSteps < 0 {
		return 2, fmt.Errorf("invalid --max-steps %d (must be >= 0)", *maxSteps)
	}
	if *inductiveInv != "" && strings.TrimSpace(*inductiveInv) == "" {
		return 2, errors.New("invalid --inductive-invariant: must not be whitespace-only")
	}
	if *obligationID != "" && strings.TrimSpace(*obligationID) == "" {
		return 2, errors.New("invalid --obligation-id: must not be whitespace-only")
	}

	invariantsExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "invariants" {
			invariantsExplicit = true
		}
	})
	var invariants []string
	if invariantsExplicit {
		var invErr error
		invariants, invErr = parseCommaListStrict("--invariants", *invariantsCSV)
		if invErr != nil {
			return 2, invErr
		}
		for _, inv := range invariants {
			if nameErr := quintgate.ValidateInvariantName(inv); nameErr != nil {
				return 2, fmt.Errorf("invalid --invariants: %w", nameErr)
			}
		}
	}
	if *inductiveInv != "" {
		if nameErr := quintgate.ValidateInvariantName(*inductiveInv); nameErr != nil {
			return 2, fmt.Errorf("invalid --inductive-invariant: %w", nameErr)
		}
	}

	opts := quintgate.Options{
		Invariants:         invariants,
		MaxSteps:           *maxSteps,
		InductiveInvariant: strings.TrimSpace(*inductiveInv),
		NoExec:             *noExec,
		ObligationID:       strings.TrimSpace(*obligationID),
		LatisVersion:       version,
	}

	gitMode := *baseRef != "" || *headRef != "" || *repoDir != ""
	if !gitMode {
		target := "."
		if posExplicit {
			target = pos
		}
		absTarget, absErr := filepath.Abs(target)
		if absErr != nil {
			return 2, fmt.Errorf("resolve quint spec path %q: %w", target, absErr)
		}
		info, statErr := os.Stat(absTarget)
		if statErr != nil || !info.IsDir() {
			return 2, fmt.Errorf("quint spec path %q must be an existing directory", target)
		}
		opts.ProjectDir = absTarget
	} else {
		var absRepo, relDir string
		if *repoDir != "" {
			var absErr error
			absRepo, absErr = filepath.Abs(*repoDir)
			if absErr != nil {
				return 2, fmt.Errorf("resolve --repo %q: %w", *repoDir, absErr)
			}
			info, statErr := os.Stat(absRepo)
			if statErr != nil || !info.IsDir() {
				return 2, fmt.Errorf("--repo path %q must be an existing directory", *repoDir)
			}
			if posExplicit && strings.TrimSpace(pos) != "." {
				absPos, posAbsErr := filepath.Abs(pos)
				if posAbsErr != nil {
					return 2, fmt.Errorf("resolve quint path %q: %w", pos, posAbsErr)
				}
				if rel, ok := resolveRelInsideRepo(absRepo, absPos); ok {
					relDir = rel
				} else if !filepath.IsAbs(pos) {
					joined := filepath.Join(absRepo, filepath.FromSlash(pos))
					rel, ok := resolveRelInsideRepo(absRepo, joined)
					if !ok {
						return 2, fmt.Errorf("quint path %q escapes repository %q", pos, absRepo)
					}
					relDir = rel
				} else {
					return 2, fmt.Errorf("quint path %q is outside repository %q", pos, absRepo)
				}
			}
		} else {
			target := "."
			if posExplicit {
				target = pos
			}
			absTarget, absErr := filepath.Abs(target)
			if absErr != nil {
				return 2, fmt.Errorf("resolve quint spec path %q: %w", target, absErr)
			}
			info, statErr := os.Stat(absTarget)
			if statErr != nil || !info.IsDir() {
				return 2, fmt.Errorf("quint spec path %q must be an existing directory", target)
			}
			var topErr error
			absRepo, topErr = gitTopLevelDir(ctx, absTarget)
			if topErr != nil {
				return 2, topErr
			}
			rel, ok := resolveRelInsideRepo(absRepo, absTarget)
			if !ok {
				return 2, fmt.Errorf("quint path %q is outside git repository %q", target, absRepo)
			}
			relDir = rel
		}

		base := strings.TrimSpace(*baseRef)
		if base == "" {
			base = "main"
		}
		head := strings.TrimSpace(*headRef)
		if head == "" {
			head = "HEAD"
		}
		baseSHA, baseErr := resolveProofGitCommit(ctx, absRepo, "--base", base)
		if baseErr != nil {
			return 2, baseErr
		}
		headSHA, headErr := resolveProofGitCommit(ctx, absRepo, "--head", head)
		if headErr != nil {
			return 2, headErr
		}

		opts.RepoRoot = absRepo
		opts.RelDir = relDir
		opts.BaseSHA = baseSHA
		opts.HeadSHA = headSHA
	}

	res := quintgate.VerifyProject(ctx, opts)
	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(quintgate.RenderText(res))
	}
	if res.Outcome == model.OutcomeError {
		return 2, nil
	}
	return proofExitCode(res.Outcome), nil
}

func runProofRust(ctx context.Context, mode rustproof.Mode, args []string) (int, error) {
	subcmd := string(mode)
	defaultObID := rustproof.DefaultVerusObligationID
	listFlag := "entries"
	listUsage := "[--entries <csv>]"
	listDesc := "optional comma-separated .rs entry files relative to the Verus crate directory"
	if mode == rustproof.ModeKani {
		defaultObID = rustproof.DefaultKaniObligationID
		listFlag = "harnesses"
		listUsage = "[--harnesses <csv>]"
		listDesc = "optional comma-separated Kani harness names"
	}
	fs := newFlagSet("proof "+subcmd, "latis proof "+subcmd+" [path] [--base <ref>] [--head <ref>] [--repo <dir>] "+listUsage+" [--obligation-id <id>] [--no-exec] [--json]")
	baseRef := fs.String("base", "", "optional base git ref for "+subcmd+" spec anti-drift")
	headRef := fs.String("head", "", "optional head git ref for "+subcmd+" spec anti-drift (default: HEAD when git anti-drift is enabled)")
	repoDir := fs.String("repo", "", "optional git repository root for "+subcmd+" spec anti-drift")
	listCSV := fs.String(listFlag, "", listDesc)
	obligationID := fs.String("obligation-id", "", "optional obligation ID (default: "+defaultObID+")")
	noExec := fs.Bool("no-exec", false, "skip external "+subcmd+" execution (still runs anti-drift and static trust-hole/vacuity checks)")
	jsonOut := fs.Bool("json", false, "print structured JSON result to stdout")

	pos, posExplicit, err := parseSingleOptionalPositional(fs, args, subcmd)
	if err != nil {
		return 2, err
	}
	if *baseRef != "" && strings.TrimSpace(*baseRef) == "" {
		return 2, errors.New("invalid --base: must not be whitespace-only")
	}
	if *headRef != "" && strings.TrimSpace(*headRef) == "" {
		return 2, errors.New("invalid --head: must not be whitespace-only")
	}
	if *repoDir != "" && strings.TrimSpace(*repoDir) == "" {
		return 2, errors.New("invalid --repo: must not be whitespace-only")
	}
	if *obligationID != "" {
		trimmed := strings.TrimSpace(*obligationID)
		valid := false
		if mode == rustproof.ModeVerus {
			valid = trimmed != "" && receipt.IsValidVerusObligationID(trimmed)
		} else {
			valid = trimmed != "" && receipt.IsValidKaniObligationID(trimmed)
		}
		if !valid {
			return 2, fmt.Errorf("invalid --obligation-id %q: must use prefix %q with a non-empty suffix", *obligationID, subcmd+".")
		}
	}

	listExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == listFlag {
			listExplicit = true
		}
	})
	var items []string
	if listExplicit {
		var listErr error
		items, listErr = parseCommaListStrict("--"+listFlag, *listCSV)
		if listErr != nil {
			return 2, listErr
		}
		for _, item := range items {
			if mode == rustproof.ModeVerus {
				clean, vErr := receipt.ValidateConfinedRelPath(item)
				if vErr != nil || !strings.HasSuffix(clean, ".rs") {
					return 2, fmt.Errorf("invalid --entries item %q: must be a confined relative .rs path", item)
				}
			} else if hErr := rustproof.ValidateHarnessName(item); hErr != nil {
				return 2, fmt.Errorf("invalid --harnesses: %w", hErr)
			}
		}
	}

	opts := rustproof.Options{
		Mode:         mode,
		NoExec:       *noExec,
		ObligationID: strings.TrimSpace(*obligationID),
		LatisVersion: version,
	}
	if mode == rustproof.ModeVerus {
		opts.Entries = items
	} else {
		opts.Harnesses = items
	}

	gitMode := *baseRef != "" || *headRef != "" || *repoDir != ""
	if !gitMode {
		target := "."
		if posExplicit {
			target = pos
		}
		absTarget, absErr := filepath.Abs(target)
		if absErr != nil {
			return 2, fmt.Errorf("resolve %s path %q: %w", subcmd, target, absErr)
		}
		info, statErr := os.Stat(absTarget)
		if statErr != nil || !info.IsDir() {
			return 2, fmt.Errorf("%s path %q must be an existing directory", subcmd, target)
		}
		opts.ProjectDir = absTarget
	} else {
		var absRepo, relDir string
		if *repoDir != "" {
			var absErr error
			absRepo, absErr = filepath.Abs(*repoDir)
			if absErr != nil {
				return 2, fmt.Errorf("resolve --repo %q: %w", *repoDir, absErr)
			}
			info, statErr := os.Stat(absRepo)
			if statErr != nil || !info.IsDir() {
				return 2, fmt.Errorf("--repo path %q must be an existing directory", *repoDir)
			}
			if posExplicit && strings.TrimSpace(pos) != "." {
				absPos, posAbsErr := filepath.Abs(pos)
				if posAbsErr != nil {
					return 2, fmt.Errorf("resolve %s path %q: %w", subcmd, pos, posAbsErr)
				}
				if rel, ok := resolveRelInsideRepo(absRepo, absPos); ok {
					relDir = rel
				} else if !filepath.IsAbs(pos) {
					joined := filepath.Join(absRepo, filepath.FromSlash(pos))
					rel, ok := resolveRelInsideRepo(absRepo, joined)
					if !ok {
						return 2, fmt.Errorf("%s path %q escapes repository %q", subcmd, pos, absRepo)
					}
					relDir = rel
				} else {
					return 2, fmt.Errorf("%s path %q is outside repository %q", subcmd, pos, absRepo)
				}
			}
		} else {
			target := "."
			if posExplicit {
				target = pos
			}
			absTarget, absErr := filepath.Abs(target)
			if absErr != nil {
				return 2, fmt.Errorf("resolve %s path %q: %w", subcmd, target, absErr)
			}
			info, statErr := os.Stat(absTarget)
			if statErr != nil || !info.IsDir() {
				return 2, fmt.Errorf("%s path %q must be an existing directory", subcmd, target)
			}
			var topErr error
			absRepo, topErr = gitTopLevelDir(ctx, absTarget)
			if topErr != nil {
				return 2, topErr
			}
			rel, ok := resolveRelInsideRepo(absRepo, absTarget)
			if !ok {
				return 2, fmt.Errorf("%s path %q is outside git repository %q", subcmd, target, absRepo)
			}
			relDir = rel
		}

		base := strings.TrimSpace(*baseRef)
		if base == "" {
			base = "main"
		}
		head := strings.TrimSpace(*headRef)
		if head == "" {
			head = "HEAD"
		}
		baseSHA, baseErr := resolveProofGitCommit(ctx, absRepo, "--base", base)
		if baseErr != nil {
			return 2, baseErr
		}
		headSHA, headErr := resolveProofGitCommit(ctx, absRepo, "--head", head)
		if headErr != nil {
			return 2, headErr
		}
		opts.RepoRoot = absRepo
		opts.RelDir = relDir
		opts.BaseSHA = baseSHA
		opts.HeadSHA = headSHA
	}

	res := rustproof.VerifyProject(ctx, opts)
	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(rustproof.RenderText(res))
	}
	if res.Outcome == model.OutcomeError {
		return 2, nil
	}
	return proofExitCode(res.Outcome), nil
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
	if *matchCtx != "" && strings.TrimSpace(*matchCtx) == "" {
		return 2, errors.New("invalid --match-context: must not be whitespace-only")
	}
	if *obligationID != "" && strings.TrimSpace(*obligationID) == "" {
		return 2, errors.New("invalid --obligation-id: must not be whitespace-only")
	}

	pol, polErr := policy.Default(*polName)
	if polErr != nil {
		return 2, polErr
	}

	absRepo, absErr := filepath.Abs(repo)
	if absErr != nil {
		return 2, fmt.Errorf("resolve repository %q: %w", repo, absErr)
	}
	info, statErr := os.Stat(absRepo)
	if statErr != nil || !info.IsDir() {
		return 2, fmt.Errorf("repository path %q must be an existing directory", repo)
	}

	baseSHA, baseErr := resolveProofGitCommit(ctx, absRepo, "--base", *baseRef)
	if baseErr != nil {
		return 2, baseErr
	}
	headSHA, headErr := resolveProofGitCommit(ctx, absRepo, "--head", *headRef)
	if headErr != nil {
		return 2, headErr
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
	if *planPath != "" && strings.TrimSpace(*planPath) == "" {
		return 2, errors.New("invalid --plan: must not be whitespace-only")
	}
	if *basePlan != "" && strings.TrimSpace(*basePlan) == "" {
		return 2, errors.New("invalid --base-plan: must not be whitespace-only")
	}
	if *headPlan != "" && strings.TrimSpace(*headPlan) == "" {
		return 2, errors.New("invalid --head-plan: must not be whitespace-only")
	}
	if *repoDir != "" && strings.TrimSpace(*repoDir) == "" {
		return 2, errors.New("invalid --repo: must not be whitespace-only")
	}
	if *baseRef != "" && strings.TrimSpace(*baseRef) == "" {
		return 2, errors.New("invalid --base: must not be whitespace-only")
	}
	if *headRef != "" && strings.TrimSpace(*headRef) == "" {
		return 2, errors.New("invalid --head: must not be whitespace-only")
	}
	if *obligationID != "" && strings.TrimSpace(*obligationID) == "" {
		return 2, errors.New("invalid --obligation-id: must not be whitespace-only")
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
		absRepo, absErr := filepath.Abs(repo)
		if absErr != nil {
			return 2, fmt.Errorf("resolve repository %q: %w", repo, absErr)
		}
		info, statErr := os.Stat(absRepo)
		if statErr != nil || !info.IsDir() {
			return 2, fmt.Errorf("repository path %q must be an existing directory", repo)
		}
		base := strings.TrimSpace(*baseRef)
		if base == "" {
			base = "main"
		}
		head := strings.TrimSpace(*headRef)
		if head == "" {
			head = "HEAD"
		}
		baseSHA, baseErr := resolveProofGitCommit(ctx, absRepo, "--base", base)
		if baseErr != nil {
			return 2, baseErr
		}
		headSHA, headErr := resolveProofGitCommit(ctx, absRepo, "--head", head)
		if headErr != nil {
			return 2, headErr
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

func runProofPolicyDiff(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("proof policy-diff", "latis proof policy-diff ([repo] --path <rel> [--base <ref>] [--head <ref>] | --base-file <f> --head-file <f>) [--format auto|cedar|rego] [--obligation-id <id>] [--receipt-obligation <out.json>] [--json]")
	relPath := fs.String("path", "", "repository-relative path to a .cedar/.rego file or directory")
	formatFlag := fs.String("format", string(policydiff.FormatAuto), "policy format (auto | cedar | rego)")
	baseRef := fs.String("base", "", "base git ref or commit SHA (default: main in git mode)")
	headRef := fs.String("head", "", "head git ref or commit SHA (default: HEAD in git mode)")
	baseFile := fs.String("base-file", "", "standalone baseline .cedar/.rego file (paired with --head-file)")
	headFile := fs.String("head-file", "", "standalone head .cedar/.rego file (paired with --base-file)")
	obligationID := fs.String("obligation-id", "", "optional obligation ID (default: "+policydiff.DefaultObligationID+")")
	receiptObPath := fs.String("receipt-obligation", "", "optional path to write receipt-compatible obligation JSON (0600)")
	jsonOut := fs.Bool("json", false, "print structured JSON result to stdout")

	pos, posExplicit, err := parseSingleOptionalPositional(fs, args, "policy-diff")
	if err != nil {
		return 2, err
	}
	format, fmtErr := policydiff.ParseFormat(*formatFlag)
	if fmtErr != nil {
		return 2, fmtErr
	}
	if *relPath != "" && strings.TrimSpace(*relPath) == "" {
		return 2, errors.New("invalid --path: must not be whitespace-only")
	}
	if *baseRef != "" && strings.TrimSpace(*baseRef) == "" {
		return 2, errors.New("invalid --base: must not be whitespace-only")
	}
	if *headRef != "" && strings.TrimSpace(*headRef) == "" {
		return 2, errors.New("invalid --head: must not be whitespace-only")
	}
	if *baseFile != "" && strings.TrimSpace(*baseFile) == "" {
		return 2, errors.New("invalid --base-file: must not be whitespace-only")
	}
	if *headFile != "" && strings.TrimSpace(*headFile) == "" {
		return 2, errors.New("invalid --head-file: must not be whitespace-only")
	}
	if *obligationID != "" && !receipt.IsValidPolicyDiffObligationID(strings.TrimSpace(*obligationID)) {
		return 2, fmt.Errorf("invalid --obligation-id %q: must be \"policydiff.containment\" or use prefix \"policydiff.\" or \"policy-diff:\" with a non-empty suffix", *obligationID)
	}
	if *obligationID != "" && strings.TrimSpace(*obligationID) == "" {
		return 2, errors.New("invalid --obligation-id: must not be whitespace-only")
	}
	if *receiptObPath != "" && strings.TrimSpace(*receiptObPath) == "" {
		return 2, errors.New("invalid --receipt-obligation path: must not be whitespace-only")
	}

	fileMode := *baseFile != "" || *headFile != ""
	var res policydiff.Result
	if fileMode {
		if *relPath != "" || *baseRef != "" || *headRef != "" || posExplicit {
			return 2, errors.New("--base-file/--head-file cannot be combined with [repo], --path, --base, or --head")
		}
		if *baseFile == "" || *headFile == "" {
			return 2, errors.New("--base-file and --head-file must be specified together")
		}
		res = policydiff.CompareFiles(*baseFile, *headFile, policydiff.Options{
			Format:       format,
			ObligationID: strings.TrimSpace(*obligationID),
			LatisVersion: version,
		})
	} else {
		if strings.TrimSpace(*relPath) == "" {
			return 2, errors.New("--path <rel-path-or-dir> or --base-file <f> --head-file <f> is required")
		}
		repo := "."
		if posExplicit {
			repo = pos
		}
		absRepo, absErr := filepath.Abs(repo)
		if absErr != nil {
			return 2, fmt.Errorf("resolve repository %q: %w", repo, absErr)
		}
		info, statErr := os.Stat(absRepo)
		if statErr != nil || !info.IsDir() {
			return 2, fmt.Errorf("repository path %q must be an existing directory", repo)
		}
		base := strings.TrimSpace(*baseRef)
		if base == "" {
			base = "main"
		}
		head := strings.TrimSpace(*headRef)
		if head == "" {
			head = "HEAD"
		}
		baseSHA, baseErr := resolveProofGitCommit(ctx, absRepo, "--base", base)
		if baseErr != nil {
			return 2, baseErr
		}
		headSHA, headErr := resolveProofGitCommit(ctx, absRepo, "--head", head)
		if headErr != nil {
			return 2, headErr
		}
		res = policydiff.EvaluateGitRange(ctx, policydiff.RangeOptions{
			RepoRoot:     absRepo,
			RelPath:      *relPath,
			Format:       format,
			BaseSHA:      baseSHA,
			HeadSHA:      headSHA,
			ObligationID: strings.TrimSpace(*obligationID),
			LatisVersion: version,
		})
	}

	if res.IOError {
		return 2, errors.New(res.Error)
	}
	if *receiptObPath != "" {
		if writeErr := writeJSONFileAtomic(*receiptObPath, res.Obligation); writeErr != nil {
			return 2, writeErr
		}
	}
	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(policydiff.RenderText(res))
	}
	return proofExitCode(res.Outcome), nil
}
