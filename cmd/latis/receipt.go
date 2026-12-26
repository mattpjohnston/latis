package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func runReceipt(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("usage: latis receipt verify <path> [--repo <dir>] [--required-manifest <file>] [--replay] [--require-verified] [--allow-exec] [--json]")
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprintln(os.Stderr, `Usage:
  latis receipt verify <path> [flags]   Verify a latis-receipt/v1 verification receipt (integrity, git binding, anti-drift, optional replay)`)
		return 0, nil
	case "verify":
		return runReceiptVerify(ctx, args[1:])
	default:
		return 2, fmt.Errorf("unknown receipt subcommand %q (valid: verify)", args[0])
	}
}

func runReceiptVerify(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	repo := fs.String("repo", "", "optional repository root for git binding, anti-drift, and replay verification")
	requiredManifest := fs.String("required-manifest", "", "optional path to a latis-required-checks/v1 required-checks manifest")
	replay := fs.Bool("replay", false, "independently replay deterministic checks against immutable git objects (requires --repo)")
	requireVerified := fs.Bool("require-verified", false, "exit 0 only when the receipt satisfies full change acceptance")
	allowExec := fs.Bool("allow-exec", false, "permit executing environmental verify commands during --replay (requires --replay)")
	jsonOut := fs.Bool("json", false, "print structured JSON verification result to stdout")

	hasLeadingPos := false
	leadingPos := ""
	parseArgs := args
	if len(parseArgs) > 0 && !strings.HasPrefix(parseArgs[0], "-") {
		hasLeadingPos = true
		leadingPos = parseArgs[0]
		parseArgs = parseArgs[1:]
	}
	if err := fs.Parse(parseArgs); err != nil {
		return 2, err
	}
	var posArgs []string
	if hasLeadingPos {
		posArgs = append(posArgs, leadingPos)
	}
	posArgs = append(posArgs, fs.Args()...)
	if len(posArgs) == 0 {
		return 2, errors.New("receipt path is required (usage: latis receipt verify <path> [flags])")
	}
	if len(posArgs) > 1 {
		return 2, fmt.Errorf("unexpected extra arguments to receipt verify: %v", posArgs[1:])
	}
	receiptPath := posArgs[0]
	if strings.TrimSpace(receiptPath) == "" {
		return 2, errors.New("receipt path must not be empty")
	}

	if *repo != "" && strings.TrimSpace(*repo) == "" {
		return 2, errors.New("invalid --repo path: must not be whitespace-only")
	}
	if *requiredManifest != "" && strings.TrimSpace(*requiredManifest) == "" {
		return 2, errors.New("invalid --required-manifest path: must not be whitespace-only")
	}
	if *replay && *repo == "" {
		return 2, errors.New("--replay requires --repo <dir>")
	}
	if *allowExec && !*replay {
		return 2, errors.New("--allow-exec requires --replay")
	}
	if *repo != "" {
		info, statErr := os.Stat(*repo)
		if statErr != nil || !info.IsDir() {
			return 2, fmt.Errorf("--repo path %q must be an existing directory", *repo)
		}
	}

	res, err := migrate.VerifyReceipt(ctx, migrate.ReceiptVerifyOptions{
		ReceiptPath:          receiptPath,
		RepoRoot:             *repo,
		RequiredManifestPath: *requiredManifest,
		Replay:               *replay,
		AllowExec:            *allowExec,
	})
	if err != nil {
		return 2, err
	}

	if *jsonOut {
		writeJSON(res)
	} else {
		fmt.Print(receipt.RenderVerifyText(res))
	}

	if *requireVerified {
		if res.ChangeAccepted {
			return 0, nil
		}
		return 1, nil
	}
	if res.Integrity == receipt.IntegrityValid &&
		res.GitBinding != receipt.GitBindingInvalid &&
		res.Replay != receipt.ReplayMismatch &&
		len(res.SpecDrift) == 0 {
		return 0, nil
	}
	return 1, nil
}
