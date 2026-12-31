package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
)

func runReceipt(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("receipt subcommand is required (run 'latis receipt --help')")
	}
	switch args[0] {
	case "-h", "--help", "help":
		printCommands(os.Stdout, receiptCommands)
		return 0, nil
	case "keygen":
		return runReceiptKeygen(args[1:])
	case "sign", "export":
		return runReceiptSigning(args[0], args[1:])
	case "map":
		return runReceiptMap(ctx, args[1:])
	case "verify":
		return runReceiptVerify(ctx, args[1:])
	default:
		return 2, fmt.Errorf("unknown receipt subcommand %q (valid: keygen, sign, export, verify, map)", args[0])
	}
}

func runReceiptVerify(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("receipt verify", "latis receipt verify <path> [flags]")
	repo := fs.String("repo", "", "optional repository root for git binding, anti-drift, and replay verification")
	requiredManifest := fs.String("required-manifest", "", "optional path to a latis-required-checks/v1 required-checks manifest")
	replay := fs.Bool("replay", false, "independently replay deterministic checks against immutable git objects (requires --repo)")
	publicKey := fs.String("public-key", "", "trusted Ed25519 public PEM file or directory of .pem files")
	requireSignature := fs.Bool("require-signature", false, "reject receipts without a verified signature")
	requireVerified := fs.Bool("require-verified", false, "exit 0 only when the receipt satisfies full change acceptance")
	allowExec := fs.Bool("allow-exec", false, "permit executing environmental verify commands during --replay (requires --replay)")
	approveModelChanges := fs.Bool("approve-model-changes", false, "explicitly approve disclosed model_changes carried by the receipt (requires owner review)")
	jsonOut := fs.Bool("json", false, "print structured JSON verification result to stdout")

	posArgs, err := parseInterleavedFlags(fs, args)
	if err != nil {
		return 2, err
	}
	if len(posArgs) == 0 {
		return 2, errors.New("receipt path is required (for example 'latis receipt verify receipt.json')")
	}
	if len(posArgs) > 1 {
		return 2, fmt.Errorf("unexpected positional arguments to receipt verify: %v", posArgs[1:])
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
		return 2, errors.New("--replay requires --repo (for example --repo .)")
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
		PublicKeyPath:        *publicKey,
		RequireSignature:     *requireSignature,
		RepoRoot:             *repo,
		RequiredManifestPath: *requiredManifest,
		Replay:               *replay,
		AllowExec:            *allowExec,
		ApproveModelChanges:  *approveModelChanges,
	})
	if err != nil {
		return 2, err
	}
	if res.ParseError != "" {
		if *jsonOut {
			writeJSON(res)
			return 2, nil
		}
		return 2, errors.New(res.ParseError)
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
	if !res.SignatureFailed() && res.Integrity == receipt.IntegrityValid &&
		res.GitBinding != receipt.GitBindingInvalid &&
		res.Replay != receipt.ReplayMismatch &&
		len(res.SpecDrift) == 0 {
		return 0, nil
	}
	return 1, nil
}

func parseReceiptFlags(fs *flag.FlagSet, args []string, required ...string) error {
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments to %s: %v", fs.Name(), fs.Args())
	}
	for _, name := range required {
		if strings.TrimSpace(fs.Lookup(name).Value.String()) == "" {
			return fmt.Errorf("--%s is required", name)
		}
	}
	return nil
}

func runReceiptKeygen(args []string) (int, error) {
	fs := newFlagSet("receipt keygen", "latis receipt keygen --out-private <path> --out-public <path> [flags]")
	private := fs.String("out-private", "", "PKCS#8 private PEM destination (0600)")
	public := fs.String("out-public", "", "PKIX public PEM destination (0644)")
	force := fs.Bool("force", false, "replace existing key files")
	jsonOut := fs.Bool("json", false, "print key ID and paths as JSON")
	if err := parseReceiptFlags(fs, args, "out-private", "out-public"); err != nil {
		return 2, err
	}
	priv, pub, id, err := receipt.GenerateKeyPair()
	if err != nil {
		return 2, err
	}
	if err := writeKeyPair(*private, *public, priv, pub, *force); err != nil {
		return 2, err
	}
	if *jsonOut {
		writeJSON(map[string]string{"key_id": id, "private_key_path": *private, "public_key_path": *public})
	} else {
		fmt.Printf("Generated Ed25519 key %s\nPrivate key: %q\nPublic key: %q\n", id, *private, *public)
	}
	return 0, nil
}

// Stage both keys before publishing either. Link gives create-only semantics
// even if another keygen wins a race after the existence check.
func writeKeyPair(private, public string, priv, pub []byte, force bool) error {
	paths := [2]string{private, public}
	var staged [2]string
	var existing [2]os.FileInfo
	for i, path := range paths {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		parent, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return err
		}
		paths[i], err = filepath.Abs(filepath.Join(parent, filepath.Base(path)))
		if err != nil {
			return err
		}
		info, err := os.Lstat(paths[i])
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return err
		case !info.Mode().IsRegular():
			return fmt.Errorf("key destination %q must be a regular file", path)
		case !force:
			return fmt.Errorf("key destination %q exists, use --force to replace it", path)
		default:
			existing[i] = info
		}
		tmp, err := os.CreateTemp(parent, ".latis-key-*")
		if err != nil {
			return err
		}
		staged[i] = tmp.Name()
		defer func() { _ = os.Remove(tmp.Name()) }()
		data, mode := priv, os.FileMode(0o600)
		if i == 1 {
			data, mode = pub, 0o644
		}
		if err = tmp.Chmod(mode); err == nil {
			_, err = tmp.Write(data)
		}
		if err = errors.Join(err, tmp.Close()); err != nil {
			return err
		}
	}
	if paths[0] == paths[1] || (existing[0] != nil && existing[1] != nil && os.SameFile(existing[0], existing[1])) {
		return errors.New("private and public key destinations must be distinct")
	}
	publish := os.Link
	if force {
		publish = os.Rename
	}
	// Keep the original private key recoverable if installing the public key fails.
	backup := staged[0] + ".old"
	if existing[0] != nil {
		if err := os.Link(paths[0], backup); err != nil {
			return err
		}
	}
	if err := publish(staged[0], paths[0]); err != nil {
		if existing[0] != nil {
			_ = os.Remove(backup)
		}
		return err
	}
	if err := publish(staged[1], paths[1]); err != nil {
		if existing[0] != nil {
			return errors.Join(err, os.Rename(backup, paths[0]))
		}
		return errors.Join(err, os.Remove(paths[0]))
	}
	if existing[0] != nil {
		return os.Remove(backup)
	}
	return nil
}

func checkSigningOutput(out string, inputs ...string) error {
	dst, err := os.Stat(out)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, input := range inputs {
		src, err := os.Stat(input)
		if err != nil {
			return err
		}
		if os.SameFile(src, dst) {
			return fmt.Errorf("output would overwrite input %q", input)
		}
	}
	return nil
}

func runReceiptSigning(command string, args []string) (int, error) {
	usage := "latis receipt " + command + " --receipt <path> --key <private-pem>"
	required := []string{"receipt", "key"}
	dest := "signed receipt destination (default in place)"
	if command == "export" {
		usage += " --format dsse|sigstore-bundle"
		required = append(required, "format")
		dest = "attestation destination (default stdout)"
	}
	fs := newFlagSet("receipt "+command, usage+" [flags]")
	path := fs.String("receipt", "", "latis-receipt/v1 JSON input")
	key := fs.String("key", "", "Ed25519 PKCS#8 private key PEM")
	out := fs.String("out", "", dest)
	jsonOut := fs.Bool("json", false, "print metadata as JSON when writing a file")
	var format string
	if command == "export" {
		fs.StringVar(&format, "format", "", "attestation format (dsse or sigstore-bundle)")
	}
	if err := parseReceiptFlags(fs, args, required...); err != nil {
		return 2, err
	}
	raw, err := migrate.ReadBoundedRegularFile(*path, receipt.MaxReceiptBytes)
	if err != nil {
		return 2, err
	}
	r, err := receipt.ParseReceipt(raw)
	if err != nil {
		return 2, err
	}
	pem, err := migrate.ReadBoundedRegularFile(*key, receipt.MaxKeyPEMBytes)
	if err != nil {
		return 2, err
	}
	priv, err := receipt.ParsePrivateKey(pem)
	if err != nil {
		return 2, err
	}
	if command == "export" {
		data, err := receipt.ExportAttestation(r, priv, format)
		if err != nil {
			return 2, err
		}
		if *out == "" {
			if _, err := os.Stdout.Write(append(data, '\n')); err != nil {
				return 2, err
			}
			return 0, nil
		}
		if err := checkSigningOutput(*out, *key, *path); err != nil {
			return 2, err
		}
		if err := writeJSONFileAtomic(*out, data); err != nil {
			return 2, err
		}
		if *jsonOut {
			writeJSON(map[string]string{"receipt_id": r.ReceiptID, "format": format, "path": *out})
		} else {
			fmt.Printf("Exported %s to %q\n", r.ReceiptID, *out)
		}
		return 0, nil
	}
	if err := receipt.SignReceipt(r, priv); err != nil {
		return 2, err
	}
	if *out == "" {
		*out = *path
	}
	if err := checkSigningOutput(*out, *key); err != nil {
		return 2, err
	}
	if err := migrate.WriteReceiptAtomic(*out, r); err != nil {
		return 2, err
	}
	if *jsonOut {
		writeJSON(map[string]string{"receipt_id": r.ReceiptID, "key_id": r.Signature.KeyID, "path": *out})
	} else {
		fmt.Printf("Signed %s with %s\nReceipt: %q\n", r.ReceiptID, r.Signature.KeyID, *out)
	}
	return 0, nil
}

func runReceiptMap(ctx context.Context, args []string) (int, error) {
	fs := newFlagSet("receipt map", "latis receipt map --receipt <path> [flags]")
	path := fs.String("receipt", "", "latis-receipt/v1 JSON input")
	repo := fs.String("repo", ".", "repository for git binding and anti-drift checks")
	requiredManifest := fs.String("required-manifest", "", "optional path to a latis-required-checks/v1 required-checks manifest")
	replay := fs.Bool("replay", false, "passively replay deterministic checks against immutable git objects")
	publicKey := fs.String("public-key", "", "trusted Ed25519 public PEM file or directory of .pem files")
	auditPath := fs.String("audit-state", "", "optional audit-state.json ledger")
	framework := fs.String("framework", "", "comma-separated frameworks (default all): cnsa-2.0, nist-ir-8547, soc2, iso-27001, dora, eu-cra")
	jsonOut := fs.Bool("json", false, "print the evidence report as JSON")
	if err := parseReceiptFlags(fs, args, "receipt", "repo"); err != nil {
		return 2, err
	}
	if *requiredManifest != "" && strings.TrimSpace(*requiredManifest) == "" {
		return 2, errors.New("invalid --required-manifest path: must not be whitespace-only")
	}
	if info, err := os.Stat(*repo); err != nil || !info.IsDir() {
		return 2, fmt.Errorf("--repo path %q must be an existing directory", *repo)
	}
	res, err := migrate.VerifyReceipt(ctx, migrate.ReceiptVerifyOptions{
		ReceiptPath:          *path,
		RepoRoot:             *repo,
		PublicKeyPath:        *publicKey,
		RequiredManifestPath: *requiredManifest,
		Replay:               *replay,
	})
	if err != nil {
		return 2, err
	}
	if res.ParseError != "" {
		return 2, errors.New(res.ParseError)
	}

	var audit *receipt.AuditControlInput
	if *auditPath != "" {
		raw, readErr := migrate.ReadBoundedRegularFile(*auditPath, policy.MaxAuditStateBytes)
		if readErr != nil {
			return 2, fmt.Errorf("read audit state: %w", readErr)
		}
		ledger, parseErr := policy.ParseAuditState(raw)
		if parseErr != nil {
			return 2, fmt.Errorf("parse audit state: %w", parseErr)
		}
		audit = &receipt.AuditControlInput{Policy: ledger.Policy}
		for _, rec := range ledger.Findings {
			audit.Findings = append(audit.Findings, receipt.AuditControlFinding{RuleID: rec.RuleID, Status: rec.Status, CommitSHA: rec.CommitSHA})
		}
	}
	report, err := receipt.MapCompliance(res.Receipt, *res, audit, *framework)
	if err != nil {
		return 2, err
	}
	if *jsonOut {
		writeJSON(report)
	} else {
		printComplianceReport(report, res)
	}
	return 0, nil
}

func printComplianceReport(report receipt.ComplianceReport, res *receipt.VerifyResult) {
	satisfied := 0
	for _, control := range report.Controls {
		if control.Status == receipt.ComplianceSatisfied {
			satisfied++
		}
	}
	safe := model.SanitizeDisplayText
	fmt.Printf("Change accepted: %t | %d of %d mapped checks satisfied\n", report.ChangeAccepted, satisfied, len(report.Controls))
	fmt.Printf("Receipt: %s\nCommit: %s  Step: %s\n", safe(report.ReceiptID), safe(res.HeadCommitSHA), safe(res.StepID))
	fmt.Printf("Policy: %s  Pack: %s  Provenance: %s  Trusted producer: %s\n", safe(res.Policy), res.Pack, res.ProvenanceClass, res.TrustedProducer)
	if res.TrustedProducer == receipt.ProducerVerified {
		fmt.Printf("Signing key: %s\n", safe(res.SigningKeyID()))
	}
	if len(report.SkippedChecks) > 0 {
		fmt.Printf("Skipped checks: %s\n", safe(strings.Join(report.SkippedChecks, ", ")))
	}
	for _, reason := range report.Reasons {
		fmt.Println(safe(reason))
	}
	fmt.Println("\n| Framework | Control | Status | Technical check | Mapped rules and matched obligations | Reason |")
	fmt.Println("|---|---|---|---|---|---|")
	for _, c := range report.Controls {
		var ids []string
		for _, rule := range c.EvidenceRefs.RuleIDs {
			label := string(rule)
			if slices.Contains(c.EvidenceRefs.ActiveRuleIDs, rule) {
				label += " (active)"
			}
			ids = append(ids, label)
		}
		for _, id := range c.EvidenceRefs.ObligationIDs {
			ids = append(ids, strings.ReplaceAll(safe(id), "|", "\\|"))
		}
		fmt.Printf("| %s | %s | %s | %s | %s | %s |\n", c.Framework, c.ID, c.Status, c.Title, strings.Join(ids, ", "), c.Reason)
	}
}
