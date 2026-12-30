package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mattpjohnston/latis/internal/output"
)

type commandHelp struct {
	usage string
	about string
}

var (
	fleetCommands = []commandHelp{
		{"latis fleet run [flags]", "Scan, probe, roll up, and optionally migrate repos"},
		{"latis fleet status [flags]", "Show checkpoint, repo states, and readiness"},
		{"latis fleet prs [flags]", "List tracked branches and pull requests"},
		{"latis fleet verify-rollout [flags]", "Re-probe awaiting-rollout repos with fail-closed freshness and finding checks"},
		{"latis fleet claim [flags]", "Acquire a fenced task lease with budget reservation"},
		{"latis fleet renew [flags]", "Extend an active fenced task lease"},
		{"latis fleet complete [flags]", "Complete an active fenced task lease and commit usage"},
		{"latis fleet release [flags]", "Release an active fenced task lease"},
	}
	auditCommands = []commandHelp{
		{"latis audit status [path] [flags]", "Show .latis/audit-state.json coverage"},
		{"latis audit set [flags]", "Record a finding's verification state"},
	}
	feedbackCommands = []commandHelp{
		{"latis feedback set [flags]", "Record triage or a dated waiver in .latis/feedback.json"},
	}
	receiptCommands = []commandHelp{
		{"latis receipt keygen [flags]", "Generate an Ed25519 key pair"},
		{"latis receipt sign [flags]", "Sign an intact receipt"},
		{"latis receipt export [flags]", "Sign an in-toto statement as DSSE or a Sigstore bundle"},
		{"latis receipt verify <path> [flags]", "Verify a receipt, DSSE envelope, or Sigstore bundle"},
		{"latis receipt map [flags]", "Map evidence to framework controls with optional --required-manifest <path>"},
	}
)

func printTopLevelUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, output.WrapText("latis: deterministic post-quantum cryptography, security hardening, agent-sec, and supply-chain scanner with a PR downgrade gate, planner, migration runner, live verifier, proofs, and receipts",
		output.TextWidth, "", "  "))
	_, _ = fmt.Fprintln(w)
	printCommands(w, []commandHelp{
		{"latis scan [path] [flags]", "Scan a repo into findings, CycloneDX CBOM, and SARIF"},
		{"latis diff [path] [flags]", "Gate a PR range (base..head) for downgrades"},
		{"latis plan [path] [flags]", "Build a dependency-ordered remediation plan"},
		{"latis migrate [path] [flags]", "Run bounded, verified migration steps"},
		{"latis verify-step [path] [flags]", "Verify a base..head change against git objects"},
		{"latis receipt verify <path> [flags]", "Verify a receipt (see also receipt keygen, sign, export, map)"},
		{"latis proof <subcommand>", "Check SAT, SMT, Lean 4, Quint, Verus, Kani, sshd, Tofu, and policy proofs"},
		{"latis verify [flags]", "Check live TLS, loopback, and sshd -T posture"},
		{"latis probe [targets...] [flags]", "Discover or probe TLS, SSH, and JWKS endpoints"},
		{"latis fleet <subcommand>", "Scan, migrate, verify rollouts, and lease tasks across repos"},
		{"latis rollup [files...] [flags]", "Aggregate CBOMs into estate reports and SQL"},
		{"latis init [path] [flags]", "Generate CI and coding-agent adapters"},
		{"latis skill [list|<name>]", "List embedded skills or print a SKILL.md file"},
		{"latis mcp [flags]", "Serve passive tools over MCP stdio"},
		{"latis feedback set [flags]", "Record triage or a dated waiver"},
		{"latis audit <status|set> [flags]", "Inspect or update the coverage ledger"},
		{"latis version", "Print version"},
		{"latis help [command]", "Show help for a command"},
	})
	_, _ = fmt.Fprintln(w, "\nRun 'latis help <command>' for flags.")
}

func printCommands(w io.Writer, cmds []commandHelp) {
	width := 0
	for _, c := range cmds {
		width = max(width, len(c.usage))
	}
	hang := strings.Repeat(" ", width+4)
	_, _ = fmt.Fprintln(w, "Usage:")
	for _, c := range cmds {
		_, _ = fmt.Fprintln(w, output.WrapText(c.about, output.TextWidth, fmt.Sprintf("  %-*s  ", width, c.usage), hang))
	}
}

func isHelpArg(arg string) bool {
	return arg == "help" || arg == "-h" || arg == "--help"
}

var (
	singleLevelHelpCommands = map[string]bool{
		"scan":        true,
		"diff":        true,
		"plan":        true,
		"migrate":     true,
		"verify-step": true,
		"verify":      true,
		"probe":       true,
		"rollup":      true,
		"init":        true,
		"skill":       true,
		"mcp":         true,
	}
	twoLevelHelpCommands = map[string]map[string]bool{
		"fleet":    {"run": true, "status": true, "prs": true, "verify-rollout": true, "claim": true, "renew": true, "complete": true, "release": true},
		"audit":    {"status": true, "set": true},
		"feedback": {"set": true},
		"receipt":  {"keygen": true, "sign": true, "export": true, "verify": true, "map": true},
		"proof":    {"lrat": true, "lean": true, "sshd-diff": true, "tofu-diff": true, "smt-cert": true, "quint": true, "verus": true, "kani": true, "policy-diff": true},
	}
)

// dispatchHelp handles `latis help ...` strictly from an allowlist so flags or extra
// arguments can never be forwarded into an operational command invocation.
func dispatchHelp(args []string) int {
	if len(args) == 0 || (len(args) == 1 && isHelpArg(args[0])) {
		printTopLevelUsage(os.Stdout)
		return 0
	}
	cmd := args[0]
	if cmd == "version" && len(args) == 1 {
		fmt.Println("Usage: latis version")
		fmt.Println()
		fmt.Println("Print the Latis version.")
		return 0
	}
	if singleLevelHelpCommands[cmd] && len(args) == 1 {
		return run([]string{cmd, "--help"})
	}
	if subs, ok := twoLevelHelpCommands[cmd]; ok {
		if len(args) == 1 {
			return run([]string{cmd, "--help"})
		}
		if len(args) == 2 && subs[args[1]] {
			return run([]string{cmd, args[1], "--help"})
		}
	}
	fmt.Fprintf(os.Stderr, "error: invalid help target %q (run 'latis help' for commands)\n", strings.Join(args, " "))
	return 2
}

// newFlagSet returns a FlagSet whose usage starts with the full positional synopsis.
func newFlagSet(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		w := fs.Output()
		_, _ = fmt.Fprintf(w, "Usage: %s\n\nFlags:\n", synopsis)
		printFlagDefaults(w, fs)
	}
	return fs
}

// printFlagDefaults renders flag.PrintDefaults with descriptions wrapped to the help width.
func printFlagDefaults(w io.Writer, fs *flag.FlagSet) {
	const descIndent = "        "
	orig := fs.Output()
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	fs.PrintDefaults()
	fs.SetOutput(orig)
	for line := range strings.Lines(buf.String()) {
		line = strings.TrimSuffix(line, "\n")
		if desc, ok := strings.CutPrefix(line, "    \t"); ok {
			line = output.WrapText(desc, output.TextWidth, descIndent, descIndent)
		}
		_, _ = fmt.Fprintln(w, line)
	}
}

// parseFlags parses args, sending requested help to stdout and parse-error usage to the
// FlagSet's configured output (stderr by default).
func parseFlags(fs *flag.FlagSet, args []string) error {
	dest := fs.Output()
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	err := fs.Parse(args)
	fs.SetOutput(dest)
	if errors.Is(err, flag.ErrHelp) {
		dest = os.Stdout
	}
	_, _ = dest.Write(buf.Bytes())
	return err
}
