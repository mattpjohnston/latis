# Latis security and threat model

Latis scans repositories, evaluates pull request commit ranges, probes configured TLS/SSH/JWKS endpoints, optionally runs local coding-agent CLIs during `latis migrate`, and exposes a stdio MCP server (`latis mcp`).

## In-scope threats and boundaries

1. **Passive defaults and execution boundaries (`latis verify-step`, `latis mcp`):**
   - `latis mcp` confines file access to `--repo` using `os.OpenRoot`, exposes no ambient file-write tools, and disables command execution by default (`--allow-exec=false`). Enable `--allow-exec=true` only when executing repository verification commands is authorized.
   - `latis verify-step --no-exec` skips working-directory build, test, probe, and `sshd -T` execution and reports `unknown` (`reason_code: exec_disabled`) rather than passing silently.
2. **Migration isolation and fail-closed verification (`latis migrate`, `latis fleet`):**
   - Every agent edit stays scoped to one wave step's target files and faces `latis scan`, `latis diff --fail-on-compat`, native `latis verify`, and optional read-only `--challenger` review in an isolated temporary git worktree (detached for `--challenger`).
   - Out-of-scope edits, file deletions, and masking exemptions fail closed. Checkpoints record evaluated `head_sha` and `stalled_head_sha` to prevent stale resumption.
3. **Supply chain, zero-CGO static binary, and formal checks:**
   - Pure-Go permissive dependency allowlist enforced by `internal/governance/arch_test.go` and `.golangci.yml` (`depguard`, `gosec`, `forbidigo`, `exhaustive`, `unused`).
   - Reproducible `CGO_ENABLED=0` static binary checked by SHA-256 on `main` pushes with a deterministic size ceiling in CI.
   - CI runs `go mod verify`, `go mod tidy -diff`, `govulncheck`, `gitleaks`, and Z3 formal proofs (`formal/policy_invariants.smt2`, 30 named obligations in `formal/obligations.tsv`: 21 property `unsat`, 2 Proof 1a exclusion `unsat`, and 7 context `sat` reachability checks) on PRs; mutation testing (`./scripts/mutate`) and bounded fuzzing (`./scripts/fuzz`) run on `main` pushes and in weekly `deep-verify`. (`./scripts/verify` omits `gitleaks`, `govulncheck`, and the binary size ceiling, which run in CI.)
4. **Credentials and external tools:**
   - Built-in HTTP BYOK fallback reads `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` from the environment when explicitly selected or when `--agent auto` finds no local coding-agent CLI; never log keys or commit them into `.latis/` state or reports.
   - Waivers in `.latis/feedback.json` require an underlying scan fingerprint and status; `--expires` and `--reason` are optional, so reviewers must audit waiver hygiene manually. `audit-state.json` preserves provenance rather than treating manual updates as verified runtime evidence.

## Out of scope

- Compromised local OS user account or malicious binaries installed on the host `PATH` (including user-specified `--agent-cmd` / `--challenger-cmd` templates).
- Executing untrusted third-party repository build/test scripts once the caller explicitly opts into `--allow-exec=true` or omits `--no-exec`.
- Guaranteeing availability or security of external target endpoints probed via `latis probe` or `latis verify --tls`.

## Reporting

Report security issues privately to the repository owner without attaching API keys, private `.latis/` state containing internal hostnames, or live probe credentials.
