# Latis security and threat model

Latis scans repositories (`--pack pqc|hardening|agent-sec|all`), evaluates pull request commit ranges, verifies steps and content-addressed `latis-receipt/v1` receipts, probes configured TLS/SSH/JWKS endpoints, optionally runs local coding-agent CLIs or built-in HTTP BYOK migration loops during `latis migrate`, and exposes a stdio MCP server (`latis mcp`).

## In-scope threats and boundaries

1. **Passive defaults, receipts, and execution boundaries (`latis verify-step`, `latis receipt verify`, `latis mcp`):**
   - `latis mcp` confines file access to `--repo` using `os.OpenRoot`, exposes seven passive tools (`latis_scan`, `latis_diff`, `latis_plan`, `latis_verify_step`, `latis_probe`, `latis_audit_status`, `latis_receipt_verify`) with no ambient file-write tools, and disables command execution by default (`--allow-exec=false`). Enable `--allow-exec=true` only when executing repository verification commands is authorized; `latis_receipt_verify` remains strictly passive in all modes.
   - `latis verify-step --no-exec` skips working-directory build, test, probe, and `sshd -T` execution and reports `unknown` (`reason_code: exec_disabled`) rather than passing silently.
   - `latis receipt verify` enforces epistemic separation over content-addressed SHA-256 `latis-receipt/v1` receipts (which are unsigned): `asserted` or `observed` claims and un-replayed receipts never pass `--require-verified` without deterministic `--replay` against immutable git objects, and anti-drift checks reject weakening of `formal/obligations.tsv` or `latis-required-checks/v1` manifests.
2. **Migration isolation, agent policy enforcement, and fail-closed verification (`latis migrate`, `latis fleet`, `internal/agentpolicy`):**
   - Every agent edit stays scoped to one wave step's target files and faces `latis scan`, `latis diff --fail-on-compat`, native `latis verify`, and optional read-only `--challenger` review in an isolated temporary git worktree (detached for `--challenger`). Out-of-scope edits, file deletions, and masking exemptions fail closed. Checkpoints record evaluated `head_sha` and `stalled_head_sha` to prevent stale resumption.
   - Under `--pack agent-sec` (and `--pack all`), Latis checks MCP, coding-agent, and CI workflow configs (`LATIS-AGENT-001`..`006`), blocks PR regressions (`LATIS-GATE-005`), and verifies `.latis/agent-policy.json` semantic non-expansion (`H ⊆ B` over tool permissions, DFA-checked `write_globs` containment, approval requirements, and byte/call caps). Repairing a malformed base `.latis/agent-policy.json` (`LATIS-AGENT-006`) fails closed as `unknown` in semantic non-expansion diff and requires human review and manual merge rather than automatic verification.
   - `.latis/agent-policy.json` is loaded via `os.Root` (rejecting symlinks, oversized inputs, NUL bytes, invalid UTF-8, and duplicate/case-folded JSON keys). Latis's built-in HTTP BYOK dispatcher actively enforces the compiled policy on every tool call (`actively_enforced`, intersecting read-only challenger mode so a repo file can never weaken `--challenger`) and records only secret-redacted action metadata and SHA-256 digests. External coding-agent CLIs are reported as `declared` or `evaluated`, never `actively_enforced`.
3. **Supply chain, zero-CGO static binary, and formal checks:**
   - Pure-Go permissive dependency allowlist enforced by `internal/governance/arch_test.go` and `.golangci.yml` (`depguard`, `gosec`, `forbidigo`, `exhaustive`, `unused`).
   - Reproducible `CGO_ENABLED=0` static binary checked by SHA-256 on `main` pushes with a deterministic size ceiling in CI.
   - CI runs `go mod verify`, `go mod tidy -diff`, `govulncheck`, `gitleaks`, and Z3 formal proofs (`formal/policy_invariants.smt2`, 38 named obligations in `formal/obligations.tsv`: 26 property `unsat`, 2 Proof 1a exclusion `unsat`, and 10 context `sat` reachability checks, including Proof 8a 4-pack isolation and Proof 8c synced byte-for-byte from `internal/agentpolicy.EmitProof8cSMTLIB()`) on PRs; mutation testing (`./scripts/mutate`, 41 mutants) and bounded fuzzing (`./scripts/fuzz`, 9 targets including `FuzzParseAgentPolicy` and `FuzzAgentPolicyDiff`) run on `main` pushes and in weekly `deep-verify`. (`./scripts/verify` omits `gitleaks`, `govulncheck`, and the binary size ceiling, which run in CI.)
4. **Credentials and external tools:**
   - Built-in HTTP BYOK fallback reads `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` from the environment when explicitly selected or when `--agent auto` finds no local coding-agent CLI; never log keys or commit them into `.latis/` state, action logs, receipts, or reports.
   - Waivers in `.latis/feedback.json` require an underlying scan fingerprint and status; `--expires` and `--reason` are optional, so reviewers must audit waiver hygiene manually. `audit-state.json` preserves provenance rather than treating manual updates as verified runtime evidence.

## Out of scope

- Compromised local OS user account or malicious binaries installed on the host `PATH` (including user-specified `--agent-cmd` / `--challenger-cmd` templates, or runtime OS sandboxing of external coding-agent CLIs outside Latis's post-hoc git diff verification).
- Cryptographic receipt signing or hardware attestation (`latis-receipt/v1` uses content-addressed SHA-256 integrity plus deterministic git-object `--replay`).
- Executing untrusted third-party repository build/test scripts once the caller explicitly opts into `--allow-exec=true` or omits `--no-exec`.
- Guaranteeing availability or security of external target endpoints probed via `latis probe` or `latis verify --tls`.

## Reporting

Report security issues privately to the repository owner without attaching API keys, private `.latis/` state containing internal hostnames, or live probe credentials.
