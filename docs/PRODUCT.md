# Latis product principles

Latis is a deterministic security and post-quantum cryptography (PQC) scanner, pull request downgrade gate, live wire verifier, callable step verifier (`latis verify-step`), receipt verifier (`latis receipt verify`), stdio MCP server (`latis mcp`), autonomous migration runner (`latis migrate`), multi-repo fleet orchestrator (`latis fleet`), and portable skill pack.

## Core promise

- Separate deterministic facts from agentic edits: a single static `CGO_ENABLED=0` Go binary (`--pack pqc|hardening|all`) owns scanning, CycloneDX 1.7 CBOM and SARIF 2.1.0 output, cross-file compatibility gating, and live TLS/SSH/JWKS probing.
- Constrain agentic migration (`latis migrate`) to one wave step's target files and reject out-of-scope edits, file deletions, and masking exemptions.
- Verify committed git objects independently with `latis verify-step` and `latis mcp` without needing to run `latis migrate`.
- Track verification coverage and provenance (`static`, `wire`, `runtime`, `challenger`, `human`) in `.latis/audit-state.json` and waivers (with optional expiry and reason) in `.latis/feedback.json`.

## Explicit non-goals

- Not a hosted SaaS scanner or runtime firewall/WAF; Latis checks repositories, PR diffs, and authorized live endpoints on demand.
- Not an autonomous merge bot or production deployer; `--open-prs` opens pull requests for verified steps only and never merges or deploys.
- Not a proof that external code works beyond the checks actually executed; when `--no-exec` disables commands, checks report `unknown` with `reason_code: exec_disabled`.
- Not a replacement for dedicated cryptographic audits of third-party TLS/SSH implementations.

## Quality and honesty bar

- Carry evaluated revision, rule ID, finding reference, evidence provenance, and applicable plan step across human and machine reports.
- Label assertions, observations, checks, and pending work explicitly; manual `audit set` entries record caller-supplied bookkeeping, not independently replayed checks.
- Encode policy invariants in `internal/policy` and `formal/policy_invariants.smt2` (33 named Z3 obligations listed in `formal/obligations.tsv`: 23 property `unsat`, 2 Proof 1a exclusion `unsat`, and 8 context `sat` reachability checks) and verify with property, model, differential, golden, contract, fuzz, and mutation tests (`./scripts/mutate`).
- Disclose known gaps explicitly rather than inventing passing numbers.
