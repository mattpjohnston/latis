# Latis verification map

This directory is the maintained source for verifying user-facing behavior of Latis across its built Go CLI, passive stdio JSON-RPC 2.0 MCP server, native wire checks, live loopback probing, CBOM rollup, and fleet orchestrator. Read this index before driving the app, then run the linked feature recipes in order.

## Baseline preconditions

- Build a fresh `CGO_ENABLED=0` static binary before launching: `.agents/skills/verify-latis/scripts/verify-latis build` (or `go build -o latis ./cmd/latis`).
- Set `VERIFY=.agents/skills/verify-latis/scripts/verify-latis` and pick a fresh, nonexistent temporary run directory, for example `RUN_DIR="/tmp/latis-verify-$(date +%s)-$$"`.
- Launch the isolated verification environment (seeding synthetic fixture repositories and starting run-owned local probe fixtures):
  `"$VERIFY" launch --run-dir "$RUN_DIR"`
- Run `"$VERIFY" doctor --run-dir "$RUN_DIR"` and require `"ok": true` (fresh build, matching binary SHA-256, fixtures present, live fixture server, and both localhost ports owned by this run).
- Never point verification at real production repos, remote hosts, GitHub remotes, or external LLM credentials.

## Driving conventions

- Run the feature files in the order listed under `Features` below so persisted `.latis/audit-state.json` and CBOM artifacts produced in earlier steps are read back by later MCP and rollup checks.
- Treat every command in a feature file as literal; keep quoted names, placeholders, flags, and assertions unchanged.
- Run CLI checks through `"$VERIFY" cli --run-dir "$RUN_DIR" ... -- <latis-args>`.
- Run stdio MCP checks through `"$VERIFY" mcp --run-dir "$RUN_DIR" ...`.
- Always finish with `"$VERIFY" cleanup --run-dir "$RUN_DIR"`. Cleanup stops only this run's processes and removes scratch state; it never removes `$RUN_DIR/evidence/`.

## Proof and skip reporting

- Capture both the action and the resulting state: CLI exit codes, JSON payloads, generated files (`CBOM`, `SARIF`, PR Markdown, plan Markdown, NDJSON, DuckDB SQL), and git working-tree cleanliness for dry-run commands.
- Mutation proofs (`audit set`, `feedback set`, `fleet run`) include a second read-only view (`audit status`, follow-up `scan`, `latis_audit_status` over MCP, `fleet status`, and `fleet run --resume`).
- Record any path that depends on external hosts, credentials, or live LLM runners in that feature's `Gotchas` as not covered.

## Feature entry contract

Each feature file starts with an H1 title and one paragraph describing the user-visible behavior. It then uses exactly four H2 sections in this order:

1. `Sub-features` lists short IDs with one line for each behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with verify-latis` starts with `Preconditions:` and uses labeled bullets pairing each user action with an exact runnable command and observable result.
4. `Gotchas` lists traps, missing preconditions, and coverage boundaries.

## Features

- [Repository scanning, policy packs, and coverage ledger](./scan-and-ledger.md) covers `latis scan` across `pqc`, `hardening`, `agent-sec`, `supply-chain`, `all`, and `cnsa-2.0`, CycloneDX 1.7 CBOM and SARIF 2.1.0 output, `.latis/audit-state.json` skip reuse, `latis audit status|set`, and `latis feedback set` waivers.
- [PR downgrade gate and cross-file runtime compatibility](./pr-downgrade-gate.md) covers `latis diff` against committed git ranges for PQC regressions, cross-file runtime compatibility mismatches (`--fail-on-compat`), clean PR passes, hardening regressions, supply-chain unpins, and SARIF/Markdown PR outputs.
- [Remediation planning, step verification, and dry-run migration](./plan-verify-step-migrate.md) covers `latis plan` across `pqc` and `hardening`, immutable git-object `latis verify-step --no-exec` passes and fail-closed rejections (scope violations and masking exemptions), and non-mutating `latis migrate --dry-run` with NDJSON events.
- [Confined passive stdio MCP server](./mcp-server.md) covers `latis mcp` JSON-RPC 2.0 `initialize`, `tools/list`, all seven read-only tools (`latis_scan`, `latis_diff`, `latis_plan`, `latis_verify_step`, `latis_probe`, `latis_audit_status`, `latis_receipt_verify`), and fail-closed execution and path-confinement guards.
- [Wire verification, live loopback probing, CBOM rollup, and fleet orchestration](./wire-probe-and-fleet.md) covers `latis verify --loopback` and `--sshd-config`, offline `latis probe --discover-only`, live local-loopback SSH and hardening cleartext exposure probing, `latis rollup` DuckDB outputs, and resumable multi-repo `latis fleet run|status|prs`.
- [Proof certificates, Lean 4 anti-drift, and semantic sshd non-regression](./proof-certificates.md) covers pure-Go DIMACS CNF + LRAT refutation checking (`latis proof lrat`), Lean 4 base-ref theorem-signature anti-drift and static `sorry` rejection (`latis proof lean --no-exec`), `sshd -T` effective-config non-regression (`latis proof sshd-diff`), and passive `latis verify-step --lrat-cnf --lrat-proof` receipt replay (`latis receipt verify --replay --require-verified`).
- [Signed receipts and compliance evidence](./receipt-signing.md) covers Ed25519 key generation, signing, replay rejection, trusted verification, control mapping, and passive MCP.
