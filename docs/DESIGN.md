# Latis design principles

Latis serves humans reading CLI/PR/Markdown reports and software agents consuming JSON, SARIF 2.1.0, CycloneDX 1.7 CBOM, `latis-receipt/v1` receipts, and stdio MCP responses.

## Reporting and output rules

- Identify supply-chain violations by file, line and rule. Keep literal credentials and raw commands out of messages and remediation text. Show a missing pin separately from a token permission issue on the same line.

- Lead human reports with the decision and count. Keep rule IDs, file locations, and next actions together.
- Use native Markdown tables and code spans; let the terminal or review host choose the font.
- Keep narrow reports legible without relying on color, padding, ligatures, or alternate spacing (compare in Paper Mono and host default fonts).
- Keep machine output (`--json`, CBOM, SARIF, NDJSON, DuckDB SQL, `latis-receipt/v1`) independent of presentation formatting.
- Distinguish `latis diff` (evaluates committed git objects for `base..head`) from `latis plan` (scans the working checkout) so readers never confuse revisions.
- Emit concrete, evaluator-reproducible counterexamples whenever `.latis/agent-policy.json` semantic non-expansion (`H ⊆ B`), Lean 4 base-ref theorem-signature anti-drift, Quint base-ref invariant anti-drift or static vacuity, Verus/Kani base-ref anti-drift, `sshd -T` effective-config non-regression (`H ⊆ B`), OpenTofu/Terraform plan non-regression (`H ⊆ B`), or Cedar/OPA-Rego policy containment (`H ⊆ B`) is `disproven` (and mark external `quint` violations reproducible only when a parsed `State 0` trace is present), and explicit `unknown` + `reason_code` (`checker_unavailable`, `exec_disabled`, `solver_budget_exhausted`, `incomplete_inputs`, `unsupported_semantics`) on missing optional external checkers (`lake`, `quint`, `verus`, `cargo-kani`/`kani`, `sshd`, `tofu`), disabled execution, solver/step budgets, `after_unknown` attributes, inconclusive/unrecognized checker output, or uncovered `Match`/`Include`/unmodeled resource, policy, and glob boundaries.

## CLI and MCP ergonomics

- Use explicit, deterministic exit codes in `latis verify-step`, `latis proof` (`lrat|lean|sshd-diff|tofu-diff|smt-cert|quint|verus|kani|policy-diff`), and `latis receipt verify`: `0` passed, `proven`, or verified/accepted, `1` failed verification, `disproven`, `unknown`, review required, or `--require-verified` not satisfied, `2` invalid flags, plans, receipts, or IO/git errors. (`latis scan` exits `0` with error-severity findings unless `--fail-on-error` is set; `latis diff` exits `1` on evaluated gate failures and `2` on invalid flags, missing paths, or nonexistent refs; `latis fleet claim|renew|release` exit `0` on success, `1` on lease conflicts, stale fencing tokens, budget exhaustion, or checkpoint errors, and `2` on invalid flags.)
- Keep `latis mcp` passive by default (`--allow-exec=false`) and expose a minimal 7-tool surface (`latis_scan`, `latis_diff`, `latis_plan`, `latis_verify_step`, `latis_probe`, `latis_audit_status`, `latis_receipt_verify`) with no ambient file-write tools (`latis_receipt_verify` is strictly passive even when `--allow-exec=true`).
- Report agent-policy enforcement strength explicitly across four levels (`declared`, `evaluated`, `actively_enforced`, `externally_verified`) so passive evaluation and external CLI runs are never conflated with active BYOK tool mediation.
- Separate live-infrastructure rollout status (`awaiting_rollout`) from repo-step completion (`completed` / `verified`) and skipped steps (`skipped`) across `latis migrate` and `latis fleet`, promoting `awaiting_rollout -> runtime_verified` only via `latis fleet verify-rollout` on fresh, post-commit, reachable, zero-finding live probes with a SHA-256 observation digest (`--require-runtime-verified` exits `1` on pending rollout in `latis migrate`).
- Print actionable diagnostics to stderr and clean parseable payloads to stdout when machine output is enabled.
- Stop retries on repeated failure fingerprints or retry-budget exhaustion instead of looping silently.

## Planned proof integrity and ergonomics

The contracts below describe planned design direction and are not yet shipped in the `latis` binary.

- Separate model edits from requirement weakening with a two-level `model_changes` contract. Keep `disproven / spec_weakened` strictly for weakened requirements such as invariants, temporal properties, assumptions, or theorem signatures. In standalone `latis proof`, disclose `model_changes` prominently in text and JSON and record `model_changed_since_base` in obligation assumptions. In automated acceptance (`latis verify-step` and `latis receipt verify`), fail closed as `unknown` (`complete_for_scope: false`) when `model_changes` is non-empty until owner-approved.
- Emit concise delta-only counterexample traces instead of raw checker logs, for example by parsing Quint `--out-itf` JSON so state 0 prints the initial state and each following step prints changed fields only.
- Standardize additive `{fix, verify, breaks, triage}` diagnostic fields on proof and diff counterexample reports to supply a concrete repair hint, minimal rerun command, tradeoff note, and failure class. Use `triage` to distinguish reachable violations from inductive-strengthening gaps, `spec_weakened`, `model_changed`, and `solver_unknown`.
- Add single-command skill onboarding via `latis skill` to print embedded `skills/*.md` guidance directly from the static binary while keeping `latis mcp` passive by default, with no ambient file-write tools.

## Unacceptable friction

- Dropping revision SHAs, rule IDs, receipt digests, or finding provenance between plan, diff, PR comment, receipt, and audit ledger.
- Silent widening of scope, hidden command execution under `--no-exec` or passive MCP mode, or fallback to weaker policy defaults.
- Copying threshold tables or rule lists into `skills/*.md` where they drift from `internal/policy`.
