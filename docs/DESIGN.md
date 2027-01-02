# Latis design principles

Latis serves humans reading CLI/PR/Markdown reports and software agents consuming JSON, SARIF 2.1.0, CycloneDX 1.7 CBOM, `latis-receipt/v1` receipts, and stdio MCP responses.

## Reporting and output rules

- Identify supply-chain violations by file, line and rule. Keep literal credentials and raw commands out of messages and remediation text. Show a missing pin separately from a token permission issue on the same line.

- Lead human reports with the decision and count. Keep rule IDs, file locations, and next actions together.
- Use native Markdown tables and code spans; let the terminal or review host choose the font.
- Keep narrow reports legible without relying on color, padding, ligatures, or alternate spacing (compare in Paper Mono and host default fonts).
- Keep machine output (`--json`, CBOM, SARIF, `latis-receipt/v1`) independent of presentation formatting.
- Distinguish `latis diff` (evaluates committed git objects for `base..head`) from `latis plan` (scans the working checkout) so readers never confuse revisions.
- Emit concrete, evaluator-reproducible counterexamples whenever `.latis/agent-policy.json` semantic non-expansion (`H ⊆ B`), `sshd -T` effective-config non-regression (`H ⊆ B`), or OpenTofu/Terraform plan non-regression (`H ⊆ B`) is `disproven`, and explicit `unknown` + `reason_code` (`checker_unavailable`, `exec_disabled`, `solver_budget_exhausted`, `incomplete_inputs`, `unsupported_semantics`) on missing optional external checkers (`sshd`, `tofu`), disabled execution, size/step budgets, `after_unknown` attributes, or uncovered `Match`/`Include`/unmodeled resource and glob boundaries.

## CLI and MCP ergonomics

- `latis skill` lists embedded skills. Use `--json` for names and descriptions or `latis skill <name>` for the exact `SKILL.md` contents. Neither operation needs a checkout.
- Report `fix`, `verify`, `breaks` and `triage` on diff findings and unsuccessful SSH and Tofu proof results. Keep advice outside receipt-bound counterexamples and preserve `--no-exec` in reruns.

- Use explicit, deterministic exit codes in `latis verify-step`, `latis proof` (`sshd-diff|tofu-diff`), and `latis receipt verify`: `0` passed, `proven`, or verified/accepted, `1` failed verification, `disproven`, `unknown`, review required, or `--require-verified` not satisfied, `2` invalid flags, plans, receipts, or IO/git errors. (`latis scan` exits `0` with error-severity findings unless `--fail-on-error` is set; `latis diff` exits `1` on evaluated gate failures and `2` on invalid flags, missing paths, or nonexistent refs.)
- Keep `latis mcp` passive by default (`--allow-exec=false`) and expose a minimal 7-tool surface (`latis_scan`, `latis_diff`, `latis_plan`, `latis_verify_step`, `latis_probe`, `latis_audit_status`, `latis_receipt_verify`) with no ambient file-write tools (`latis_receipt_verify` is strictly passive even when `--allow-exec=true`).
- Report agent-policy enforcement strength explicitly across four levels (`declared`, `evaluated`, `actively_enforced`, `externally_verified`) so passive evaluation is never conflated with active runtime enforcement.
- Print actionable diagnostics to stderr and clean parseable payloads to stdout when machine output is enabled.

## Unacceptable friction

- Dropping revision SHAs, rule IDs, receipt digests, or finding provenance between plan, diff, PR comment, receipt, and audit ledger.
- Silent widening of scope, hidden command execution under `--no-exec` or passive MCP mode, or fallback to weaker policy defaults.
- Copying threshold tables or rule lists into `skills/*.md` where they drift from `internal/policy`.
