# Repository scanning, policy packs, and coverage ledger

`latis scan` deterministically inventories cryptographic and hardening posture across a repository, emits CycloneDX 1.7 CBOM and SARIF 2.1.0 artifacts, tracks verified coverage in `.latis/audit-state.json` to skip unchanged clean non-asset files, and honors dated human waivers stored in `.latis/feedback.json`.

## Sub-features

- `scan-pqc-artifacts` scans a synthetic repo under the default `pqc` pack with `--fail-on-error`, exits `1` on quantum-vulnerable findings, writes CycloneDX 1.7 CBOM and SARIF 2.1.0 files, and saves `.latis/audit-state.json`.
- `scan-audit-skip` re-scans with `--use-audit-state --save-audit-state` and skips unchanged clean non-asset files (`audit_skipped >= 1`).
- `scan-packs-and-policy` evaluates `--pack hardening`, `--pack all`, and `--policy cnsa-2.0` distinctly against the same repository.
- `audit-ledger-update` inspects coverage via `latis audit status`, marks a real finding fingerprint `confirmed` with `runtime` provenance via `latis audit set`, and confirms the update on a second read-only `latis audit status` call.
- `feedback-waiver-mute` records a dated `false_positive` waiver via `latis feedback set` in an isolated fixture repo and proves a subsequent `latis scan` mutes that finding (`feedback_muted == 1`).

## How to get to it (user POV)

- Run `latis scan <repo> --use-audit-state --save-audit-state --cbom <file> --sarif <file> --fail-on-error`.
- Select packs and policy profiles with `--pack pqc|hardening|agent-sec|supply-chain|all` and `--policy nsa-hybrid-2026|quantum-leap-2027|cnsa-2.0`.
- Run `latis audit status <repo>` and `latis audit set --repo <repo> --fingerprint <fp> --status confirmed --evidence runtime --reason "..."`.
- Run `latis feedback set --repo <repo> --fingerprint <fp> --status false_positive --expires YYYY-MM-DD --reason "..."`.

## Driving it with verify-latis

Preconditions:

- `VERIFY=.agents/skills/verify-latis/scripts/verify-latis` and `RUN_DIR` point to a launched verification run.
- `"$VERIFY" doctor --run-dir "$RUN_DIR"` reports `"ok": true`.

- **Scan `repo-app` under default `pqc` pack and verify CBOM, SARIF, and audit ledger creation.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "pack=pqc" --assert "policy=nsa-hybrid-2026" --assert "findings.#>=3" --assert "assets.#>=1" --assert-file-json "{scratch}/cboms/repo-app.cbom.json::bomFormat=CycloneDX" --assert-file-json "{scratch}/cboms/repo-app.cbom.json::specVersion=1.7" --assert-file-json "{scratch}/repo-app.sarif::version=2.1.0" --assert-file "{repo-app}/.latis/audit-state.json" --save-stdout "{scratch}/scan-pqc.json" --evidence scan-ledger/scan-pqc.json -- scan {repo-app} --use-audit-state --save-audit-state --cbom {scratch}/cboms/repo-app.cbom.json --sarif {scratch}/repo-app.sarif --fail-on-error`. Exit code is `1` because of active PQC error findings, CycloneDX 1.7 CBOM and SARIF 2.1.0 are written on disk, and `.latis/audit-state.json` is persisted.
- **Re-scan with `--use-audit-state` and verify unchanged clean files are skipped.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "pack=pqc" --assert "audit_skipped>=1" --assert "findings.#>=3" --evidence scan-ledger/scan-audit-skip.json -- scan {repo-app} --use-audit-state --save-audit-state`. Exit code is `0` without `--fail-on-error` and `audit_skipped >= 1` proves unchanged clean `clean.go` was skipped via the ledger.
- **Verify `--pack hardening`, `--pack all`, and `--policy cnsa-2.0` evaluation.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "pack=hardening" --assert "findings.#>=2" --assert "findings~=LATIS-HARD-001" --assert "findings~=LATIS-HARD-002" --evidence scan-ledger/scan-hardening.json -- scan {repo-app} --pack hardening --fail-on-error`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "pack=all" --assert "findings.#>=5" --evidence scan-ledger/scan-all.json -- scan {repo-app} --pack all --fail-on-error`, and `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "policy=cnsa-2.0" --assert "findings.#>=3" --evidence scan-ledger/scan-cnsa20.json -- scan {repo-app} --policy cnsa-2.0 --fail-on-error`. Hardening catches missing rate limiting and permissive ingress, `--pack all` includes both packs, and `--policy cnsa-2.0` reports the strict profile.
- **Inspect audit ledger, confirm one finding via `latis audit set`, and verify read-only persistence.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "total_findings>=3" --assert "needs_validation>=3" --assert "confirmed=0" --evidence scan-ledger/audit-status-before.json -- audit status {repo-app}`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --assert-stdout-contains "saved audit state" --evidence scan-ledger/audit-set.json -- audit set --repo {repo-app} --fingerprint @{scratch}/scan-pqc.json:findings.0.fingerprint --status confirmed --evidence runtime --reason "Confirmed in local fixture run"`, and `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "confirmed=1" --assert "total_findings>=3" --evidence scan-ledger/audit-status-after.json -- audit status {repo-app}`. The second read-only `audit status` call confirms `confirmed == 1` on the persisted ledger.
- **Record a dated waiver in `repo-waiver` and prove `latis scan` mutes that finding.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --assert-stdout-contains "saved feedback" --assert-file "{repo-waiver}/.latis/feedback.json" --evidence scan-ledger/feedback-set.json -- feedback set --repo {repo-waiver} --fingerprint @{scratch}/scan-pqc.json:findings.0.fingerprint --status false_positive --expires 2029-12-31 --reason "Synthetic waiver verification"`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "feedback_muted=1" --assert "findings.#>=2" --evidence scan-ledger/scan-after-waiver.json -- scan {repo-waiver}`. `.latis/feedback.json` is written and the subsequent scan reports `feedback_muted == 1`.

- **Check `supply-chain` on mutable CI inputs.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "findings.#=2" --assert "findings~=LATIS-SC-001" --assert "findings~=LATIS-SC-002" --assert "pack=supply-chain" --evidence supply-chain/supply-chain.json -- scan {scratch}/fixtures/repo-supply --pack supply-chain --fail-on-error`. Expect both unpinned references.
- **Check `all` on mutable CI inputs.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "findings.#=2" --assert "findings~=LATIS-SC-001" --assert "findings~=LATIS-SC-002" --assert "pack=all" --evidence supply-chain/all.json -- scan {scratch}/fixtures/repo-supply --pack all --fail-on-error`. Expect both unpinned references.
- **Check `pqc` on mutable CI inputs.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "findings.#=0" --assert "pack=pqc" --evidence supply-chain/pqc.json -- scan {scratch}/fixtures/repo-supply --pack pqc --fail-on-error`. Expect no violations.
- **Check `hardening` on mutable CI inputs.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "findings.#=0" --assert "pack=hardening" --evidence supply-chain/hardening.json -- scan {scratch}/fixtures/repo-supply --pack hardening --fail-on-error`. Expect no violations.
- **Check `agent-sec` on mutable CI inputs.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "findings.#=0" --assert "pack=agent-sec" --evidence supply-chain/agent-sec.json -- scan {scratch}/fixtures/repo-supply --pack agent-sec --fail-on-error`. Expect no violations.

## Gotchas

- `latis scan` defaults to exit `0` unless `--fail-on-error` is passed; include `--fail-on-error` when asserting error-severity detection via exit code.
- `latis feedback set` mutates `.latis/feedback.json` and suppresses findings in subsequent scans of that repository; this recipe runs waivers in the separate `repo-waiver` fixture so `repo-app` keeps its full baseline finding set for downstream diff, plan, and MCP recipes.
- Manual `latis audit set` entries are caller-supplied bookkeeping assertions rather than replayed wire checks; downstream `latis_audit_status` over MCP explicitly carries that epistemic provenance note.
