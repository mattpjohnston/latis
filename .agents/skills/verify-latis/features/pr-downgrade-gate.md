# PR downgrade gate and cross-file runtime compatibility

`latis diff` evaluates committed git objects across a `base..head` range to block cryptographic or hardening downgrades, flag cross-file runtime version mismatches under `--fail-on-compat`, and emit SARIF 2.1.0 and Markdown pull request review comments.

## Sub-features

- `diff-pqc-downgrade` fails with exit `1`, `gate_status == "FAIL"`, and `decision == "FAIL"` when a PR downgrades Go TLS 1.3 ML-KEM back to TLS 1.2 classical X25519, writing SARIF and PR Markdown artifacts.
- `diff-compat-warn-vs-block` reports `gate_status == "PASS"` with `compat_issues` when Go code uses `X25519MLKEM768` against `go 1.22` (`decision == "PASS"` by default, flipping to `decision == "FAIL"` and exit `1` under `--fail-on-compat`).
- `diff-supply-chain` rejects newly mutable CI and container references.
- `diff-clean-pass` exits `0` with `decision == "PASS"` and zero regressions or compatibility issues on a non-crypto docs commit.
- `diff-hardening-downgrade` fails under `--pack hardening` when a PR strips Nginx rate limiting (`limit_req`).
- `diff-agent-tool-regression` fails under `--pack agent-sec` when a PR drops the guards from MCP tool handlers, and passes the same range under `pqc`.

## How to get to it (user POV)

- Run `latis diff <repo> --range <base>..<head> --fail-on-compat --sarif <file> --pr-comment <file>`.
- Add `--pack hardening` or `--pack all` to gate hardening control removals alongside PQC posture.
- Run with `--json=false` for human-readable terminal summaries or default JSON for CI automation.

## Driving it with verify-latis

Preconditions:

- `VERIFY=.agents/skills/verify-latis/scripts/verify-latis` and `RUN_DIR` point to a launched verification run.
- `"$VERIFY" doctor --run-dir "$RUN_DIR"` reports `"ok": true`.

- **Fail on PQC TLS downgrade and verify SARIF and Markdown PR comment output.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "gate_status=FAIL" --assert "decision=FAIL" --assert "regressions.#>=1" --assert "regressions~=LATIS-GATE-001" --assert-file-json "{scratch}/pr-downgrade.sarif::version=2.1.0" --assert-file-contains "{scratch}/pr-downgrade.md::FAIL" --evidence diff-gate/pqc-downgrade.json -- diff {repo-app} --range base/pqc-good..pr/pqc-downgrade --fail-on-compat --sarif {scratch}/pr-downgrade.sarif --pr-comment {scratch}/pr-downgrade.md`. Exit code is `1`, `LATIS-GATE-001` is reported, and both SARIF 2.1.0 and Markdown PR comment files are written.
- **Verify cross-file runtime mismatch warns by default and blocks under `--fail-on-compat`.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "gate_status=PASS" --assert "decision=PASS" --assert "regressions.#=0" --assert "compat_issues.#>=1" --assert "compat_issues~=LATIS-COMPAT-001" --evidence diff-gate/compat-warn.json -- diff {repo-app} --range main..pr/compat-mismatch`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "gate_status=PASS" --assert "decision=FAIL" --assert "compat_issues.#>=1" --assert "blocking_reasons~=compat_issues" --evidence diff-gate/compat-fail.json -- diff {repo-app} --range main..pr/compat-mismatch --fail-on-compat`. Without `--fail-on-compat` the range exits `0` with a compatibility warning; with `--fail-on-compat` `decision` flips to `FAIL` with exit `1`.
- **Confirm clean non-crypto PR passes the gate.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "gate_status=PASS" --assert "decision=PASS" --assert "regressions.#=0" --assert "compat_issues.#=0" --evidence diff-gate/clean-pass.json -- diff {repo-app} --range main..pr/clean --fail-on-compat`. Exit code is `0` with zero regressions and zero compatibility issues.
- **Fail on hardening regression when Nginx rate limiting is stripped.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "pack=hardening" --assert "gate_status=FAIL" --assert "decision=FAIL" --assert "regressions.#>=1" --evidence diff-gate/hardening-downgrade.json -- diff {repo-app} --pack hardening --range base/harden-good..pr/harden-regress`. Exit code is `1` and `decision` is `FAIL` on the removed `limit_req` control.
- **Fail when a PR removes tool-argument guards from MCP handlers.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "pack=agent-sec" --assert "gate_status=FAIL" --assert "regressions.#=4" --assert "regressions~=LATIS-GATE-005" --evidence diff-gate/agent-tools.json -- diff {repo-agent} --pack agent-sec --range main..pr/unsafe-tools`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "regressions.#=0" --evidence diff-gate/agent-tools-pqc.json -- diff {repo-agent} --range main..pr/unsafe-tools`. The agent-sec gate reports four regressions and the default pack passes.

- **Reject removal of the commit and digest pins.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "decision=FAIL" --assert "regressions.#=2" --assert "regressions~=LATIS-GATE-006" --evidence supply-chain/unpin.json -- diff {scratch}/fixtures/repo-supply --pack supply-chain --range HEAD~1..HEAD`. Both changes fail the gate.

## Gotchas

- `latis diff` evaluates committed git objects in the specified `--range`, ignoring uncommitted working-tree edits; commit fixture edits on a branch before testing a diff range.
- `gate_status` stays regression-only (`PASS` on compatibility-only failures) for backwards compatibility; read `decision` and `blocking_reasons` for the effective gate outcome under `--fail-on-compat`.
- Gate 3 benchmark replay (`./scripts/bench` against `mattpjohnston/acme-edge-pqc-bench`) requires a GitHub clone or pre-populated `LATIS_BENCH_DIR` and is **not covered** by this offline fixture recipe.
