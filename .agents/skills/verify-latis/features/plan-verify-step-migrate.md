# Remediation planning, step verification, and dry-run migration

`latis plan` builds a dependency-ordered remediation wave stack, `latis verify-step` independently verifies committed `base..head` branches against immutable git objects without running repository commands (`--no-exec`), and `latis migrate --dry-run` emits factual-tier step briefs and NDJSON events without mutating the repository.

## Sub-features

- `plan-pqc-and-hardening` builds dependency-ordered Wave 1 and Wave 2 remediation steps in JSON and Markdown for both `--pack pqc` and `--pack hardening`.
- `plan-next-claimable` filters ready steps with `latis plan --next`, honoring `--completed`, `--state-dir` active unexpired leases, and `--include-live`.
- `verify-step-pass-and-review` proves `latis verify-step --no-exec` returns `verdict == "passed"` (exit `0`) when all required checks are deterministic (`w1-harden-access`) and fails closed to `verdict == "review_required"` (exit `1`, `reason_code == "exec_disabled"`) when a step requires a working-directory command (`go build ./...` on `w1-runtime-floors`).
- `verify-step-fail-closed` rejects out-of-scope file modifications (`scope_violation`) and inline `latis-exempt:` masking attempts (`masking_exemption`) with exit `1` and `verdict == "failed"`.
- `migrate-dry-run-clean` generates factual-tier migration briefs and an NDJSON event stream while proving git status and git refs remain completely untouched.

## How to get to it (user POV)

- Run `latis plan <repo> --base main --markdown <file>` (and `--pack hardening`).
- Run `latis plan <repo> --next [--completed <csv>] [--state-dir <dir>] [--include-live]`.
- Run `latis verify-step <repo> --plan <plan.json> --step <step-id> --base <base> --head <head> --no-exec`.
- Run `latis migrate <repo> --base main --dry-run --events ndjson --events-file <file>`.

## Driving it with verify-latis

Preconditions:

- `VERIFY=.agents/skills/verify-latis/scripts/verify-latis` and `RUN_DIR` point to a launched verification run.
- `"$VERIFY" doctor --run-dir "$RUN_DIR"` reports `"ok": true`.

- **Build PQC and hardening remediation plans and verify Markdown output.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "pack=pqc" --assert "total_steps>=2" --assert "steps~=w1-runtime-floors" --assert "steps~=w2-tls-go" --assert-file-contains "{scratch}/plan-pqc.md::pqc/w1-runtime-floors" --save-stdout "{scratch}/plan-pqc.json" --evidence plan-verify/plan-pqc.json -- plan {repo-app} --base main --markdown {scratch}/plan-pqc.md`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "pack=hardening" --assert "total_steps>=2" --assert "steps~=w1-harden-access" --assert "steps~=w2-harden-edge" --assert-file-contains "{scratch}/plan-hardening.md::harden/w1-access-controls" --save-stdout "{scratch}/plan-hardening.json" --evidence plan-verify/plan-hardening.json -- plan {repo-app} --pack hardening --base main --markdown {scratch}/plan-hardening.md`. Both plans emit Wave 1 and Wave 2 steps and write their Markdown checklists.
- **Query dependency-ready claimable steps with `latis plan --next`.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "total_steps>=1" --assert "steps~=w1-runtime-floors" --evidence plan-verify/plan-next-initial.json -- plan {repo-app} --base main --next`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "total_steps>=1" --assert "steps~=w2-tls-go" --evidence plan-verify/plan-next-after-w1.json -- plan {repo-app} --base main --next --completed w1-runtime-floors`. Wave 1 is claimable initially, and completing `w1-runtime-floors` unblocks `w2-tls-go`.
- **Verify passive `passed` and fail-closed `review_required` verdicts under `latis verify-step --no-exec`.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "schema_version=latis-verify-step/v1" --assert "verdict=passed" --assert "execution_mode=passive" --assert "step_id=w1-harden-access" --evidence plan-verify/verify-step-pass.json -- verify-step {repo-app} --plan {scratch}/plan-hardening.json --step w1-harden-access --base main --head step/harden-w1-pass --no-exec`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "schema_version=latis-verify-step/v1" --assert "verdict=review_required" --assert "execution_mode=passive" --assert "step_id=w1-runtime-floors" --assert "checks~=exec_disabled" --evidence plan-verify/verify-step-review-required.json -- verify-step {repo-app} --plan {scratch}/plan-pqc.json --step w1-runtime-floors --base main --head step/w1-pass --no-exec`. Restricting `infra/sg.tf` passes passively (`exit 0`, `verdict=passed`), while `w1-runtime-floors` passes all deterministic git-tree checks and fails closed to `review_required` (`exit 1`, `exec_disabled`) because `go build ./...` is skipped under `--no-exec`.
- **Confirm out-of-scope edits fail closed with `scope_violation`.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "verdict=failed" --assert "checks~=scope_violation" --evidence plan-verify/verify-step-scope-fail.json -- verify-step {repo-app} --plan {scratch}/plan-pqc.json --step w1-runtime-floors --base main --head step/w1-out-of-scope --no-exec`. Adding `unrelated.txt` outside `go.mod` fails with exit `1` and `scope_violation`.
- **Confirm inline exemption masking fails closed with `masking_exemption`.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "verdict=failed" --assert "checks~=masking_exemption" --evidence plan-verify/verify-step-masking-fail.json -- verify-step {repo-app} --plan {scratch}/plan-pqc.json --step w2-tls-go --base main --head step/w2-masking --no-exec`. Adding `// latis-exempt:` instead of upgrading TLS fails with exit `1` and `masking_exemption`.
- **Preview migration briefs with `--dry-run` and prove zero git side effects.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "dry_run=true" --assert "steps.#>=2" --assert "steps.0.prompt_preview~=w1-runtime-floors" --assert-file-contains "{scratch}/migrate-events.ndjson::run_completed" --assert-git-clean "{repo-app}" --evidence plan-verify/migrate-dry-run.json -- migrate {repo-app} --base main --dry-run --events ndjson --events-file {scratch}/migrate-events.ndjson`. Exit code is `0`, step briefs and NDJSON events are emitted, and `repo-app` git status and branch refs remain unchanged.

## Gotchas

- Non-dry-run `latis migrate` execution (invoking live external coding-agent CLIs, BYOK OpenAI/Anthropic HTTP APIs, `--challenger` reviews, or `--open-prs` via `gh pr create`) requires external model credentials or GitHub remotes and is **not covered** here.
- `latis verify-step` without `--no-exec` runs repository build/test commands on disk; this fixture recipe exercises `--no-exec` immutable git-object verification so verification never executes arbitrary fixture shell commands.
- `latis init` adapter file generation is not separately scripted here because `evals/` and `internal/adapters/` cover templates while this map focuses on the five primary operational flows.
