---
name: pqc-remediate
description: "Implement one bounded post-quantum upgrade wave step from Latis plan output, verify every edit against deterministic checks, and stop on plateau."
---

# Post-quantum remediation workflow

Work inside one wave step from Latis output, verify every edit against deterministic checks, and stop on plateau instead of retrying blindly or masking failures.

## Rules

1. Start from deterministic facts before reading code. Generate or read the wave plan with `latis plan . --base main --json=false` (or the brief from `latis migrate --dry-run`). Follow the Wave 1, Wave 2, and Wave 3 stacked branches (`pqc/w1-*`, `pqc/w2-*`, `pqc/w3-*`) and `depends_on` edges. Never apply Wave 2 or Wave 3 edits directly onto a base branch that still fails Wave 1 runtime compatibility checks.
2. Compare failing targets against passing control cases in the same repository when available, and stay scoped to the step's target files and directly paired manifests.
3. Preserve exported API signatures unless every caller updates in the same pull request and the change is documented.
4. Do not hand-roll cryptography, and never add masking exemptions (`pqc-exempt`, `latis-exempt`, or silent `.latis/feedback.json` waivers) to hide an unresolved finding or failing gate.
5. Verify every edit adversarially before claiming success or opening a pull request. Never trust an agent self-report:
   - Run the repository build and test suite and every command in the step's `verify_cmds`.
   - Save the JSON plan before editing with `latis plan . --base "${BASE:?set BASE}" > "${PLAN:?set PLAN}"`, keeping it outside the checkout. After committing, run `latis verify-step . --plan "${PLAN:?set PLAN}" --step "${STEP:?set STEP}" --base "${BASE:?set BASE}" --head HEAD`. Only a `passed` verdict completes the step; `review_required` needs a human.
   - On Latis 0.3.0-rc.3+, add `--receipt "${RECEIPT:?set RECEIPT}"` to `latis verify-step` and have the reviewer run `latis receipt verify "${RECEIPT:?set RECEIPT}"` with `--repo .`, `--replay`, and `--require-verified` (add `--allow-exec` in an authorized environment when the step runs build or test checks). A receipt that was not replayed is a claim, not proof.
   - Run `latis diff . --range "${BASE:?set BASE}..HEAD" --fail-on-compat` and confirm exit code 0 with zero regressions and zero cross-file compatibility issues.
   - Run `latis verify` (native loopback TLS 1.3 handshake or rootless `sshd -T` for SSH changes) or `latis probe` for live endpoints.
   - Re-run `latis scan` to confirm the step's target findings are resolved.
6. Enforce plateau stop. If a retry repeats the same verification failure or exhausts the retry budget without resolving new constraints, stop immediately, preserve the full failure trace, never mark the step green, and escalate for human review.
7. Never claim CI passed when no CI workflow ran or exists. Report exact commands, exit codes, and observed outputs.
