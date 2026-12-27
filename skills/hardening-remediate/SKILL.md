---
name: hardening-remediate
description: "Implement one bounded Modern Security Model hardening wave step from Latis plan output, verify every edit adversarially, and stop on plateau."
---

# Modern security hardening remediation workflow

Work inside one wave step from Latis hardening plan output, replace weak or missing controls with explicit least-privilege enforcement, verify every edit adversarially, and stop on plateau instead of masking or deleting infrastructure.

## Rules

1. Start from deterministic facts before editing code. Generate or read the wave plan with `latis plan . --pack hardening --base main --json=false` (or preview briefs with `latis migrate . --pack hardening --dry-run`). Follow the stacked waves and `depends_on` edges: Wave 1 (`harden/w1-access-controls`), Wave 2 (`harden/w2-edge-waf-ratelimit` and `harden/w2-api-schema`), and Wave 3 live exposure drift verification.
2. Compare failing targets against passing hardened control cases in the same repository when available, and stay scoped to the step's target files.
3. Never fix a finding by deleting the resource, listener, server block, endpoint, or request schema, moving a public listener to loopback, or adding masking exemptions (`latis-exempt`, `pqc-exempt`, or silent `.latis/feedback.json` waivers).
4. Replace weak controls with explicit positive enforcement matching repository conventions:
   - Restrict permissive ingress CIDRs to least-privilege networks, scope wildcard IAM statements to concrete actions and resources, and require strict mTLS or identity authentication on administrative and service paths.
   - Attach WAF web ACLs or explicit request rate-limiting rules to internet-facing proxies, gateways, and load balancers.
   - Enforce HTTPS server URLs, explicit API authentication schemes, and strict request body schemas without weakening or dropping endpoint contracts.
5. Verify every edit adversarially before claiming success or opening a pull request. Never trust an agent self-report:
   - Run every command in the step's `verify_cmds` and any relevant repository validation suite.
   - Save the JSON plan before editing with `latis plan . --pack hardening --base "${BASE:?set BASE}" > "${PLAN:?set PLAN}"`, keeping it outside the checkout. After committing, run `latis verify-step . --pack hardening --plan "${PLAN:?set PLAN}" --step "${STEP:?set STEP}" --base "${BASE:?set BASE}" --head HEAD`. Only a `passed` verdict completes the step; `review_required` needs a human.
   - On Latis 0.3.0-rc.3+, add `--receipt "${RECEIPT:?set RECEIPT}"` to `latis verify-step` and have the reviewer run `latis receipt verify "${RECEIPT:?set RECEIPT}"` with `--repo .`, `--replay`, and `--require-verified` (add `--allow-exec` in an authorized environment when the step runs build or test checks). A receipt that was not replayed is a claim, not proof.
   - Run `latis diff . --range "${BASE:?set BASE}..HEAD" --pack hardening` and confirm exit code 0 with zero hardening regressions.
   - Run `latis scan . --pack hardening --fail-on-error` to confirm all target findings are resolved with positive controls preserved.
   - For Wave 3 live exposure drift steps, run `latis probe --discover . --pack hardening --fail-on-error` against deployed endpoints.
6. Enforce plateau stop. If a retry repeats the same verification failure or exhausts the retry budget without resolving new constraints, stop immediately, preserve the full failure trace, never mark the step green, and escalate for human review.
7. Never claim CI passed when no CI workflow ran or exists. Report exact commands, exit codes, and observed outputs.
