---
name: pqc-review
description: "Review a pull request diff for post-quantum cryptography downgrades, new classical cryptography, masking exemptions, audit-state ledger tampering, and cross-file runtime mismatches starting from Latis diff output."
---

# Post-quantum pull request review

Run the Latis posture-delta gate before reading diff hunks, distinguish confirmed wire/runtime evidence from static findings that need validation, compare changed files against passing control cases, and reject unverified claims or masking exemptions.

## Step 1. Run deterministic checks first

```bash
latis diff . --range origin/main..HEAD --fail-on-compat
```

When the pull request modifies TLS code or OpenSSH configuration, run runtime verification as well:

```bash
latis verify --loopback
latis verify --sshd-config "${SSHD_CONFIG:?set SSHD_CONFIG}"
```

Inspect every reported downgrade, new classical crypto finding, and cross-file runtime compatibility mismatch before reading PR descriptions or commit messages. Discard any PR claim that contradicts gate output.

Weigh finding provenance explicitly using `latis scan . --use-audit-state` and `latis audit status .` alongside `latis diff` and `latis verify` (`latis diff` checks posture deltas and `latis verify` validates wire/SSH runtime without writing `.latis/audit-state.json`):

- Treat `confirmed` findings backed by automated `wire` (`latis probe --save-audit-state .`) probes or verified receipts as authoritative runtime evidence.
- Treat manual `latis audit set` entries (even when `--evidence runtime` is specified) as caller-supplied bookkeeping assertions (`manual_assertion: true`), not verified runtime evidence; corroborate them against `latis verify`, receipts, or the diff before trusting confirmations or rejections.
- Treat `needs_validation` findings backed by `static` analysis as candidates to verify against call paths, runtime configs, or `latis verify` before waiving or escalating.

## Step 2. Compare changed paths against control cases and check bypasses

Compare modified configurations against passing PQC-ready control cases in the repository and inspect changed or directly called files for:

1. Curve or KEX allowlists that drop hybrid post-quantum groups instead of preserving hybrid preference.
2. Indirect bypasses such as numeric TLS versions or group IDs, computed OIDs, or unvalidated environment overrides that reintroduce classical cryptography.
3. Cross-file runtime mismatches where PQC configuration is enabled on top of an un-upgraded runtime or container manifest.
4. Masking exemptions or ledger tampering added to hide a defect: unjustified inline exemption comments, unapproved `.latis/feedback.json` waivers, or unapproved `.latis/audit-state.json` edits (such as flipping an active finding to `rejected`, fabricating `confirmed` or `clean` file records, or altering recorded hashes). Only `.latis/feedback.json` mutes findings; `.latis/audit-state.json` tracks coverage and verification evidence transparently.
5. Breaking changes to exported API signatures or removing explicit hybrid group preferences where strict policy applies.

## Step 3. Report concisely and escalate on plateau

- Report only concrete, evidence-backed findings with exact file path, line number, evidence provenance (`confirmed` wire/runtime vs `needs_validation` static), observed gate output, and a minimal fix.
- Do not flag approved symmetric algorithms, pre-existing dated waivers, or isolated test vectors that never enter production paths.
- If repeated review cycles hit the same unresolved gate failure without new evidence, stop iterating, preserve the failure trace, and escalate for human decision.
