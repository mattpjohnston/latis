---
name: pqc-review
description: "Review a pull request diff for post-quantum cryptography downgrades, new classical cryptography, masking exemptions, and cross-file runtime mismatches using deterministic Latis output first."
---

# Post-quantum pull request review

Source code is an unreliable narrator. Run the deterministic Latis posture-delta gate before inspecting diff hunks, compare changed files against passing control cases, and reject unverified claims or masking exemptions.

## Step 1. Run deterministic factual-tier checks first

```bash
latis diff . --range origin/main..HEAD --fail-on-compat
```

When the pull request modifies TLS code or OpenSSH configuration, run deterministic runtime verification as well:

```bash
latis verify --loopback
latis verify --sshd-config <changed-sshd-config>
```

Inspect every reported downgrade, new classical crypto finding, and cross-file runtime compatibility mismatch before reading prose or commit descriptions. Discard any PR claim that contradicts deterministic gate output.

## Step 2. Compare changed paths against control cases and check bypasses

Compare modified configurations against passing PQC-ready control cases in the repository and inspect changed or directly called files for:

1. Curve or KEX allowlists that drop hybrid post-quantum groups instead of preserving hybrid preference.
2. Indirect bypasses such as numeric TLS versions or group IDs, computed OIDs, or unvalidated environment overrides that reintroduce classical cryptography.
3. Cross-file runtime mismatches where PQC configuration is enabled on top of an un-upgraded runtime or container manifest.
4. Masking exemptions added to silence a failing gate (unjustified inline exemption comments or unapproved `.latis/feedback.json` edits) instead of fixing the underlying defect.
5. Breaking changes to exported API signatures or removing explicit hybrid group preferences where strict policy applies.

## Step 3. Report concisely and escalate cleanly

- Report only concrete, evidence-backed findings with exact file path, line number, observed gate output, and a minimal fix.
- Do not flag approved symmetric algorithms, pre-existing dated waivers, or isolated test vectors that never enter production paths.
- If repeated review cycles hit the same unresolved gate failure without new evidence, stop iterating, preserve the factual trace, and escalate for human decision.
