---
name: pqc-review
description: "Review a pull request diff for post-quantum cryptography downgrades, new classical cryptography, and cross-file runtime mismatches using Latis."
---

# Post-quantum pull request review

Run this review as a semantic second pass on top of the deterministic CI gate.

## Step 1. Run deterministic posture-delta diffing

```bash
latis diff . --range origin/main..HEAD --fail-on-compat
```

Inspect every `LATIS-GATE-001` (TLS downgrade), `LATIS-GATE-002` (SSH downgrade), `LATIS-GATE-003` (new classical crypto), and `LATIS-COMPAT-001` (cross-file runtime mismatch).

## Step 2. Check indirect bypasses

Inspect changed and directly called files for:

1. Replaced curve or KEX allowlists that drop hybrid groups instead of appending classical fallbacks after hybrid groups.
2. Numeric TLS versions or group IDs (`0x0303`, `23`, `29`), computed OIDs, or unvalidated environment overrides that reintroduce classical crypto.
3. Cross-file mismatches where proxy or application configs enable `X25519MLKEM768` while paired Dockerfiles pin OpenSSL below 3.5 or `go.mod` pins Go below 1.24.
4. Breaking changes to exported signatures or clearing Go `CurvePreferences` to `nil` when strict hybrid-only policy applies.

## Step 3. Report concisely

- Report only concrete findings with exact file path, line number, and a minimal fix.
- Do not flag symmetric algorithms (`AES-256-GCM`, `SHA-384`, `HMAC-SHA256`), annotated `# pqc-exempt:` stopgaps, or test-only vectors unless they enter production paths.
- For legitimate compatibility stopgaps, recommend recording a dated waiver with `latis feedback set`.
