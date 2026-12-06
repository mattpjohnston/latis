---
name: pqc-review
description: "Review a pull request diff for post-quantum cryptography downgrades, newly introduced classical crypto, and cross-file runtime incompatibilities using Latis."
---

# Post-Quantum PR Security Review (Latis)

Complement—never replace—the deterministic CI gate.

## Step 1 — Run deterministic posture-delta diffing
```bash
latis diff . --range origin/main..HEAD --fail-on-compat
```
Inspect every `LATIS-GATE-001` (TLS downgrade), `LATIS-GATE-002` (SSH downgrade), `LATIS-GATE-003` (new classical crypto), and `LATIS-COMPAT-001` (cross-file OpenSSL/Go runtime crash risk).

## Step 2 — Check semantic bypasses static rules cannot see
Inspect changed and directly referenced files for:
1. Replaced curve/KEX allowlists where hybrid groups were silently dropped instead of keeping hybrid first + classical fallback second.
2. Numeric TLS versions/groups (`0x0303`, `23`, `29`), computed OIDs, or unchecked env-var overrides that can reintroduce classical crypto at runtime.
3. Cross-file incompatibilities: enabling `X25519MLKEM768` in nginx/Go/Envoy while a paired `Dockerfile` still pins OpenSSL < 3.5 or `go.mod` pins Go < 1.24.
4. Breaking public API signatures or silently clearing Go `CurvePreferences` to `nil` when strict hybrid-only policy applies.

## Step 3 — Reporting discipline
- Report only concrete findings with exact file/line evidence and a minimal fix.
- Do not flag symmetric primitives (`AES-256-GCM`, `SHA-384`, `HMAC-SHA256`), approved `# pqc-exempt:` stopgaps, or test-only vectors unless they leak into production code.
- If a change is a legitimate compatibility stopgap, recommend recording a dated waiver via `latis feedback set <fingerprint> --status technically_correct_but_unimportant --expires YYYY-MM-DD --reason "..."`.
