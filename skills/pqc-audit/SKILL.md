---
name: pqc-audit
description: "Audit a repository and live endpoints for post-quantum cryptography readiness using Latis scan, audit-state coverage ledger, verify, probe, and plan output, control-case comparisons, and a dependency-ordered migration plan."
---

# Post-quantum readiness audit

Run Latis deterministic checks before reading source files, persist file coverage and finding verification states in `.latis/audit-state.json`, compare failing targets against passing control cases, and stop if evidence plateaus.

## Step 1. Run deterministic checks and refresh the coverage ledger

Collect observed facts before opening repository files:

```bash
latis scan . --use-audit-state --save-audit-state --cbom latis-cbom.json --sarif latis-scan.sarif
latis audit status .
latis plan . --base main --json=false
```

`--use-audit-state` skips unchanged clean non-asset files recorded under the same content SHA-256 and policy profile in `.latis/audit-state.json` without dropping CBOM assets or cross-file checks. `--save-audit-state` records per-file coverage and updates finding states without downgrading higher-trust wire, runtime, challenger, or human records.

When live endpoints or SSH configs are in scope, run wire and effective-config checks first:

```bash
latis verify --loopback
latis verify --sshd-config "${SSHD_CONFIG:?set SSHD_CONFIG}"
latis probe "${TARGET:?set TARGET}" --save-audit-state . --cbom live-cbom.json --sarif live.sarif
```

Read the active findings, cross-file runtime compatibility constraints, CBOM assets, audit-state summary, and wave plan before inspecting code.

## Step 2. Verify findings and maintain `.latis/audit-state.json` alongside `.latis/feedback.json`

Use PQC-ready assets already inventoried in the repository or live probes as passing control cases alongside failing targets. Track verification status explicitly in `.latis/audit-state.json` using three states:

- `confirmed`: proved by live wire output (`wire`, set automatically by `latis probe --save-audit-state .` for reachable targets; unreachable probe errors record `needs_validation`), runtime checks (`runtime`), challenger verification (`challenger`), or human review (`human`).
- `needs_validation`: default state for static repository findings (`static`) that still need runtime, wire, or code-path confirmation.
- `rejected`: static finding disproved by evidence (for example, unreachable dead code). `rejected` surfaces transparently in scan output and never silently mutes a finding.

Record corroborated status updates with `latis audit set`:

```bash
latis audit set --fingerprint "${FINGERPRINT:?set FINGERPRINT}" --status confirmed --evidence runtime --reason "${REASON:?set REASON to the observed evidence}"
latis audit set --fingerprint "${FINGERPRINT:?set FINGERPRINT}" --status rejected --evidence challenger --reason "${REASON:?set REASON to the disproof}"
```

Trace only the indirect cryptography that static scanning cannot resolve directly:

1. Numeric TLS version or group constants, environment-driven policy overrides, dynamically constructed OIDs, and computed key lengths.
2. Cross-file wrappers calling legacy signers or custom TLS factories.
3. External ecosystem limits such as public WebPKI leaf certificates before Merkle Tree Certificates ship, external OIDC providers, FIDO2 authenticators, and upstream libraries without ML-DSA support. Pair `.latis/audit-state.json` with dated waivers in `.latis/feedback.json` (`latis feedback set`) only for verified false positives or accepted external limits, never to mask broken internal code.

Discard any hypothesis that contradicts observed scanner, AST, ASN.1, `sshd -T`, or live wire output.

## Step 3. Verify runtime compatibility before proposing edits

Check `latis scan` and `latis plan` cross-file runtime constraints before proposing post-quantum configuration edits. Never schedule TLS, proxy, Go, or certificate upgrades ahead of the Wave 1 runtime and container floor step they depend on.

## Step 4. Finalize the wave plan and pause

Start from `latis plan` output (Wave 1 runtime floors, Wave 2 key exchange and IaC, Wave 3 certificates and asymmetric application code), attach only evidence-backed semantic findings from Step 2 with their `confirmed` or `needs_validation` provenance, and stop for human confirmation before running `latis migrate` or opening pull requests. If an audit check repeats an unresolved failure without new evidence, stop and escalate the factual trace.
