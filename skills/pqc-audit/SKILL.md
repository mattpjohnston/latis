---
name: pqc-audit
description: "Audit a repository and live endpoints for post-quantum cryptography readiness starting from deterministic Latis factual-tier output, control-case comparisons, and a dependency-ordered migration plan."
---

# Post-quantum readiness audit

Source code is an unreliable narrator. Run deterministic Latis checks before reading source files, compare failing targets against passing control cases, and stop if evidence plateaus.

## Step 1. Run the deterministic factual tier first

Collect hard observed facts before opening repository files:

```bash
latis scan . --cbom latis-cbom.json --sarif latis-scan.sarif
latis plan . --base main --json=false
```

When live endpoints or SSH configs are in scope, run deterministic wire and effective-config checks first:

```bash
latis verify --loopback
latis verify --sshd-config <path>
latis probe <targets...> --cbom live-cbom.json --sarif live.sarif
```

Read the active findings, cross-file runtime compatibility constraints, CBOM assets, and emitted wave plan before inspecting code.

## Step 2. Compare failing targets against control cases

Use PQC-ready assets already inventoried in the repository or live probes as passing control cases alongside failing targets. Trace only the indirect cryptography that static scanning cannot resolve directly:

1. Numeric TLS version or group constants, environment-driven policy overrides, dynamically constructed OIDs, and computed key lengths.
2. Cross-file wrappers calling legacy signers or custom TLS factories.
3. External ecosystem limits such as public WebPKI leaf certificates before Merkle Tree Certificates ship, external OIDC providers, FIDO2 authenticators, and upstream libraries without ML-DSA support. Record verified external mitigations as dated waivers in `.latis/feedback.json` rather than masking broken internal code.

Discard any hypothesis that contradicts observed scanner, AST, ASN.1, `sshd -T`, or live wire output.

## Step 3. Verify runtime compatibility before proposing edits

Check `latis scan` and `latis plan` cross-file runtime constraints before proposing post-quantum configuration edits. Never schedule TLS, proxy, Go, or certificate upgrades ahead of the Wave 1 runtime and container floor step they depend on.

## Step 4. Finalise the wave plan and pause

Start from `latis plan` output (Wave 1 runtime floors, Wave 2 key exchange and IaC, Wave 3 certificates and asymmetric application code), attach only evidence-backed semantic findings from Step 2, and stop for human confirmation before running `latis migrate` or opening pull requests. If an audit check repeats an unresolved failure without new evidence, stop and escalate the factual trace.
