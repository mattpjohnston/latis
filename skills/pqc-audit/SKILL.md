---
name: pqc-audit
description: "Audit a repository for post-quantum cryptography readiness using Latis deterministic CBOM/SARIF plus semantic indirection tracing, then output a dependency-stacked migration plan."
---

# Post-Quantum Readiness Audit (Latis)

Follow this exact sequence. Do **not** rely on text search alone and do **not** hand-roll cryptography.

## Step 1 — Run the deterministic baseline first
Run:
```bash
latis scan . --cbom latis-cbom.json --sarif latis-scan.sarif
```
Read the structured findings, cross-file runtime compatibility warnings (`LATIS-COMPAT-001`), and CBOM assets before opening individual files.

## Step 2 — Audit the semantic & indirection tail
Static rules cover explicit configs, certificates, manifests, and IaC, but **you** must inspect code paths static scanners miss:
1. Numeric protocol/group constants (`0x0303` = TLS 1.2, IANA group `23` = P-256, `29` = X25519, `4588` = `X25519MLKEM768`).
2. Dynamic or env-driven TLS/SSH/signing profiles (e.g. `os.Getenv("TLS_POLICY_JSON")`, computed OIDs, bitshifted key sizes like `1 << 11`).
3. Cross-file wrappers delegating to legacy signers or custom crypto factories.
4. External ecosystem constraints (public WebPKI leaf certs prior to MTC GA, external OIDC/JWKS providers, FIDO2/WebAuthn P-256, unreleased library support such as PyJWT ML-DSA). Classify these as `mitigate-external` (NSA Action 6) with RSA-3072 / P-384 stopgaps rather than breaking production.

## Step 3 — Verify runtime floors before proposing config edits
Never propose enabling `X25519MLKEM768`, `SecP384r1MLKEM1024`, `mlkem768x25519-sha256`, or `ML-DSA` before confirming the paired runtime meets the verified floor:
- OpenSSL >= 3.5 | Go >= 1.24 (1.26 for P-384 hybrid) | OpenSSH >= 9.9 (10.6 for composite ML-DSA host keys) | Node >= 24.7 + `jose >= 6.1.0` | `rustls >= 0.23.27` (`aws-lc-rs`, not `ring`) | JDK >= 24 / BouncyCastle >= 1.79 | AWS ALB `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.

## Step 4 — Output a dependency-ordered migration plan and pause for approval
Group work into strict waves so no PR breaks compilation or startup on `main`:
- **Wave 1 (Toolchain & Runtime Pins):** Dockerfiles, `go.mod`, `package.json`, `Cargo.toml`, lockfiles.
- **Wave 2 (Key Exchange — HNDL First):** TLS 1.3 hybrid KEX (`X25519MLKEM768`) and SSH (`mlkem768x25519-sha256`). Keep classical fallbacks on external partner edges until telemetry confirms zero classical traffic and MTU/middlebox safety.
- **Wave 3 (Authentication & PKI):** Private CA root/intermediate/leaf ML-DSA certs, app token signers (RSA-3072/P-384 stopgap where ML-DSA libraries lag), SSH host & user keys.
- **Wave 4 (Blocked / External Mitigations):** Documented `.latis/feedback.json` dated waivers for external peers.

Stop after presenting the plan and ask the user whether to start opening scoped, verified PRs.
