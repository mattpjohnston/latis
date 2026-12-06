---
name: pqc-audit
description: "Audit a repository for post-quantum cryptography readiness using Latis CBOM and SARIF output plus semantic indirection tracing, then produce a dependency-ordered migration plan."
---

# Post-quantum readiness audit

Follow these four steps in order. Do not rely on text search alone, and do not hand-roll cryptography.

## Step 1. Run the deterministic baseline

Run Latis first and read its findings, cross-file compatibility errors (`LATIS-COMPAT-001`), and CBOM assets before opening source files.

```bash
latis scan . --cbom latis-cbom.json --sarif latis-scan.sarif
```

## Step 2. Trace indirect cryptography

Inspect code paths that static rules miss:

1. Numeric TLS version or group constants (`0x0303` for TLS 1.2, IANA group `23` for P-256, `29` for X25519, `4588` for `X25519MLKEM768`).
2. Environment-driven policies (`os.Getenv`), dynamically constructed OIDs, and computed key lengths (`1 << 11`).
3. Cross-file wrappers calling legacy signers or custom TLS factories.
4. External ecosystem limits such as public WebPKI leaf certificates before Merkle Tree Certificates ship, external OIDC providers, FIDO2 P-256 authenticators, and unreleased library ML-DSA support. Classify these as `mitigate-external` (NSA Action 6) with RSA-3072 or P-384 stopgaps instead of breaking production.

## Step 3. Check runtime version floors

Confirm paired runtimes meet minimum versions before proposing post-quantum config edits:

- OpenSSL 3.5 or newer
- Go 1.24 or newer (1.26 for P-384 hybrid)
- OpenSSH 9.9 or newer (10.6 for composite ML-DSA host keys)
- Node 24.7 or newer with `jose` 6.1.0 or newer
- `rustls` 0.23.27 or newer with `aws-lc-rs`, not `ring`
- JDK 24 or newer, or BouncyCastle 1.79 or newer
- AWS ALB `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`

## Step 4. Output a wave-ordered plan and pause

Order the plan into four waves so no pull request breaks compilation or startup on `main`:

1. Wave 1 (Toolchain and runtime pins). Dockerfiles, `go.mod`, `package.json`, `Cargo.toml`, and lockfiles.
2. Wave 2 (Key exchange first). TLS 1.3 hybrid `X25519MLKEM768` and OpenSSH `mlkem768x25519-sha256`. Keep classical fallbacks on external partner edges until traffic telemetry confirms compatibility and middlebox safety.
3. Wave 3 (Authentication and PKI). Private CA roots, intermediates, ML-DSA leaf certificates, application token signers (RSA-3072 or P-384 stopgaps where libraries lag), and SSH host and user keys.
4. Wave 4 (External mitigations). Dated waivers in `.latis/feedback.json` for blocked peers.

Stop after presenting the plan and ask the user whether to start opening scoped pull requests.
