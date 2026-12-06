# Latis

**Deterministic post-quantum cryptography (PQC) inventory, PR downgrade gating, live wire verification, and portable multi-agent skills.**

Latis splits PQC migration into two strict layers:
1. **Deterministic Go binary (zero external dependencies, <50 ms):** Inventories TLS, OpenSSH, X.509/ML-DSA certificates, container/runtime version floors, application crypto (Go, Python, Node/TS, Java, Rust), and AWS Terraform IaC into **CycloneDX 1.7 CBOM** + **SARIF 2.1.0**, blocks PR crypto downgrades and cross-file runtime crashes (e.g., enabling `X25519MLKEM768` on OpenSSL 3.0), and verifies real negotiated handshakes natively via Go `crypto/tls`.
2. **Portable `agentskills.io` skills + thin peer adapters:** Plugs into **OpenAI Codex / ChatGPT Work**, **Claude Code / Cowork**, **Antigravity (AGY)**, **GitHub Copilot**, **OpenCode**, **Pi**, **Grok Build**, and **Open Agent Platform (`oap`)** to trace semantic indirection and synthesize dependency-stacked migration PRs.

## Quickstart

```bash
go build -o latis ./cmd/latis

# 1. Full-repository PQC inventory & CBOM + SARIF
latis scan . --cbom latis-cbom.json --sarif latis-scan.sarif

# 2. PR posture-delta downgrade gate (with cross-file runtime compat checks)
latis diff . --range origin/main..HEAD --sarif latis-pr.sarif --pr-comment latis-pr.md --fail-on-compat

# 3. Live native Go TLS 1.3 X25519MLKEM768 verification + offline sshd -T
latis verify --loopback
latis verify --tls api.example.com:443
latis verify --sshd-config ssh/sshd_config.pqc

# 4. Install thin adapters for your agent harness & CI
latis init . --target all
# Or target specifically: agentskills | codex | claude | agy | copilot | github-actions | gitlab | grok-build

# 5. Record dated triage feedback / waivers in .latis/feedback.json
latis feedback set --fingerprint latis-xxxxxxxx --status false_positive --expires 2027-06-30 --reason "External OIDC IdP requires ES256"
```

## Policy Profiles

- **`nsa-hybrid-2026` (default):** Aligned with NSA PP-26-4956 (Dec 2026) and IETF RFC 9954/10024/10042 — prioritizes TLS 1.3 `X25519MLKEM768` and OpenSSH `mlkem768x25519-sha256`, permits explicit RSA-3072 / NIST P-384 stopgaps, and respects test-vector & dated waivers.
- **`cnsa-2.0` (`--policy cnsa-2.0`):** Strict NSA CNSA 2.0 posture (ML-KEM-1024, ML-DSA-87, flags classical fallbacks and `sntrup761x25519-sha512`).

## License

Apache-2.0.
