# Latis

Latis is a deterministic post-quantum cryptography scanner, pull request downgrade gate, live wire verifier, and portable skill pack.

Latis separates post-quantum migration into two layers.

1. The Go binary uses the Go standard library with zero third-party Go dependencies. It scans Go `crypto/tls` ASTs (including numeric TLS versions and IANA curve IDs), TLS configs, OpenSSH configs, X.509 and ML-DSA certificates, container and runtime version floors, Python, Node, Java, Rust, Terraform, CloudFormation, and Kubernetes or Helm manifests. It emits CycloneDX 1.7 CBOM and SARIF 2.1.0, blocks pull request downgrades and cross-file runtime mismatches, probes live TLS and RFC 4253 SSH endpoints into the same CBOM and SARIF schema, rolls up source and live CBOMs for DuckDB, and verifies TLS 1.3 handshakes natively with Go `crypto/tls`.
2. The embedded `agentskills.io` skills and generated adapters plug into OpenAI Codex, Claude Code and Cowork, Antigravity, GitHub Copilot, OpenCode, Pi, and Grok Build to trace indirect crypto references and open dependency-ordered migration pull requests.

## Quickstart

Build from source or download a checksum-verified release archive from GitHub Releases.

```bash
go build -o latis ./cmd/latis

# Scan a repository and write CycloneDX 1.7 CBOM and SARIF 2.1.0
latis scan . --cbom latis-cbom.json --sarif latis-scan.sarif

# Gate a pull request range for downgrades and cross-file runtime mismatches
latis diff . --range origin/main..HEAD --sarif latis-pr.sarif --pr-comment latis-pr.md --fail-on-compat

# Run native Go TLS 1.3 X25519MLKEM768 wire checks and rootless sshd -T
latis verify --loopback
latis verify --tls api.example.com:443
latis verify --sshd-config ssh/sshd_config.pqc

# Probe live TLS and SSH endpoints into CycloneDX 1.7 CBOM and SARIF 2.1.0
latis probe tls://api.example.com:443 ssh://bastion.example.com:22 --cbom live-cbom.json --sarif live.sarif

# Build a dependency-ordered stacked-PR and infra remediation plan
latis plan . --base main --markdown remediation-plan.md --json=false

# Preview or execute bounded, adversarially verified remediation waves
latis migrate . --dry-run --json=false
latis migrate . --wave 1 --max-retries 2 --open-prs --install-gate

# Aggregate repo and live-endpoint CBOMs into an estate summary, NDJSON, and DuckDB SQL
latis rollup --dir cboms/ --ndjson estate-assets.ndjson --sql estate-rollup.sql

# Generate thin CI and coding-agent adapters
latis init . --target all

# Record a dated triage decision or waiver in .latis/feedback.json
latis feedback set --fingerprint latis-xxxxxxxx --status false_positive --expires 2027-06-30 --reason "External OIDC IdP requires ES256"
```

## Policy profiles

- `nsa-hybrid-2026` (default). Matches NSA PP-26-4956 (December 2026) and IETF RFC 9954, RFC 10024, and RFC 10042. Requires TLS 1.3 `X25519MLKEM768` and OpenSSH `mlkem768x25519-sha256`, allows explicit RSA-3072 and NIST P-384 stopgaps, and honors test-path suppression and dated waivers.
- `cnsa-2.0` (`--policy cnsa-2.0`). Enforces strict NSA CNSA 2.0 rules (ML-KEM-1024 and ML-DSA-87) and flags classical stopgaps and `sntrup761x25519-sha512`.

## Verification

Run the repository verification script before opening a pull request.

```bash
./scripts/verify
```

The script checks `gofmt`, `go vet`, `golangci-lint` (configured in `.golangci.yml`), `go test -race -count=1 ./...`, and `latis verify --loopback`.

The lint gate expects `golangci-lint` v2.15.0 on `PATH`. Both `.github/workflows/ci.yml` and the v2 configuration in `.golangci.yml` target this version.

### Gate 3

Run the four-PR regression benchmark against `mattpjohnston/acme-edge-pqc-bench`.

```bash
./scripts/bench
```

Set `LATIS_BENCH_DIR` to point at an existing local clone instead of cloning a fresh copy. Pinned commits, expected verdicts, and known gaps live in `testdata/bench/expected.json` and `testdata/bench/README.md`.

## License

Apache-2.0.
