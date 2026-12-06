# Latis — Repository Guide

Latis is a deterministic post-quantum cryptography (PQC) scanner, PR downgrade gate, live wire verifier, and portable multi-agent skill pack.

## Architecture Invariants
- **Zero external Go dependencies in core (`go.mod`):** Keep the CLI binary pure Go stdlib so it runs in <100 ms with zero runtime/OpenSSL/Python requirements in CI, laptops, and agent sandboxes.
- **Deterministic core owns truth; agents own semantic synthesis:** Policy rules live once in `internal/policy` and `internal/scanner`. Never duplicate rule lists in prose adapters or `skills/*.md`.
- **Single Source of Truth for outputs:** `latis scan` emits CycloneDX 1.7 CBOM (`specVersion: "1.7"`) + SARIF 2.1.0 with stable estate-ready `bom-ref` IDs.
- **Cross-file runtime safety:** Never recommend or approve a PQC config upgrade that breaks on the repo's pinned OpenSSL/Go/Node/OpenSSH runtime (`internal/scanner/crossfile.go`).
- **Proof before claiming done:** Run `go test -race ./... && go vet ./...` and verify against a real fixture repo.

## Key Entry Points
- `cmd/latis/main.go` — CLI subcommands (`scan`, `diff`, `verify`, `init`, `feedback`, `version`)
- `internal/policy/` — Policy profiles (`nsa-hybrid-2026`, `cnsa-2.0`), rule catalog, `.latis/feedback.json` ledger
- `internal/scanner/` — Polyglot file scanners, X.509/ML-DSA ASN.1 cert parser, cross-file runtime compatibility gate
- `internal/diffgate/` — Git posture-delta PR downgrade engine (`base` vs `head`)
- `internal/verify/` — Native Go TLS 1.3 `X25519MLKEM768` wire probe + rootless `sshd -T` + cert check
- `internal/output/` — CycloneDX 1.7 CBOM, SARIF 2.1.0, and zero-GHAS GitHub PR comment renderer
- `skills/` — Canonical `agentskills.io` skills (`pqc-audit`, `pqc-review`, `pqc-remediate`)
