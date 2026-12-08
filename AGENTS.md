# Latis repository guide

Latis is a deterministic post-quantum cryptography scanner, pull request downgrade gate, live wire verifier, and portable skill pack.

## Architecture invariants

- Keep the CLI a single static `CGO_ENABLED=0` binary with no OpenSSL, Python, or C runtime requirements. Third-party Go modules must be pure-Go, justified (such as real language and config parsers in `internal/scanner`), and permissively licensed (MIT, Apache-2.0, or BSD).
- Keep policy thresholds and decisions in `internal/policy` and detection logic in `internal/scanner`. Do not copy rule lists into prose adapters or `skills/*.md`.
- Keep outputs grounded in open formats. `latis scan` and `latis probe` emit CycloneDX 1.7 CBOM and SARIF 2.1.0 with stable `bom-ref` identifiers that feed `latis rollup`.
- Reject post-quantum config upgrades that break on the repository's pinned OpenSSL, Go, or Node runtime (`internal/scanner/crossfile.go`).
- Run `./scripts/verify` and `latis scan . --fail-on-error` before claiming work is done.

## Key entry points

- `cmd/latis/main.go`. CLI commands (`scan`, `diff`, `verify`, `probe`, `plan`, `migrate`, `init`, `rollup`, `feedback`, `version`).
- `internal/model/`. Branded domain types (`RuleID`, `Fingerprint`, `GateStatus`, `FeedbackStatus`, `FilePosture`, `RuntimeNeed`, `RuntimePin`).
- `internal/policy/`. Profiles (`nsa-hybrid-2026`, `cnsa-2.0`), canonical rule catalog, and `.latis/feedback.json` ledger.
- `internal/scanner/`. Polyglot scanners, pure-Go `go/ast` TLS scanner, pure-Go X.509 and ML-DSA ASN.1 parser, Nginx, HAProxy, Envoy, and Traefik proxy rules, AWS, Azure, and GCP IaC and Kubernetes rules, and cross-file runtime compatibility checks.
- `internal/diffgate/`. Git posture-delta pull request downgrade gate (`base..head`).
- `internal/verify/`. Native Go TLS 1.3 `X25519MLKEM768` wire probe with full certificate chain inspection and TLS 1.2 downgrade checks, loopback self-test, and rootless `sshd -T`.
- `internal/probe/`. Repository endpoint discovery via `--discover`, concurrent live TLS probing with full certificate chain and TLS 1.2 downgrade checks, and RFC 4253 SSH `SSH_MSG_KEXINIT` probing into CycloneDX 1.7 CBOM and SARIF 2.1.0.
- `internal/plan/`. Deterministic wave-ordered remediation planner projecting `ScanResult` and live probe reports into stacked PRs and infra rollout steps.
- `internal/migrate/`. Autonomous closed-loop remediation runner with pluggable CLI adapters (`claude`, `codex`, `opencode`, `agy`, `pi`, `--agent-cmd`), stdlib HTTP BYOK fallback, factual-tier briefs, adversarial verification, and plateau stop.
- `internal/rollup/`. Multi-repo and live-estate CycloneDX CBOM aggregator emitting JSON, NDJSON, and DuckDB SQL views.
- `internal/output/`. CycloneDX 1.7 CBOM, SARIF 2.1.0, and zero-GHAS GitHub pull request Markdown renderer.
- `internal/adapters/`. Embedded adapter templates and `latis init` projector.
- `skills/`. Embedded `agentskills.io` packages (`pqc-audit`, `pqc-review`, `pqc-remediate`).
- `scripts/verify` and `.golangci.yml`. Local and CI verification gates.
