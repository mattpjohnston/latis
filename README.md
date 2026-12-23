# Latis

Latis is a deterministic post-quantum cryptography scanner, pull request downgrade gate, live wire verifier, remediation planner, autonomous migration runner, and portable skill pack.

Latis separates post-quantum migration into three tiers.

1. Deterministic factual tier. The CLI builds as a single static `CGO_ENABLED=0` Go binary with pure-Go permissively licensed parsers and zero OpenSSL, Python, or C runtime dependencies. It scans Go `crypto/tls` ASTs including numeric TLS versions and IANA curve IDs, Nginx, HAProxy, Envoy, and Traefik proxy configs, OpenSSH configs, X.509 and ML-DSA certificates, container and runtime version floors, Python, Node, Java, Kotlin, and Rust code, AWS, Azure, and GCP Terraform and CloudFormation templates, and Kubernetes or Helm manifests. It emits CycloneDX 1.7 CBOM and SARIF 2.1.0, blocks pull request downgrades and cross-file runtime mismatches, and builds dependency-ordered wave plans. It discovers live endpoints from repository configs, probes live TLS endpoints for full certificate chains and TLS 1.2 downgrade acceptance alongside RFC 4253 SSH handshakes into the same schema, verifies TLS 1.3 handshakes natively with Go `crypto/tls`, and rolls up source and live CBOMs for DuckDB.
2. Constrained agentic tier. `latis migrate`, the embedded `agentskills.io` skills, and generated adapters plug into Claude Code and Cowork, OpenAI Codex, OpenCode, Antigravity, Pi, GitHub Copilot, and Grok Build (plus a built-in Go stdlib HTTP BYOK fallback). Agents receive factual-tier step briefs and control cases, stay scoped to one wave step's target files, and trace indirect cryptography that static rules cannot resolve directly.
3. Adversarial validation and plateau stop. After every edit, Latis re-runs `latis scan`, `latis diff --fail-on-compat`, native `latis verify` checks, and step verification commands. It rejects out-of-scope edits, file deletions, and masking exemptions, and stops if a retry repeats the same failure fingerprint or exhausts the retry budget.

## Quickstart

Install a checksum-verified release archive with `install.sh` (Linux and macOS) or `install.ps1` (Windows). While this repository is private, pass `GITHUB_TOKEN` (or `GH_TOKEN`). A `mattpjohnston/homebrew-tap` formula will follow when the repository is public.

```bash
curl -fsSL https://raw.githubusercontent.com/mattpjohnston/latis/main/install.sh | sh
```

```powershell
irm https://raw.githubusercontent.com/mattpjohnston/latis/main/install.ps1 | iex
```

Or build from source or download a checksum-verified release archive from GitHub Releases.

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

# Discover live endpoints from repo configs and probe them without manual target lists
latis probe --discover . --discover-only
latis probe --discover . --cbom live-cbom.json --sarif live.sarif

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

## Autonomous migration (`latis migrate`)

`latis migrate` executes bounded remediation steps from a wave plan on stacked git branches and verifies each edit before advancing or opening pull requests.

- Agent runners. By default (`--agent auto`), Latis detects local coding-agent CLIs on `PATH` in order (`claude`, `codex`, `opencode`, `agy`, `pi`). Pass `--agent <name>` to pin one CLI, or pass `--agent-cmd "<template>"` with placeholders such as `{prompt_file}`, `{repo}`, `{step}`, `{branch}`, `{base}`, and `{model}` for a custom runner.
- Stdlib HTTP BYOK fallback. When no CLI is installed or `--agent byok|openai|anthropic` is selected, Latis runs a Go `net/http` file-edit loop using `OPENAI_API_KEY` (checked first) or `ANTHROPIC_API_KEY`. Override the endpoint or model with `LATIS_LLM_BASE_URL` and `LATIS_LLM_MODEL` (or `--model`).
- Prompt customization. Each step brief layers the embedded `skills/pqc-remediate/SKILL.md`, an optional `.latis/prompts/remediate.md` in the repository root, and an explicit `--prompt-file <path>`.
- Key flags. Scope runs with `--plan <file>`, `--wave <1|2|3>`, `--step <id>`, or `--targets <paths-or-globs>`. Preview briefs and planned steps without modifying files using `--dry-run`. Set bounds and outputs with `--max-retries` (default `2`), `--agent-timeout` (default `5m`), `--report <path>`, `--open-prs` (runs `gh pr create` for verified steps only), and `--install-gate` (installs the Latis PR downgrade gate on branch `pqc/install-gate`).

## Policy profiles

- `nsa-hybrid-2026` (default). Matches NSA PP-26-4956 (December 2026) and IETF RFC 9954, RFC 10024, and RFC 10042. Requires TLS 1.3 `X25519MLKEM768` and OpenSSH `mlkem768x25519-sha256`, allows explicit RSA-3072 and NIST P-384 stopgaps, and honors test-path suppression and dated waivers.
- `cnsa-2.0` (`--policy cnsa-2.0`). Enforces strict NSA CNSA 2.0 rules (ML-KEM-1024 and ML-DSA-87) and flags classical stopgaps and `sntrup761x25519-sha512`.

## Verification

Run the repository verification script before opening a pull request.

```bash
./scripts/verify
```

The script checks `gofmt`, `go vet`, `golangci-lint` (configured in `.golangci.yml`), `go test -race -count=1 ./...`, and `latis verify --loopback`.

The lint gate expects `golangci-lint` v2.16.0 on `PATH`. Both `.github/workflows/ci.yml` and the v2 configuration in `.golangci.yml` target this version.

### Gate 3

Run the four-PR regression benchmark against `mattpjohnston/acme-edge-pqc-bench`.

```bash
./scripts/bench
```

Set `LATIS_BENCH_DIR` to point at an existing local clone instead of cloning a fresh copy. Pinned commits, expected verdicts, and known gaps live in `testdata/bench/expected.json` and `testdata/bench/README.md`.

## License

Apache-2.0.
