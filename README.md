# Latis

Latis checks security changes across a repository or fleet. It finds regressions, explains the affected requirement, builds dependency-ordered remediation plans, and verifies proposed steps against committed git objects and content-addressed receipts.

The default rule pack (`pqc`) covers post-quantum cryptography migration. Select `--pack hardening` for WAF and rate-limiting, access/mTLS/IAM, OpenAPI schema, and live exposure drift controls, `--pack agent-sec` for coding-agent, MCP, and CI workflow security boundaries plus `.latis/agent-policy.json` non-expansion verification, `--pack supply-chain` for CI and build dependencies, or `--pack all` to run all four packs together.

Latis separates remediation and review into three tiers.

1. Deterministic factual tier. The core CLI compiles to a single static `CGO_ENABLED=0` Go binary using pure-Go permissively licensed parsers (`nginx-go-crossplane`, `gotreesitter` with `grammar_subset` tags, `go.yaml.in/yaml/v3`, and `golang.org/x/text`). It scans Go `crypto/tls` ASTs, Nginx, HAProxy, Envoy, and Traefik proxy configs, OpenSSH configs, X.509 and ML-DSA certificates, container and runtime version floors, Python, Node, Java, Kotlin, and Rust code, AWS, Azure, and GCP Terraform and CloudFormation templates, Kubernetes and Helm manifests, OpenAPI/Swagger specs, coding-agent and MCP configs, CI agent workflows, and `.latis/agent-policy.json`. It also verifies DIMACS CNF + LRAT unsatisfiability certificates (`latis proof lrat`), SMT-LIB2 + Alethe/CPC proof-certificate hygiene and assertion/declaration anti-drift (`latis proof smt-cert`), Lean 4 base-ref theorem-signature anti-drift and `sorry`/`admit` hygiene, Quint (`.qnt`) base-ref invariant anti-drift and vacuity guards (`latis proof quint`), Verus and Kani Rust proof anti-drift and trust-hole/vacuity guards (`latis proof verus|kani`), rendered OpenTofu/Terraform JSON plan non-regression (`latis proof tofu-diff`), and Cedar/OPA-Rego authorization policy containment (`latis proof policy-diff`) in pure Go. It emits CycloneDX 1.7 CBOM and SARIF 2.1.0, gates pull requests for downgrades, cross-file runtime mismatches, and agent-policy expansions (`H ⊆ B`), discovers and probes live TLS, SSH, and JWKS/OIDC endpoints, verifies TLS 1.3 handshakes natively with Go `crypto/tls`, rolls up CBOMs for DuckDB, and tracks coverage in `.latis/audit-state.json`.
   Optional external executables support specific commands. `git` powers `diff`, `verify-step`, `receipt verify`, `proof lrat|lean|sshd-diff|tofu-diff|smt-cert|quint|verus|kani|policy-diff`, `migrate`, and `fleet`. `carcara` and `ethos` power independent SMT proof checking for Alethe and CPC certificates (`latis proof smt-cert`, `--smt-problem`/`--smt-proof`), `sshd -T` powers offline OpenSSH validation and semantic effective-config non-regression diffing (`latis proof sshd-diff`, `--sshd-semantic-diff`), `lake`/`lean` power external Lean 4 proof builds and `#print axioms` verification (`latis proof lean`, `--lean-dir`), `quint` powers external Quint `typecheck`/`verify` model checking (`latis proof quint`, `--quint-dir`), `verus` and `cargo-kani`/`kani` power external Rust proof verification (`latis proof verus|kani`, `--verus-dir`/`--kani-dir`), and `tofu` powers optional binary `.tfplan` rendering (`latis proof tofu-diff`, `--tofu-plan`); all fail closed as `unknown` (`checker_unavailable`) when absent. Local coding-agent CLIs power `migrate` (with a built-in HTTP BYOK fallback). `gh` powers `--open-prs`. `z3` runs `./scripts/verify-formal`.
2. Constrained agentic tier. `latis migrate`, embedded `agentskills.io` skills, and generated adapters plug into Claude Code, OpenAI Codex, OpenCode, Antigravity, Pi, GitHub Copilot, and Grok Build, plus a built-in stdlib HTTP BYOK fallback. Agents receive factual-tier step briefs and control cases and stay scoped to one wave step's target files. When `.latis/agent-policy.json` is configured (or synthesized from step defaults), the built-in BYOK tool dispatcher actively enforces tool allowlists, `read_only`, `write_globs`, `max_file_bytes`, and `max_tool_calls`, while reporting enforcement level explicitly (`declared`, `evaluated`, `actively_enforced`, or `externally_verified`).
3. Independent validation and plateau stop. Every edit faces `latis scan`, `latis diff --fail-on-compat`, native `latis verify` checks, step verification commands, and an optional fresh-context read-only `--challenger`. Latis rejects out-of-scope edits, file deletions, and masking exemptions, and stops when retries repeat the same failure fingerprint or hit the retry budget. The same immutable git-object checks and receipt replays run standalone through `latis verify-step`, `latis receipt verify`, and `latis mcp`.

## Quickstart

Install scripts `install.sh` (Linux and macOS) and `install.ps1` (Windows) work once this repository is public. While this repository is private, download release assets with `gh release download <tag> --repo mattpjohnston/latis` or build from source. A `mattpjohnston/homebrew-tap` formula will follow when the repository is public.

```bash
curl -fsSL https://raw.githubusercontent.com/mattpjohnston/latis/main/install.sh | sh
```

```powershell
irm https://raw.githubusercontent.com/mattpjohnston/latis/main/install.ps1 | iex
```

Or build from source or download a checksum-verified release archive (`SHA256SUMS.txt`; `checksums.txt` for releases up to `v0.3.0-rc.1`) from GitHub Releases.

```bash
go build -o latis ./cmd/latis

# List embedded skills or print the full audit guide
latis skill list --json
latis skill pqc-audit

# Scan a repository (defaults to --pack pqc; also supports --pack hardening, --pack agent-sec, --pack supply-chain, and --pack all)
latis scan . --cbom latis-cbom.json --sarif latis-scan.sarif
latis scan . --pack hardening --json=false
latis scan . --pack agent-sec --json=false
latis scan . --pack supply-chain --json=false

# Gate a pull request range for downgrades, cross-file runtime mismatches, or agent-policy expansion
latis diff . --range origin/main..HEAD --sarif latis-pr.sarif --pr-comment latis-pr.md --fail-on-compat --json=false
latis diff . --pack agent-sec --range origin/main..HEAD --json=false
latis diff . --pack supply-chain --range origin/main..HEAD --json=false

# Build a dependency-ordered stacked-PR and infra remediation plan (or only claimable next steps)
latis plan . --base main --markdown remediation-plan.md --json=false
latis plan . --base main --next --completed w1-runtime-floors --state-dir .latis-fleet

# Verify an independently authored commit range, emit a receipt, and replay verification
latis plan . --base main > plan.json
latis verify-step . --plan plan.json --step w2-ssh-kex --base main --head HEAD --no-exec --receipt receipt.json --json=false
latis receipt verify receipt.json --repo . --replay --require-verified

# Check LRAT, SMT, Lean 4, Quint, Verus, Kani, sshd -T, and OpenTofu plan proof gates
latis proof lrat --cnf proof/unsat.cnf --proof proof/unsat.lrat
latis proof smt-cert --problem proof/model.smt2 --proof proof/model.alethe --no-exec
latis proof lean ./proofs --repo . --base main --head HEAD --no-exec
latis proof quint ./specs --repo . --base main --head HEAD --no-exec
latis proof verus ./verus --repo . --base main --head HEAD --no-exec
latis proof kani ./kani --repo . --base main --head HEAD --no-exec
latis proof sshd-diff . --config etc/ssh/sshd_config --base main --head HEAD
latis proof tofu-diff --plan infra/plan.json

# Run the thin pure-Go stdio MCP server (passive by default)
latis mcp --repo .

# Run native Go TLS 1.3 X25519MLKEM768 wire checks and rootless sshd -T
latis verify --loopback
latis verify --tls api.example.com:443
latis verify --sshd-config ssh/sshd_config.pqc

# Discover and probe live TLS, SSH, and JWKS/OIDC endpoints into CBOM and SARIF
latis probe --discover . --discover-only
latis probe --discover . --cbom live-cbom.json --sarif live.sarif
latis probe tls://api.example.com:443 ssh://bastion.example.com:22 --jwks https://auth.example.com/.well-known/jwks.json --cbom live-cbom.json --sarif live.sarif

# Preview or execute bounded, adversarially verified remediation waves
latis migrate . --dry-run --json=false
latis migrate . --wave 1 --max-retries 2 --open-prs --install-gate --events ndjson
latis migrate . --require-runtime-verified

# Orchestrate multi-repo inventory, parallel migration, live rollout verification, and fenced task leases
latis fleet run --manifest fleet.json --state-dir .latis-fleet --discover=true
latis fleet run --manifest fleet.json --state-dir .latis-fleet --migrate --concurrency 2 --resume
latis fleet run --manifest fleet.json --state-dir .latis-fleet --discover=true --probe-live
latis fleet verify-rollout --state-dir .latis-fleet --max-age 15m
TOKEN=$(latis fleet claim --state-dir .latis-fleet --repo edge-gateway --step w1-runtime-floors --owner worker-1 --ttl 5m | jq -r '.fencing_token')
latis fleet renew --state-dir .latis-fleet --repo edge-gateway --step w1-runtime-floors --owner worker-1 --token "$TOKEN" --ttl 5m
latis fleet complete --state-dir .latis-fleet --repo edge-gateway --step w1-runtime-floors --owner worker-1 --token "$TOKEN"
# Or release without committing usage:
latis fleet release --state-dir .latis-fleet --repo edge-gateway --step w1-runtime-floors --owner worker-1 --token "$TOKEN"
latis fleet status --state-dir .latis-fleet --json=false
latis fleet prs --state-dir .latis-fleet --json=false

# Aggregate repo and live-endpoint CBOMs into an estate summary, NDJSON, and DuckDB SQL
latis rollup --dir cboms/ --ndjson estate-assets.ndjson --sql estate-rollup.sql

# Generate thin CI and coding-agent adapters (add --hooks for opt-in pre-commit hook and MCP snippet)
latis init . --target all --hooks

# Inspect or update coverage state in .latis/audit-state.json
latis audit status . --json=false
# (copy FINGERPRINT from `latis scan . --json=false`, for example latis-0123456789abcdef)
latis audit set --repo . --fingerprint "$FINGERPRINT" --status confirmed --evidence runtime --reason "Verified via sshd -T"

# Use the scan fingerprint for scan findings. For permission changes detected only by LATIS-GATE-006, use the regression fingerprint.
latis feedback set --fingerprint "$FINGERPRINT" --status false_positive --expires 2027-06-30 --reason "External OIDC IdP requires ES256"
```

Note that `latis diff` evaluates committed git objects for the specified range, whereas `latis plan` scans the current working checkout. Run `latis plan` from a checkout of the compared head revision when following a diff report.

## Callable verification, proof gates, receipts, and MCP (`latis verify-step`, `latis proof`, `latis receipt verify`, `latis mcp`)

`latis verify-step` verifies a `base..head` commit range against immutable git objects without running `latis migrate`. It emits `latis-verify-step/v1` JSON (or Markdown with `--json=false`) with verdict `passed` (exit `0`), `failed` (exit `1`), or `review_required` (exit `1`). Invalid flags, plans, or refs exit `2`. Pass `--no-exec` to skip working-directory build, test, probe, and `sshd -T` checks, reporting them as `unknown` with `reason_code: exec_disabled`. Pass `--receipt <path>` to write a content-addressed `latis-receipt/v1` verification receipt and `--required-manifest <path>` to enforce a `latis-required-checks/v1` required-checks manifest. Optional proof-gate flags bind checked proof certificates and semantic effective-config obligations into step verification and receipts: `--lrat-cnf <path> --lrat-proof <path> [--lrat-obligation-id <id>]` (pure-Go LRAT refutation check; repo-relative committed files verify deterministically even under `--no-exec`), `--smt-problem <path> --smt-proof <path> [--smt-format auto|alethe|cpc] [--smt-obligation-id <id>]` (pure-Go SMT-LIB2/Alethe/CPC pre-checks, trust-hole rejection, and base-ref assertion/declaration anti-drift plus optional `carcara`/`ethos` execution), `--lean-dir <rel-dir> [--lean-axioms <csv>]` (pure-Go base-ref theorem-signature anti-drift and static `sorry`/`admit` check plus optional `lake build` and `#print axioms`), `--quint-dir <rel-dir> [--quint-invariants <csv>] [--quint-max-steps <n>] [--quint-inductive-invariant <name>]` (pure-Go base-ref invariant anti-drift and static vacuity check plus optional `quint typecheck`/`verify` reporting `solver_result` with explicit bounded/inductive assumptions), `--verus-dir <rel-dir> [--verus-entries <csv>]` and `--kani-dir <rel-dir> [--kani-harnesses <csv>]` (pure-Go base-ref anti-drift and static trust-hole/vacuity checks plus optional `verus` / `cargo-kani` / `kani` execution reporting `checked_proof_certificate` on clean exit `0` with non-zero verified count), `--sshd-semantic-diff [--sshd-match-context <ctx>] [--sshd-strict-alg-subset]` (`sshd -T` effective non-regression `H ⊆ B`), `--tofu-plan <path> [--tofu-base-plan <path>] [--tofu-obligation-id <id>]` (pure-Go rendered OpenTofu/Terraform JSON plan semantic non-regression `H ⊆ B`; binary `.tfplan` inputs invoke `tofu show -json` when `--no-exec` is false; obligations record `caller_supplied_rendered_plan` and fail closed as `unknown` whenever `.tf`/`.tofu`/`.tfvars` sources change alongside a committed plan), and `--policy-diff-path <rel-path-or-dir> [--policy-diff-format auto|cedar|rego] [--policy-diff-obligation-id <id>]` (pure-Go Cedar `.cedar` and OPA/Rego `.rego` semantic containment `H ⊆ B`; `verify-step` and receipts fail closed whenever changed `.cedar`/`.rego` files are not covered).

`latis proof` runs the same proof-certificate and semantic effective-config verifiers directly (`latis proof lrat`, `latis proof lean`, `latis proof sshd-diff`, `latis proof tofu-diff`, `latis proof smt-cert`, `latis proof quint`, `latis proof verus`, `latis proof kani`, `latis proof policy-diff`), exiting `0` when `proven`, `1` when `failed`, `disproven`, `unknown`, or `error`, and `2` on invalid arguments or IO/git errors. `latis proof lrat`, SMT static pre-checks/anti-drift, Lean 4 base-ref theorem-signature anti-drift, Quint base-ref invariant anti-drift + vacuity guards, Verus/Kani base-ref anti-drift + static trust-hole/vacuity guards, rendered JSON `latis proof tofu-diff`, and `latis proof policy-diff` execute in pure Go; external `carcara`/`ethos` SMT checkers, Lean 4 `lake` builds, `quint` model checking, `verus` and `cargo-kani`/`kani` verification, `sshd -T` rendering, and binary `.tfplan` rendering via `tofu` are optional external tools that fail closed as `unknown` (`checker_unavailable`) when absent.

### Sign and verify a receipt

`latis receipt verify <path>` checks the canonical SHA-256 digest. Add `--repo .` to check the commit, tree, scope, and specification drift against the base revision and any `--required-manifest`. Use `--require-verified` to gate on full change acceptance. Unsigned receipts need `--replay` for acceptance.

Generate a producer key once in a trusted environment. Keep the unencrypted private key outside the repository. Sign only receipts whose contents you can attest to.

```bash
latis receipt keygen --out-private "$HOME/.latis/producer.key" --out-public "$HOME/.latis/producer.pem"
latis receipt sign --receipt receipt.json --key "$HOME/.latis/producer.key" --out signed.json
latis receipt verify signed.json --repo . --public-key "$HOME/.latis/producer.pem" --require-signature --require-verified
latis receipt map --receipt signed.json --public-key "$HOME/.latis/producer.pem" --framework soc2,dora --json
```

Omit `--out` to sign in place. On the verifier, supply an independently trusted public PEM file or directory of `.pem` files. A verified producer can replace replay for an otherwise acceptable, Git-bound change. An untrusted or invalid signature and a replay mismatch each fail verification. Use `--require-signature` to reject unsigned receipts too.

`receipt map` evaluates the change in `--repo` (default `.`) and supports passive `--replay` and optional `--audit-state <file>`. Pass the same `--required-manifest <path>` to `receipt map` and `receipt verify` to enforce the same checks. Both text and JSON reports list skipped checks even when the manifest allows them.

Omit `--framework` to include `cnsa-2.0`, `nist-ir-8547`, `soc2`, `iso-27001`, `dora`, and `eu-cra`. A successful report can contain unsatisfied checks. Rule-based checks need verified file and rule pairs from a plan step because selecting `--rules` alone can leave warnings unresolved. Each status describes technical evidence within the evaluated change. It cannot certify an organization or product.

### Export and verify a receipt attestation

`receipt export` checks the receipt's integrity and signs an in-toto Statement v1 with Ed25519. The subjects identify the Git commit and the canonical receipt ID. The `https://latis.dev/receipt/v1` predicate carries the receipt, including its checks and obligations. Latis never claims a SLSA build level.

```bash
latis receipt export --receipt receipt.json --key "$HOME/.latis/producer.key" --format dsse > envelope.json
latis receipt export --receipt receipt.json --key "$HOME/.latis/producer.key" --format sigstore-bundle --out bundle.json
latis receipt verify bundle.json --public-key "$HOME/.latis/producer.pem" --repo . --require-signature --require-verified
```

Omit `--out` to write the attestation to stdout. With `--out`, add `--json` to print the receipt ID, format, and path. The 8 MiB limit applies to the entire export, including base64 encoding.

`receipt verify` detects either format. It uses only the keys you supply with `--public-key`. If the receipt already carries a signature, both signatures must verify. **A valid DSSE or Sigstore signature alone does not establish change acceptance.** Use `--repo` and `--require-verified` to enforce Git binding, scope, required checks, obligations, and anti-drift rules. Add `--replay` to repeat the deterministic checks.

For a local signature check with Cosign 3, supply the expected Git commit independently. This Sigstore v0.3 bundle uses a local key and has no transparency log entry or timestamp. The following command skips those checks and does not evaluate Latis policy.

```bash
cosign verify-blob-attestation --bundle bundle.json --key "$HOME/.latis/producer.pem" \
  --type https://latis.dev/receipt/v1 --digestAlg gitCommit --digest "$(git rev-parse HEAD)" \
  --rekor-threshold=0 --timestamp-threshold=0
```

### Passive verification over MCP

`latis mcp` serves newline-delimited JSON-RPC 2.0 over stdin and stdout with `os.OpenRoot` confinement to `--repo`. It exposes seven passive tools (`latis_scan`, `latis_diff`, `latis_plan`, `latis_verify_step`, `latis_probe`, `latis_audit_status`, `latis_receipt_verify`) and no ambient file-write tools. Both command execution and live network probing stay off by default (`--allow-exec=false`, `--allow-probe=false`, passive mode), so passive MCP refuses live `latis_probe` (`discover_only: false`) with `error_code: "network_disabled"`. Pass `--allow-probe=true` (or `--allow-exec=true`, which also authorizes executing repository verify commands) only when live probing is authorized; note that enabling live probing lets callers request `vantage: "internal"` for loopback/RFC 1918 targets, while default `vantage: "external"` blocks loopback/RFC 1918/CGNAT/DNS64 and cloud IMDS/link-local/multicast/unspecified remain unconditionally blocked (`latis_receipt_verify` remains strictly passive in all modes).

### Review an MCP tool manifest

Commit a complete `tools/list` capture at `.latis/mcp-manifest.json` (up to 1 MiB). Use the result object or its JSON-RPC wrapper. Include optional server `instructions` alongside `tools`. Each tool needs a unique name and an `inputSchema` object.

Run `latis diff . --pack agent-sec --range main..HEAD` or use `--pack all`. The gate compares committed snapshots offline. The base defines the approved tools, so the first nonempty capture and subsequent expansions require review. To retire every tool, commit `{"tools":[]}` and retain the manifest.

The JSON field `mcp_manifest_diff.relation` distinguishes `equivalent` reordering, `narrowed` access, `expanded` access or rewritten metadata, and `unknown` changes outside the supported schema subset. The last two block the gate. Latis also checks the head for OWASP MCP03 markers even when the manifest is unchanged. Each regression includes `fix` and `verify` hints. `latis verify-step` applies the same check across packs, including under `--no-exec`.

### Required-checks manifest (`.latis/required-checks.json`)

`--required-manifest` takes a strict JSON file. Unknown keys are rejected.

```json
{
  "schema": "latis-required-checks/v1",
  "pack": "pqc",
  "required_checks": ["latis-diff", "spec-anti-drift"]
}
```

## Autonomous migration (`latis migrate`) and `.latis/agent-policy.json`

`latis migrate` executes bounded remediation steps from a wave plan on stacked git branches and verifies each edit before advancing or opening pull requests.

- Agent runners. By default (`--agent auto`), Latis detects local coding-agent CLIs on `PATH` in order (`claude`, `codex`, `opencode`, `agy`, `pi`). Pass `--agent <name>` to pin one CLI, or pass `--agent-cmd "<template>"` with placeholders such as `{prompt_file}`, `{repo}`, `{step}`, `{branch}`, `{base}`, and `{model}` for a custom runner.
- Adversarial challenger. Pass `--challenger <name>` (or `--challenger-cmd "<template>"` and optional `--challenger-model`) to run a fresh-context read-only review in a detached git worktree after deterministic checks pass.
- Stdlib HTTP BYOK fallback and active policy enforcement. When no CLI is installed or `--agent byok|openai|anthropic` is selected, Latis runs a Go `net/http` file-edit loop using `OPENAI_API_KEY` (checked first) or `ANTHROPIC_API_KEY`. Override the endpoint or model with `LATIS_LLM_BASE_URL` and `LATIS_LLM_MODEL` (or `--model`). When `.latis/agent-policy.json` (`latis-agent-policy/v1`) is present—or synthesized from step defaults—the BYOK tool dispatcher actively enforces `read_only`, `allowed_tools`, `denied_tools`, confined `write_globs`, `require_approval_for`, `max_file_bytes`, and `max_tool_calls`, recording a secret-redacted action log and `actively_enforced` receipt summary. External CLI runners report `declared` or `evaluated` without claiming runtime sandboxing by Latis.
- Prompt customization. Each step brief layers the embedded pack skill (`skills/pqc-remediate/SKILL.md`, `skills/hardening-remediate/SKILL.md`, `skills/agent-sec-remediate/SKILL.md`, or `skills/supply-chain-remediate/SKILL.md`), an optional `.latis/prompts/remediate.md` in the repository root, and an explicit `--prompt-file <path>`.
- Events and flags. Scope runs with `--plan <file>`, `--wave <1|2|3>`, `--step <id>`, or `--targets <paths-or-globs>`. Use `--dry-run` to preview briefs, `--resume` to verify and reuse existing stacked step branches ahead of `--base` before invoking the agent, `--max-retries` (default `2`), `--agent-timeout` (default `5m`), `--report <path>`, `--events ndjson` (plus optional `--events-file <path>`), `--open-prs` (runs `gh pr create` for verified steps only), and `--install-gate` (installs the PR gate workflow on `pqc/install-gate`, `harden/install-gate`, `agent-sec/install-gate`, `supply-chain/install-gate`, or `security/install-gate`).

### Agent policy file (`.latis/agent-policy.json`)

The version key is `schema`, not `version` or `schema_version`. Unknown keys are rejected.

```json
{
  "schema": "latis-agent-policy/v1",
  "read_only": false,
  "allowed_tools": ["read_file", "list_files", "edit_file"],
  "denied_tools": ["shell_exec"],
  "write_globs": ["nginx/**"],
  "require_approval_for": [],
  "max_file_bytes": 1048576,
  "max_tool_calls": 50
}
```

## Fleet orchestration and coverage ledger

`latis fleet run` scans, discovers or probes endpoints, merges live wire-evidenced findings into remediation plans (keeping static CBOM/SARIF clean and marking repos with unresolved live-infra steps `awaiting_rollout` instead of `completed`), builds DuckDB estate rollup SQL, and optionally runs wave-budgeted remediation (`--max-wave`, `--max-repos`, `--max-steps`, `--max-open-prs`, `--concurrency`) across multiple repositories. Both sequential (`--concurrency 1`) and concurrent (`--concurrency > 1`, using isolated temporary git worktrees) `latis fleet run --migrate` passes dispatch repositories in deterministic priority order under a bounded semaphore with checkpoint-locked repo-wide internal task leases, monotonic fencing tokens, shared budget reservations, per-step progress persistence, and atomic reconciliation under the checkpoint lock with deterministic sorted PR/repo key ordering (`latis fleet claim|renew|complete|release` expose the same atomic lease operations directly, and `latis plan --next` excludes leased steps). `latis fleet verify-rollout` re-probes awaiting-rollout repos and promotes `awaiting_rollout -> runtime_verified` with a SHA-256 observation digest and `rollout_verified` NDJSON event only when the observation is valid, fresh (`<= --max-age`, default `15m`), post-commit, fully reachable, and finding-free. `latis migrate` emits `awaiting_rollout` for `live-infra` plan steps (use `--require-runtime-verified` to fail CI/runs when rollout steps remain unverified). Checkpoints live under `--state-dir` (default `.latis-fleet`), remain backwards-compatible with checkpoints omitting `leases` and `next_fencing_token`, and record assessed `head_sha`, `stalled_head_sha`, `awaiting_rollout_steps`, `rollout_verification`, and `updated_at` timestamps so `latis fleet status` and `latis fleet prs` preserve provenance when resuming (`--resume`) or switching checkouts.

A minimal `fleet.json`. Each repo needs a `path`, resolved from the manifest's directory when relative. `id` defaults to the directory name.

```json
{
  "version": "1",
  "name": "edge-fleet",
  "policy": "nsa-hybrid-2026",
  "pack": "pqc",
  "base_branch": "main",
  "repos": [
    { "id": "edge-gateway", "path": "../edge-gateway", "tags": ["edge"] },
    { "id": "payments-api", "path": "../payments-api" }
  ]
}
```

`.latis/audit-state.json` records per-finding verification states (`confirmed`, `needs_validation`, `rejected`) and provenance (`static`, `wire`, `runtime`, `challenger`, `human`). Use `latis scan --use-audit-state --save-audit-state`, `latis probe --save-audit-state <repo>`, and `latis audit status|set` to maintain coverage and skip unchanged clean non-asset files. Note that manual `audit set` entries record caller-supplied bookkeeping, not independently replayed checks.

## Rule packs and policy profiles

Rule packs control which checks run.

- `pqc` (default). Post-quantum cryptography inventory, downgrade gating, cross-file runtime checks, and remediation.
- `hardening`. WAF and rate-limiting, identity-gated access/mTLS/IAM, OpenAPI/Swagger schema checks, and live exposure drift (`LATIS-HARD-004`).
- `agent-sec`. Coding-agent, MCP, and CI workflow security checks (`LATIS-AGENT-001`..`006`), MCP and agent tool-handler source checks for Go, Python, and JS/TS (`LATIS-AGENT-007`..`010`), PR regression gating (`LATIS-GATE-005`), and `.latis/agent-policy.json` semantic non-expansion verification (`H ⊆ B` over tool permissions, DFA-checked `write_globs` containment, approval requirements, and byte/call caps, emitting reproducible counterexamples on expansion). Repairing a malformed base `.latis/agent-policy.json` (`LATIS-AGENT-006`) fails closed as `unknown` in semantic non-expansion diff and requires human review and manual merge rather than automatic verification.
- `supply-chain`. Checks GitHub Actions and GitLab CI references for full commit SHAs, container images for SHA-256 digests, workflow token permissions, direct execution of downloads, embedded publish credentials and disabled registry verification. The diff gate (`LATIS-GATE-006`) flags new violations, lost pins, wider permissions and unapproved inline exemptions.
- `all`. Runs all four packs. The new audit scope invalidates older clean records on the first rescan.

By default, `latis init` pins generated CI gates to `0.4.0-rc.3`, which includes supply-chain checks with `--pack supply-chain` or `--pack all`. Older releases omit supply-chain checks from `--pack all`.

Policy profiles control cryptographic strictness thresholds.

- `nsa-hybrid-2026` (default). Matches NSA PP-26-4956 (December 2026) and IETF RFC 9954, RFC 10024, and RFC 10042. Requires TLS 1.3 `X25519MLKEM768` and OpenSSH `mlkem768x25519-sha256`, allows explicit RSA-3072 and NIST P-384 stopgaps, and honors test-path suppression and dated waivers.
- `quantum-leap-2027` (`--policy quantum-leap-2027`). Accelerates end-of-2027 post-quantum authentication, certificate, and signing targets (`MinPQCSigLevel=3`, `MinPQCKEMLevel=3`, no classical stopgaps or bare Ed25519 host keys, elevates auth findings).
- `cnsa-2.0` (`--policy cnsa-2.0`). Enforces strict NSA CNSA 2.0 rules (ML-KEM-1024 and ML-DSA-87) and flags classical stopgaps and `sntrup761x25519-sha512`.

## Verification

Run `./scripts/verify --fast` during iteration or `./scripts/verify` for the full local gate before opening a pull request.

```bash
./scripts/verify --fast
./scripts/verify
```

`./scripts/verify` checks `gofmt`, `go mod verify`, `go mod tidy -diff`, `go vet`, `golangci-lint` (v2.16.0, configured in `.golangci.yml`), `go test -race -count=1 ./...`, Z3 formal proofs (`./scripts/verify-formal`, 54 named obligations; optional locally unless `LATIS_REQUIRE_Z3=1` and required in CI), security-invariant mutation testing (`./scripts/mutate`, 92 mutants), reproducible `CGO_ENABLED=0` static binary SHA-256 and size checks, `latis verify --loopback`, and `latis scan . --pack all --json=false --fail-on-error`. `.github/workflows/ci.yml` runs on pull requests and `workflow_dispatch`, and `.github/workflows/deep-verify.yml` (mutation testing and bounded fuzzing, `./scripts/fuzz`, 20 fuzz targets) runs on demand via `workflow_dispatch`.

### Gate 3

Run the four-PR regression benchmark against `mattpjohnston/acme-edge-pqc-bench`.

```bash
./scripts/bench
```

Set `LATIS_BENCH_DIR` to point at an existing local clone instead of cloning a fresh copy. Pinned commits, expected verdicts, and known gaps live in `testdata/bench/expected.json` and `testdata/bench/README.md`.

## License

Apache-2.0.
