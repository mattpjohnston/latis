# Latis product principles

Latis is a deterministic security, post-quantum cryptography (PQC), and coding-agent boundary scanner, pull request downgrade gate, live wire verifier, callable step verifier (`latis verify-step`), proof-certificate and semantic config verifier (`latis proof lrat|lean|sshd-diff|tofu-diff|smt-cert|quint|verus|kani|policy-diff`), receipt verifier (`latis receipt verify`), stdio MCP server (`latis mcp`), and portable skill pack.

## Core promise

- Check CI and build inputs offline with `--pack supply-chain`. Distinguish dependency pins, token grants and registry trust from coding-agent trigger checks. Compare committed changes with the base so existing debt can be remediated incrementally.

- Separate deterministic facts from agentic edits: a single static `CGO_ENABLED=0` Go binary (`--pack pqc|hardening|agent-sec|supply-chain|all`) owns scanning, CycloneDX 1.7 CBOM and SARIF 2.1.0 output, cross-file compatibility gating, coding-agent/MCP/CI config and Go/Python/JS/TS tool-handler security checks (`LATIS-AGENT-001`..`010`, `LATIS-GATE-005`), `.latis/agent-policy.json` semantic non-expansion verification (`H ⊆ B`), pure-Go DIMACS CNF + LRAT refutation checking (`internal/lrat`), SMT-LIB2 + Alethe/CPC proof-certificate pre-checks and assertion/declaration anti-drift (`internal/smtcert`), Lean 4 base-ref theorem-signature anti-drift and axiom gates (`internal/lean4`), Quint (`.qnt`) base-ref invariant anti-drift, vacuity, and isolated-snapshot `quint` verification (`internal/quintgate`), Verus and Kani Rust proof anti-drift, static trust-hole/vacuity, and isolated-snapshot `verus`/`cargo-kani`/`kani` verification (`internal/rustproof`), `sshd -T` effective-config non-regression (`internal/sshdiff`), rendered OpenTofu/Terraform plan semantic non-regression (`internal/tofudiff`), Cedar/OPA-Rego policy containment (`internal/policydiff`), and live TLS/SSH/JWKS probing.
- Verify committed git objects, checked proof certificates, and content-addressed `latis-receipt/v1` verification receipts independently with `latis verify-step`, `latis proof`, `latis receipt verify`, and `latis mcp` (7 passive tools including `latis_receipt_verify`).
- Complement specification workbenches such as Quint, TLA+, and Spock rather than replace them. Workbenches support design exploration and authoring. Latis independently checks evidence and rejects changes that fail verification.
- Treat a proof as only as trustworthy as the model it ran on. Latis enforces both requirement anti-drift (`spec_weakened`) and separate tracking for transition-system and model edits (`model_changes`, live for Quint and Lean 4): standalone `latis proof` discloses model edits prominently, while `latis verify-step` and `latis receipt verify` fail closed as `unknown` until an owner explicitly approves the model change with `--approve-model-changes`.
- Use `latis receipt keygen` and `sign` to attest to an intact receipt. A caller-selected producer authenticated by `receipt verify --public-key` can substitute for replay while Git binding, provenance, scope, and obligations still govern acceptance.
- `latis receipt map` links technical controls to the verified change and lists skipped checks. It honors `--required-manifest <path>` just like `receipt verify`. An active mapped violation prevents satisfaction. Audit annotations alone cannot establish compliance.
- Track verification coverage and provenance (`static`, `wire`, `runtime`, `challenger`, `human`) in `.latis/audit-state.json` and waivers (with optional expiry and reason) in `.latis/feedback.json`.

## Explicit non-goals

- Not a hosted SaaS scanner or runtime firewall/WAF; Latis checks repositories, PR diffs, and authorized live endpoints on demand.
- Not an autonomous migration runner, multi-repo fleet orchestrator, or merge/deploy bot; external coding agents author edits and call Latis passively for scanning, gating, and step/receipt verification.
- Not a proof that external code works beyond the checks actually executed; when `--no-exec` disables commands, checks report `unknown` with `reason_code: exec_disabled`, optional external checkers (`lake` for Lean 4 builds, `quint` for Quint model checking, `verus`/`cargo-kani`/`kani` for Rust proof verification, `sshd -T` for effective OpenSSH rendering, and `tofu` for binary `.tfplan` rendering) fail closed as `unknown` with `reason_code: checker_unavailable` when absent, and unsigned `latis-receipt/v1` receipts require deterministic `--replay` before `--require-verified` grants change acceptance.
- Not a replacement for dedicated cryptographic audits of third-party TLS/SSH implementations.
- Not an embedded general-purpose model checker, SMT solver, or new specification language. Latis verifies existing formats through deterministic pure-Go checks and external checkers.
- Cached results alone cannot establish proof acceptance. Proof acceptance relies on checked evidence, deterministic replay, or signed receipts, and `latis mcp` is passive by default, with no ambient file-write tools.

## Quality and honesty bar

- Carry evaluated revision, rule ID, finding reference, evidence provenance, enforcement level (`declared`, `evaluated`, `actively_enforced`, `externally_verified`), and applicable plan step across human and machine reports.
- Label assertions, observations, checks, and pending work explicitly; manual `audit set` entries record caller-supplied bookkeeping, not independently replayed checks.
- Enforce the epistemic boundary on runtime trace replay (planned). Finite trace conformance proves only the observed runs and is classified as `passed_test` with coverage metadata, never as an `implementation_linked_proof`.
- Encode policy invariants in `internal/policy`, `internal/agentpolicy`, `internal/lrat`, `internal/smtcert`, `internal/lean4`, `internal/quintgate`, `internal/rustproof`, `internal/sshdiff`, `internal/tofudiff`, `internal/policydiff`, and `formal/policy_invariants.smt2` (40 named Z3 obligations listed in `formal/obligations.tsv`: 25 property `unsat`, 2 Proof 1a exclusion `unsat`, and 13 context `sat` reachability checks) and verify with property, model, differential, golden, contract, fuzz (`./scripts/fuzz`, 17 targets), and mutation tests (`./scripts/mutate`, 73 mutants).
- Disclose known gaps explicitly rather than inventing passing numbers.
