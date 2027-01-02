# Latis repository guide

Latis is a deterministic post-quantum cryptography, security hardening, coding-agent boundary, and software supply-chain scanner (`--pack pqc|hardening|agent-sec|supply-chain|all`), pull request downgrade gate, live wire verifier, callable step verifier (`latis verify-step`), semantic config proof verifier (`latis proof sshd-diff|tofu-diff`), receipt signing, verification, and evidence mapping (`latis receipt keygen|sign|verify|map`), stdio MCP server (`latis mcp`, 7 passive tools including `latis_receipt_verify`), and portable skill pack.

This repository pushes invariants into deterministic tooling first, reserving prose rules only for judgment calls no tool can decide.

## Self-governing enforcement layers

Run `./scripts/install-hooks` once per clone to wire `.githooks/pre-commit` (`./scripts/verify --fast`).

1. **Codebase shape**: Branded domain types and enum validators live in `internal/model/` (`IsValid()`, `ValidateInvariants()`). Strict `.latis/agent-policy.json` parsing, fail-closed evaluation, semantic non-expansion (`H ⊆ B`), 4-level enforcement reporting, and Proof 8c SMT-LIB emission live in `internal/agentpolicy/`. `sshd -T` effective-config non-regression (`H ⊆ B`) lives in `internal/sshdiff/` and rendered OpenTofu/Terraform plan semantic non-regression (`H ⊆ B`) lives in `internal/tofudiff/`. Use AST codemods (`gofmt -r`, `go fix`) for repo-wide mechanical rewrites instead of find-and-replace. Delete dead code rather than deprecating internal APIs.
2. **Static analysis & architecture boundaries**: `.golangci.yml` (`depguard`, `unused`, `forbidigo`, `exhaustive`, `gosec`) and `internal/governance/` enforce the acyclic package DAG, zero CGO, verified permissive dependency allowlist, zero library stdout/exit side effects, rule catalog completeness (`LATIS-AGENT-001`..`010` and `LATIS-GATE-005`, plus `LATIS-SC-001` through `005` and `LATIS-GATE-006` alongside PQC and hardening rules), policy/prose separation, zero dead internal exports, and baselines against review-round test names and duplicate function bodies (stale entries fail tests; baseline additions appear as reviewed diff lines).
3. **Behavioral, property, fuzz, differential, contract & mutation tests**:
   - Integration & E2E: `cmd/latis/main_test.go`, `cmd/latis/agent_sec_cli_test.go`, `internal/bench/` (`./scripts/bench`).
   - Golden snapshots & open-format contracts: `internal/output/{golden,contract}_test.go` (CycloneDX 1.7 CBOM, SARIF 2.1.0, PR Markdown, plan Markdown).
   - Property-based (`testing/quick`), model-based state machine, differential, and SMT sync tests: `internal/policy/{property,model}_test.go`, `internal/scanner/differential_test.go`, `internal/agentpolicy/{differential,smt_sync}_test.go`.
   - Native fuzzing: `./scripts/fuzz` (9 targets: `FuzzLoadAuditState`, `FuzzScanFileBytes`, `FuzzMCPJSONRPCRequest`, `FuzzParseReceipt`, `FuzzVerifySignedReceipt`, `FuzzParseAgentPolicy`, `FuzzAgentPolicyDiff`, `FuzzCompareSSHDEffective`, `FuzzCompareTofuPlan`).
   - Mutation testing: `./scripts/mutate` (52 registered security-invariant mutants).
4. **Formal methods**: `formal/policy_invariants.smt2` verifies properties of the encoded model via Z3 (`./scripts/verify-formal`, 33 named obligations listed in `formal/obligations.tsv`: 21 property `unsat`, 2 Proof 1a exclusion `unsat`, and 10 context `sat` reachability checks covering policy monotonicity, cross-file compatibility soundness, audit-state trust-lattice monotonicity, clean-file skip losslessness, pluggable rule pack isolation, hardening PR gate monotonicity, and live exposure drift soundness in Proofs 7a to 7c, 5-pack semilattice and atomic pack isolation in Proof 8a, receipt acceptance, signature rejection, and anti-drift specification monotonicity in Proof 8b, generated agent-policy fail-closed evaluation and `H ⊆ B` non-expansion soundness in Proof 8c, and `sshd` effective capability lattice non-regression plus Tofu receipt-acceptance binding in Proofs 9b and 9c).
5. **Runtime invariants**: `model.*.ValidateInvariants()` and `latis verify --loopback`.
6. **Feedback loop**: `./scripts/verify --fast` for sub-10s inner iteration; `./scripts/verify` for the full hermetic gate including reproducible `CGO_ENABLED=0` static build SHA-256 verification and `latis scan . --fail-on-error`.
7. **Agent judgment & skill evals**: `skills/` contains portable agent guidance only for judgment calls tools cannot decide, verified by `evals/skills_eval_test.go` and `./scripts/eval-skills`.

## Judgment rules (things tools cannot decide alone)

- For human reports, lead with the decision and count. Keep rule IDs, locations and next actions together. Use native Markdown tables and code spans; let the terminal or review host choose the font. Compare narrow reports in Paper Mono and the host default without relying on colour, padding, ligatures or alternate spacing. Keep machine output independent of presentation.

- Carry the evaluated revision, rule ID, finding reference, evidence provenance, and applicable plan step across human and machine reports so readers can recover the decision after reordering, interruption, or revision changes. Label assertions, observations, checks, and pending work explicitly.

- Verify signed receipts with `receipt verify --public-key`. Keep signing and control mapping in `internal/receipt`, with audit ledger conversion at the CLI boundary. Only accepted changes can satisfy mapped controls.
- Keep policy thresholds and rule semantics in `internal/policy`, agent execution policy semantics in `internal/agentpolicy`, detection in `internal/scanner`, and keep `skills/*.md` concise and free of copied rule lists.
- Never add a third-party Go dependency unless pure-Go, permissively licensed (MIT, Apache-2.0, BSD), and strictly required for real parsing or protocol work; update the allowlists in `internal/governance/arch_test.go` and `.golangci.yml` only with explicit rationale.
- When changing policy thresholds, trust-lattice transitions, receipt acceptance/anti-drift rules, `internal/agentpolicy` evaluation rules, or proof-gate/`sshd` non-regression lattices, update both the Go implementation and `formal/policy_invariants.smt2` (keeping Proof 8c synced byte-for-byte with `agentpolicy.EmitProof8cSMTLIB()`) in the same change.
- Run `./scripts/verify` before opening or updating a pull request.
- Read [docs/PRODUCT.md](docs/PRODUCT.md), [docs/DESIGN.md](docs/DESIGN.md), and [docs/SECURITY.md](docs/SECURITY.md) for product scope, reporting rules, and threat model.
- Use `.agents/skills/verify-latis/` (via `.agents/skills/verify-latis/scripts/verify-latis`) after changes to CLI commands, rule packs, policy/diff gates, step verification, proof certificates, MCP tools, or wire probes to run the built binary against synthetic fixture repos and capture preserved evidence. Run it before you open the PR. If the change makes any of its steps wrong, update them in the same PR.
