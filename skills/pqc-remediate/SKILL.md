---
name: pqc-remediate
description: "Implement a scoped, verified post-quantum cryptography upgrade PR following Wave ordering and mandatory Latis verification."
---

# Post-Quantum Remediation PR Workflow (Latis)

Execute one bounded migration unit per PR. Never mix unrelated subsystems or open a PR that fails to build on its base branch.

## Rules
1. **Stack or sequence dependent PRs:** Never open a Go `tls.X25519MLKEM768` or nginx `X25519MLKEM768` PR directly against `main` if `main` still pins Go < 1.24 or OpenSSL < 3.5. Either land Wave 1 (toolchain pins) first or target the Wave 1 branch as the PR base.
2. **Preserve exported API compatibility:** Do not change exported function signatures unless all callers are updated in the same PR and explicitly called out.
3. **Never hand-roll crypto:** Upgrade libraries or use approved RSA-3072 / P-384 stopgaps with dated `# pqc-exempt:` annotations when upstream ML-DSA support is unreleased.
4. **Prove every fix before opening the PR:**
   - Run the repository's own build/unit test suite.
   - Run `latis diff . --range <base>..HEAD --fail-on-compat` (must exit 0).
   - Run `latis verify` (live loopback TLS 1.3 handshake + rootless `sshd -T` for any SSH config change).
   - Never claim "CI passed" when a repository has zero CI checks configured; report the exact commands and observed outputs you ran.
