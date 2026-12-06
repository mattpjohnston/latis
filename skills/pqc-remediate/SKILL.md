---
name: pqc-remediate
description: "Implement one scoped, verified post-quantum upgrade pull request following wave ordering and Latis checks."
---

# Post-quantum remediation workflow

Implement one bounded migration unit per pull request. Do not mix unrelated subsystems or open a pull request that fails to build on its base branch.

## Rules

1. Generate the dependency-ordered wave plan first with `latis plan . --base main --json=false`. Follow the emitted Wave 1, Wave 2, and Wave 3 branch stack and `depends_on` edges. Never open a Go `tls.X25519MLKEM768` or nginx `X25519MLKEM768` pull request against `main` while `main` still pins Go below 1.24 or OpenSSL below 3.5. Merge Wave 1 first or target the Wave 1 branch as the pull request base.
2. Preserve exported API signatures unless every caller updates in the same pull request and the pull request description notes the change.
3. Do not hand-roll cryptography. Upgrade maintained libraries or use RSA-3072 or P-384 stopgaps with dated `# pqc-exempt:` annotations when upstream ML-DSA releases do not exist yet.
4. Verify every change before opening the pull request:
   - Run the repository build and test suite and every command in the step's `verify_cmds`.
   - Run `latis diff . --range <base>..HEAD --fail-on-compat` and confirm exit code 0.
   - Run `latis verify` (native loopback TLS 1.3 check and rootless `sshd -T` for SSH changes) or `latis probe` for live endpoints.
   - Never claim CI passed when the repository has no CI workflows configured. Report the exact commands and outputs you observed.
