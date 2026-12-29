---
name: supply-chain-remediate
description: "Remediate supply-chain findings in CI workflows, container builds, and registry configuration using a scoped Latis plan."
---

# Supply-chain remediation

1. Run `latis plan . --pack supply-chain` and use the current step's files and findings as your edit scope.
2. Resolve action commits and image digests from the intended publisher. Preserve the intended release and supported runner architectures. Leave the human-readable version in a comment where useful.
3. Identify which jobs actually need elevated token permissions. Keep the workflow default read-only and scope each write permission to the job that needs it.
4. Use the publisher's verified packages or verify downloaded artifacts against a trusted checksum or signature before execution. Keep the verification and execution in the same build path.
5. Replace literal credentials with secret references and keep certificate verification enabled. If a real credential was committed, notify its owner to revoke and rotate it. Avoid repeating the value in prompts or reports.
6. Run `latis scan . --pack supply-chain --fail-on-error` and `latis diff . --range main..HEAD --pack supply-chain`. Substitute the step's base ref when it differs from `main`. If a finding remains, report what needs a publisher or repository owner's decision.
