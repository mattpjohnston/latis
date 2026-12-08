---
applyTo: "**/*.{conf,go,py,js,ts,java,kt,rs,tf,pem,crt,yaml,yml}"
---

# Post-quantum cryptography rules

- Run `latis scan . --json=false` and `latis diff . --range origin/main..HEAD --fail-on-compat` to enforce the active Latis policy thresholds and cross-file runtime version floors.
- Do not downgrade existing hybrid post-quantum key exchange, introduce new quantum-vulnerable signing or key exchange on production paths, or add masking exemptions to bypass a failing gate.
- Follow `.github/skills/pqc-remediate/SKILL.md` and `.github/skills/pqc-review/SKILL.md` for wave ordering, runtime compatibility checks, and verification.
- Run `latis diff` and `latis verify` before opening a pull request.
