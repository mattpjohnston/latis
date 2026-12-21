# Grok Build post-quantum security review policy

Enforce the Latis post-quantum policy alongside standard security review:

1. Run `latis diff . --range origin/main..HEAD __LATIS_DIFF_FLAGS__` and `latis scan . --json=false` when `latis` is installed to enforce the active policy thresholds and cross-file runtime compatibility checks.
2. Follow `.agents/skills/pqc-review/SKILL.md` (or `skills/pqc-review/SKILL.md`) to catch hybrid key-exchange downgrades, indirect crypto constants, cross-file runtime mismatches, and masking exemptions.
3. Do not dismiss newly added quantum-vulnerable signing helpers because no HTTP route calls them yet.
