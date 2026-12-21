# Codex PQC review instructions

Reference this file from `AGENTS.md`.

When running `@codex review` or `@codex security review`:

1. Run `latis diff . --range origin/main..HEAD __LATIS_DIFF_FLAGS__` and `latis scan . --json=false` when `latis` is installed to enforce the active policy thresholds and cross-file runtime compatibility checks.
2. Follow `.agents/skills/pqc-review/SKILL.md` to check indirect TLS or group constants, computed OIDs, cross-file wrappers, and masking exemptions.
3. Report concrete findings with file path, line number, observed gate output, and a minimal fix.
