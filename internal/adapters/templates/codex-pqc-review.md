# Codex __LATIS_PACK_SCOPE__ review instructions

Reference this file from `AGENTS.md`.

When running `@codex review` or `@codex security review`:

1. Run `latis diff . --range origin/main..HEAD __LATIS_DIFF_FLAGS__` and `latis scan .__LATIS_SCAN_FLAGS__ --json=false` when `latis` is installed to enforce the active policy thresholds and pack rules.
2. Follow __LATIS_REVIEW_SKILLS__ to check __LATIS_PACK_FOCUS__.
3. Report concrete findings with file path, line number, observed gate output, and a minimal fix.
