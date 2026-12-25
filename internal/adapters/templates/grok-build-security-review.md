# Grok Build __LATIS_PACK_SCOPE__ review policy

Enforce the Latis __LATIS_PACK_SCOPE__ policy alongside standard security review:

1. Run `latis diff . --range origin/main..HEAD __LATIS_DIFF_FLAGS__` and `latis scan .__LATIS_SCAN_FLAGS__ --json=false` when `latis` is installed to enforce the active policy thresholds and pack rules.
2. Follow __LATIS_REVIEW_SKILLS__ to check __LATIS_PACK_FOCUS__.
3. __LATIS_PACK_GUARDRAILS__
4. Report concrete findings with file path, line number, severity, and a minimal fix.
