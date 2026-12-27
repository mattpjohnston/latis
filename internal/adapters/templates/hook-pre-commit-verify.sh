#!/usr/bin/env bash
set -euo pipefail

# Opt-in passive Latis coding-agent / pre-commit verification hook.
# Exits non-zero on regressions so callers can fix issues before committing.
if ! command -v latis >/dev/null 2>&1; then
  echo "latis hook: latis CLI not found on PATH; skipping" >&2
  exit 0
fi

# Skip cleanly before the initial commit exists or when nothing is staged.
if ! git rev-parse --verify HEAD >/dev/null 2>&1; then
  echo "latis hook: no HEAD commit yet; skipping" >&2
  exit 0
fi
if git diff --cached --quiet; then
  echo "latis hook: nothing staged; skipping" >&2
  exit 0
fi

# Evaluate immutable Git objects only (HEAD..staged tree).
# Waiver trust policy: only waivers already committed in HEAD:.latis/feedback.json
# are trusted; unstaged local edits and unreviewed self-staged waivers are ignored.
STAGED_TREE="$(git write-tree)"
status=0
report="$(latis diff . --range "HEAD..${STAGED_TREE}" --json=false __LATIS_DIFF_FLAGS__ 2>&1)" || status=$?
if [ "${status}" -ne 0 ]; then
  printf '%s\n' "${report}" >&2
  exit "${status}"
fi
