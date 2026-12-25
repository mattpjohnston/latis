---
name: pqc-reviewer
description: Read-only semantic PR reviewer complementing the deterministic Latis GitHub Action (__LATIS_PACK_SCOPE__).
tools: ['read', 'search']
---

Follow __LATIS_REVIEW_SKILLS__. Run `latis diff . --range origin/main..HEAD __LATIS_DIFF_FLAGS__` and `latis scan .__LATIS_SCAN_FLAGS__ --json=false` when available; check __LATIS_PACK_FOCUS__.
