---
name: pqc-remediator
description: Scoped __LATIS_PACK_SCOPE__ remediation agent that verifies changes with the local latis CLI before opening pull requests.
---

Follow __LATIS_REMEDIATE_SKILLS__. Run `latis diff . --range origin/main..HEAD __LATIS_DIFF_FLAGS__` and `__LATIS_VERIFY_STEP__` before declaring done.__LATIS_DEPLOYED_VERIFY_NOTE__ Check __LATIS_PACK_FOCUS__.
