---
applyTo: "**/*.{conf,go,py,js,ts,java,kt,rs,tf,pem,crt,yaml,yml,json,jsonc,toml}"
---

# Latis __LATIS_PACK_SCOPE__ rules

- Run `latis scan .__LATIS_SCAN_FLAGS__ --json=false` and `latis diff . --range origin/main..HEAD __LATIS_DIFF_FLAGS__` to enforce the active Latis policy thresholds and pack rules.
- __LATIS_PACK_GUARDRAILS__
- Check __LATIS_PACK_FOCUS__.
- Follow __LATIS_REMEDIATE_AND_REVIEW_SKILLS__ and run `__LATIS_VERIFY_STEP__` before opening a pull request.__LATIS_DEPLOYED_VERIFY_NOTE__
