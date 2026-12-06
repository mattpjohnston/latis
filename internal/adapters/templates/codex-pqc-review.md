# Codex PQC review instructions

Reference this file from `AGENTS.md`.

When running `@codex review` or `@codex security review`:

1. Run `latis diff . --range origin/main..HEAD --fail-on-compat` if `latis` is installed.
2. Flag removed `X25519MLKEM768` or `mlkem768x25519-sha256` key exchange, TLS versions below 1.3, new RSA keys under 3072 bits, P-256 or ES256 signing, Ed25519 keys, and cross-file OpenSSL or Go runtime mismatches.
3. Follow `.agents/skills/pqc-review/SKILL.md` for indirect constants and cross-file wrappers.
