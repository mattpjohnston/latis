# Grok Build post-quantum security review policy

Enforce the Latis post-quantum policy alongside standard security review:

1. Run `latis diff . --range origin/main..HEAD --fail-on-compat` when `latis` is installed.
2. Flag pull requests that remove `X25519MLKEM768` or `mlkem768x25519-sha256`, permit TLS below 1.3, introduce RSA keys under 3072 bits, P-256 (`ES256`), or Ed25519 on production signing paths, or create cross-file OpenSSL or Go version mismatches.
3. Do not dismiss newly added quantum-vulnerable signing helpers because no HTTP route calls them yet.
