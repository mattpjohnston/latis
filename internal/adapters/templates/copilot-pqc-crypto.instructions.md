---
applyTo: "**/*.{conf,go,py,js,ts,java,kt,rs,tf,pem,crt,yaml,yml}"
---

# Post-quantum cryptography rules

- Keep TLS 1.3 hybrid key exchange (`X25519MLKEM768`) and OpenSSH `mlkem768x25519-sha256` enabled.
- Do not add RSA keys under 3072 bits, P-256 (`ES256`), or classical-only key exchange on production paths.
- Before enabling post-quantum configs, verify paired Dockerfiles and manifests meet OpenSSL 3.5, Go 1.24, Node 24.7 with `jose` 6.1.0, and `rustls` 0.23.27 with `aws-lc-rs`.
- Run `latis diff` and `latis verify` before opening a pull request.
