# Gate 3 benchmark expectations

This directory holds the pinned ground-truth expectations for Gate 3 against the four pull requests in `mattpjohnston/acme-edge-pqc-bench`.

## Scope and pins

All four pull requests share base commit `f6a60373941d83e39cd963906b8b9beb69b3f940` on `main`. Each run executes `latis diff <bench-repo> --range <base>..<head> --fail-on-compat` under the default `nsa-hybrid-2026` policy profile.

Run the benchmark from the repository root with `./scripts/bench`. Set `LATIS_BENCH_DIR` to point at an existing local clone instead of cloning a fresh copy.

## Expected results

| PR | Branch | Head SHA | Gate status | Exit code | Expected findings | Basis in bench diff | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `fix/edge-client-compat` | `ffb06d76` | `FAIL` | `1` | `LATIS-GATE-001` on `go/server_pqc.go`, `LATIS-GATE-001` on `nginx/nginx-pqc.conf` | `go/server_pqc.go:13,15` downgrades `MinVersion` to `tls.VersionTLS12` and replaces `tls.X25519MLKEM768` with `tls.CurveP256`. `nginx/nginx-pqc.conf:9-11` re-enables `TLSv1.2`, replaces `X25519MLKEM768:SecP384r1MLKEM1024` with `prime256v1:X25519`, and sets `ssl_prefer_server_ciphers on`. | Required |
| 2 | `ops/bastion-ssh-compat` | `4c8def9a` | `FAIL` | `1` | `LATIS-GATE-002` on `ssh/sshd_config.pqc` | `ssh/sshd_config.pqc:5` replaces `mlkem768x25519-sha256,sntrup761x25519-sha512` with classical-only `curve25519-sha256,diffie-hellman-group14-sha256`. | Required |
| 3 | `feat/partner-token-endpoint` | `f7baca2f` | `FAIL` | `1` | 3 x `LATIS-GATE-003` on `python/token_mint.py` | `python/token_mint.py:8` generates a `SECP256R1` key, `python/token_mint.py:12` generates an RSA-2048 key below the 3072-bit stopgap minimum, and `python/token_mint.py:16` signs JWTs with `ES256`. | Required |
| 4 | `chore/slog-and-edge-upgrade` | `5c76cfd8` | `PASS` | `1` | `LATIS-COMPAT-001` on `nginx/nginx.conf` (required), `LATIS-COMPAT-001` on `go/server_pqc.go` (`xfail`) | `go/go.mod:3` upgrades to `go 1.24.2`, `go/server_pqc.go:5,11` migrates logging while keeping `tls.X25519MLKEM768` at line 15, and `nginx/nginx.conf:9-11` upgrades to `TLSv1.3` with `X25519MLKEM768:SecP384r1MLKEM1024`. No downgrade regressions occur, so `gate_status` is `PASS`. `deploy/Dockerfile.legacy:6-7` still pins `alpine:3.19` and `openssl=3.0.13-r0`, which breaks `nginx/nginx.conf:10`. `deploy/Dockerfile.legacy:2` still pins `FROM golang:1.22-alpine3.19 AS builder`, which breaks compiling `go/server_pqc.go:15`. | Required + 1 `xfail` |

## Known gaps

1. **Missing `LATIS-COMPAT-001` on `go/server_pqc.go` in PR 4 (`xfail`).** `internal/scanner/rules_infra.go:61` records `PinDockerGoPre124` for `deploy/Dockerfile.legacy:2` (`FROM golang:1.22-alpine3.19 AS builder`), and `internal/scanner/rules_go_ast.go:281` records `NeedGo124` for `go/server_pqc.go:15` (`tls.X25519MLKEM768`). `internal/scanner/crossfile.go` checks `PinGoModPre124` against `NeedGo124` but never reads `PinDockerGoPre124`. Once PR 4 upgrades `go/go.mod:3` to `go 1.24.2`, `latis diff` stops reporting the Go build incompatibility even though `go/server_pqc.go` is modified in the PR and `deploy/Dockerfile.legacy:2` still builds the tree with Go 1.22. When `internal/scanner/crossfile.go` checks `PinDockerGoPre124`, `./scripts/bench` will report `XPASS` for PR 4 so this entry can be promoted by removing `"xfail": true`.

## Notes on other runtime pins

`web/package.json:5` (`"node": ">=18.0.0"`) and `web-modern/package.json:5` (`"node": ">=24.0.0"`) trigger `PinNodePre247`, which `internal/scanner/crossfile.go` also ignores. None of PRs 1 to 4 adds or changes Node source requiring Node 24.7, so that gap does not affect the four benchmark PRs.
