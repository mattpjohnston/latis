# Wire verification and live loopback probing

`latis verify` performs native Go TLS 1.3 ML-KEM loopback checks and rootless `sshd -T` config validation, and `latis probe` discovers repository endpoints offline and probes live wire targets (including SSH KEXINIT and hardening cleartext exposure drift).

## Sub-features

- `verify-loopback-and-sshd` runs native Go `X25519MLKEM768` + classical downgrade loopback tests and validates both PQC and classical `sshd_config` fixtures via rootless `sshd -T`.
- `probe-discover-and-loopback` discovers synthetic endpoints offline with `--discover-only`, probes the run-owned synthetic SSH KEXINIT listener into CBOM/SARIF, and detects live `LATIS-HARD-004` cleartext exposure against the run-owned HTTP fixture listener.

## How to get to it (user POV)

- Run `latis verify --loopback` and `latis verify --sshd-config <path>`.
- Run `latis probe --discover <repo> --discover-only`, `latis probe ssh://<host>:<port>`, and `latis probe tls://<host>:<port> --pack hardening --fail-on-error`.

## Driving it with verify-latis

Preconditions:

- `VERIFY=.agents/skills/verify-latis/scripts/verify-latis` and `RUN_DIR` point to a launched verification run.
- `"$VERIFY" doctor --run-dir "$RUN_DIR"` reports `"ok": true`.
- [Repository scanning, policy packs, and coverage ledger](./scan-and-ledger.md) has written `{scratch}/cboms/repo-app.cbom.json`.

- **Run native Go TLS 1.3 ML-KEM loopback self-test.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "loopback_pqc.pqc_kex_active=true" --assert "loopback_pqc.negotiated_group=X25519MLKEM768" --assert "loopback_classical_downgrade.pqc_kex_active=false" --evidence wire-fleet/verify-loopback.json -- verify --loopback`. Native Go loopback proves both `X25519MLKEM768` negotiation and classical-downgrade detection offline.
- **Validate PQC and classical `sshd_config` fixtures with rootless `sshd -T`.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "ssh_checks.0.pqc_kex_active=true" --evidence wire-fleet/verify-sshd-pqc.json -- verify --sshd-config {configs}/sshd_config.pqc`, then `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "ssh_checks.0.pqc_kex_active=false" --evidence wire-fleet/verify-sshd-classical.json -- verify --sshd-config {configs}/sshd_config.classical`. PQC config passes (`exit 0`) while classical-only config fails (`exit 1`).
- **Discover repository endpoints offline without dialing the network.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 0 --assert "count>=2" --assert "discovered~=api.example.com:443" --assert "discovered~=bastion.example.com:22" --evidence wire-fleet/probe-discover-only.json -- probe --discover {repo-app} --discover-only`. Both Nginx TLS and OpenSSH config endpoints are discovered without network dials.
- **Probe run-owned synthetic SSH KEXINIT listener and write live CBOM and SARIF.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "reachable=1" --assert "ssh_probes.0.pqc_kex_active=false" --assert "scan.findings~=LATIS-SSH-001" --assert-file-json "{scratch}/cboms/live-ssh.cbom.json::bomFormat=CycloneDX" --assert-file-json "{scratch}/live-ssh.sarif::version=2.1.0" --evidence wire-fleet/probe-local-ssh.json -- probe ssh://127.0.0.1:{ssh_port} --cbom {scratch}/cboms/live-ssh.cbom.json --sarif {scratch}/live-ssh.sarif --fail-on-error`. Latis parses the real RFC 4253 KEXINIT packet from the run-owned fixture port, flags `LATIS-SSH-001`, and emits live CBOM and SARIF files.
- **Probe run-owned cleartext HTTP listener under `--pack hardening` to verify live exposure drift.** Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "tls_probes.0.cleartext_observed=true" --assert "scan.findings~=LATIS-HARD-004" --assert "scan.findings.0.evidence_source=wire" --evidence wire-fleet/probe-local-cleartext.json -- probe tls://127.0.0.1:{http_port} --pack hardening --fail-on-error`. Latis observes cleartext HTTP on the TLS target and emits wire-confirmed `LATIS-HARD-004`.

## Gotchas

- `latis verify --sshd-config` requires a local `sshd` binary supporting `mlkem768x25519-sha256` (OpenSSH >= 9.9); on older hosts without `sshd` or ML-KEM KEX support, `verify --sshd-config` will report an `sshd -T` error.
- Probing remote internet TLS, SSH, or HTTPS JWKS/OIDC endpoints (`latis probe --discover <repo>` without `--discover-only` or `--jwks https://...`) requires external network endpoints and is **not covered** here.
- `latis probe --discover` intentionally excludes `localhost`, `.localhost`, and loopback IP literals during auto-discovery as an SSRF guard; live local probing therefore passes explicit run-owned `127.0.0.1:{ssh_port}` and `127.0.0.1:{http_port}` targets.
