---
name: verify-latis
description: "Run and verify the built Latis CLI, stdio JSON-RPC 2.0 MCP server, and local wire probes against disposable synthetic fixture repositories and run-owned localhost probe fixtures. Reach for this skill after any change to CLI commands, rule packs, policy/diff gates, step verification, MCP tools, wire probing, CBOM rollup, or fleet orchestration to prove end-to-end behavior with preserved evidence."
---

# Verify Latis

This skill drives the real compiled `latis` binary locally against disposable synthetic fixture repositories and run-owned localhost probe fixtures under a temporary `--run-dir`, without touching real accounts, external credentials, live LLM APIs, GitHub remotes, or production hosts.

All repeated build, launch, health-check, assertion, and teardown steps live in one executable helper:

```bash
VERIFY=.agents/skills/verify-latis/scripts/verify-latis
```

## Launch

First build a fresh `CGO_ENABLED=0` static binary (with the repository's `grammar_subset` build tags) into the isolated per-checkout cache (or build `./latis` via `go build -o latis ./cmd/latis`; `launch` refuses any missing or stale build):

```bash
.agents/skills/verify-latis/scripts/verify-latis build
```

Pick a fresh, nonexistent run directory under `/tmp` (so concurrent verification runs never collide) and launch the isolated verification environment:

```bash
RUN_DIR="/tmp/latis-verify-$(date +%s)-$$"
.agents/skills/verify-latis/scripts/verify-latis launch --run-dir "$RUN_DIR"
```

What `launch` guarantees:

- Refuses any non-empty `--run-dir`.
- Refuses a missing or stale `latis` binary whenever any compiled Go source, `go.mod`, `go.sum`, embedded skill (`skills/*`), or embedded adapter template (`internal/adapters/templates/*`) is newer than the binary.
- Allocates two free, distinct localhost TCP ports (or validates explicit `--http-port` and `--ssh-port` are free and distinct).
- Seeds disposable synthetic git fixture repositories (`repo-app`, `repo-waiver`, `repo-edge`), synthetic `sshd_config` files, and a local `fleet.json` manifest strictly inside `$RUN_DIR/scratch/` (scrubbing outer `GIT_*` environment variables so host git state never leaks in).
- Writes `$RUN_DIR/state.json` atomically **before** waiting for readiness, recording the exact binary path, binary SHA-256 digest, fixture paths, ports, and the managed fixture process PID, PGID, and `/proc/<pid>/stat` start ticks.
- Waits until the run-owned cleartext HTTP health endpoint (`GET /health`) and synthetic RFC 4253 SSH KEXINIT banner listener both answer **and** verifies via `/proc/net/tcp{,6}` + `/proc/<pid>/fd` that both listening sockets are owned by this run's process group.
- Stops only the processes it started if startup fails or receives `SIGINT`/`SIGTERM`.

Isolation note: two runs can execute side by side as long as each uses a distinct `--run-dir` (and distinct ports when passing explicit `--http-port`/`--ssh-port`). Never drive a run directory or fixture server that was not started by the current `--run-dir`. On shared hosts, run heavy builds or `./scripts/verify` through `bg-compute` when available.

## Doctor

Run this read-only check before driving features and whenever anything looks off:

```bash
.agents/skills/verify-latis/scripts/verify-latis doctor --run-dir "$RUN_DIR"
```

`doctor` writes nothing to disk and exits `0` only when all nine invariants pass:

- `build_fresh`, `build_sha_matches`, and `binary_exec_ok` (binary is newer than all compiled/embedded sources, matches the SHA-256 launched, and runs `latis version`)
- `fixtures_present` (all seeded synthetic git repos, `fleet.json`, and `sshd_config` fixtures exist)
- `fixture_server_alive`, `http_port_owned`, `http_health_ok`, `ssh_port_owned`, and `ssh_banner_ok` (managed process is alive, owns both listening localhost ports, and serves healthy HTTP and synthetic SSH banner responses)

## Drive

Read the maintained feature map in [`features/README.md`](./features/README.md) first, then run the linked feature recipes in order:

- **CLI workflows (`scan`, `audit`, `feedback`, `diff`, `plan`, `verify-step`, `receipt keygen|sign|verify|map`, `migrate --dry-run`, `verify`, `probe`, `rollup`, `fleet`):** drive with `verify-latis cli --run-dir "$RUN_DIR" ... -- <latis-args>`. Placeholders `{repo-app}`, `{repo-waiver}`, `{repo-edge}`, `{repo-proof}`, `{configs}`, `{fleet_manifest}`, `{scratch}`, `{http_port}`, `{ssh_port}`, and `@<file>:<json.path>` resolve from `state.json` and scratch outputs without hardcoding synthetic hashes or paths.
- **Confined stdio MCP server (`latis mcp`):** drive with `verify-latis mcp --run-dir "$RUN_DIR" --repo {repo-app} --send '<jsonrpc>' ...`, which spawns the built `latis mcp` binary in its own process group, exchanges newline-delimited JSON-RPC 2.0 frames over stdin/stdout, parses tool text payloads for assertions, and reaps the child cleanly.

## Evidence

Every captured proof artifact is written under `$RUN_DIR/evidence/` and survives teardown:

- **CLI proofs:** JSON transcripts saved via `--evidence <feature>/<name>.json` containing the exact command, exit code, stdout SHA-256, raw stdout/stderr, assertions checked, and any failures.
- **MCP proofs:** JSON transcripts saved via `--evidence <feature>/<name>.json` containing the exact JSON-RPC 2.0 requests, raw responses, parsed tool payloads, exit code, and assertions checked.

Proof standards:

- Exercise the real compiled `latis` binary against synthetic fixture repositories and run-owned loopback listeners — never internal Go test helpers or unit mocks.
- Assert both the user action and the resulting state (including generated CBOM/SARIF/Markdown/NDJSON/SQL files on disk, second read-only views such as `latis audit status`, `latis fleet status`, and `latis_audit_status`, and zero git mutation for `--dry-run`).
- Record any path that requires external credentials, live LLMs, or remote hosts as **not covered** in that feature's `Gotchas`.

## Cleanup

Always tear down after both passing and failed runs:

```bash
.agents/skills/verify-latis/scripts/verify-latis cleanup --run-dir "$RUN_DIR"
```

`cleanup`:

- Stops only the PIDs/PGIDs recorded in `state.json` after verifying their `/proc/<pid>/stat` process group, session ID, and start ticks match (never kills by process name).
- Removes `$RUN_DIR/scratch/` and `$RUN_DIR/state.json`.
- **Preserves `$RUN_DIR/evidence/`** and prints the exact preserved file count and list in JSON.

## Helpers

The single executable helper is [`.agents/skills/verify-latis/scripts/verify-latis`](./scripts/verify-latis) (Python 3 stdlib only, zero extra dependencies). Run `--help` on the root or any subcommand for full flags:

```bash
.agents/skills/verify-latis/scripts/verify-latis --help
.agents/skills/verify-latis/scripts/verify-latis build --help
.agents/skills/verify-latis/scripts/verify-latis launch --help
.agents/skills/verify-latis/scripts/verify-latis doctor --help
.agents/skills/verify-latis/scripts/verify-latis cli --help
.agents/skills/verify-latis/scripts/verify-latis mcp --help
.agents/skills/verify-latis/scripts/verify-latis cleanup --help
```

Every subcommand prints structured JSON to stdout (`{"ok": true|false, ...}`) and exits `0` on success or non-zero with a clear error on stderr on failure.
