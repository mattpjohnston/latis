# Confined passive stdio MCP server

`latis mcp` serves newline-delimited JSON-RPC 2.0 over stdin and stdout confined to `--repo`, exposing seven read-only inspection and immutable-tree verification tools while keeping command execution disabled (`passive`) by default.

## Sub-features

- `mcp-initialize-and-tools` responds to `initialize` with protocol `2025-03-26` and `execution_mode == "passive"`, and lists all seven read-only tools (`latis_scan`, `latis_diff`, `latis_plan`, `latis_verify_step`, `latis_probe`, `latis_audit_status`, `latis_receipt_verify`).
- `mcp-read-only-tools` executes `latis_scan`, `latis_diff`, `latis_plan`, `latis_verify_step`, `latis_probe` (`discover_only: true`), and `latis_audit_status` against the confined fixture repository.
- `mcp-fail-closed-guards` rejects `allow_exec: true` on a passive server and refuses `../` subpath traversal outside `--repo`.

## How to get to it (user POV)

- Start `latis mcp --repo <repo>` from an MCP host or terminal pipe and exchange newline-delimited JSON-RPC 2.0 messages (`initialize`, `tools/list`, `tools/call`).

## Driving it with verify-latis

Preconditions:

- `VERIFY=.agents/skills/verify-latis/scripts/verify-latis` and `RUN_DIR` point to a launched verification run.
- `"$VERIFY" doctor --run-dir "$RUN_DIR"` reports `"ok": true`.
- [Repository scanning, policy packs, and coverage ledger](./scan-and-ledger.md) has populated `.latis/audit-state.json` in `repo-app`.

- **Initialize passive MCP server and verify all seven read-only tools.** Run `"$VERIFY" mcp --run-dir "$RUN_DIR" --repo {repo-app} --send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' --send '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' --assert "0.result.protocolVersion=2025-03-26" --assert "0.result.serverInfo.name=latis" --assert "0.result.serverInfo.execution_mode=passive" --assert "1.result.tools.#=7" --assert "1.result.tools~=latis_verify_step" --assert "1.result.tools~=latis_audit_status" --assert "1.result.tools~=latis_receipt_verify" --evidence mcp/init-and-tools.json`. The server advertises passive mode and exactly seven read-only tools.
- **Call `latis_scan`, `latis_diff`, and `latis_plan` over JSON-RPC 2.0.** Run `"$VERIFY" mcp --run-dir "$RUN_DIR" --repo {repo-app} --send '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_scan","arguments":{"pack":"pqc"}}}' --send '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_diff","arguments":{"range":"base/pqc-good..pr/pqc-downgrade","fail_on_compat":true}}}' --send '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_plan","arguments":{"base":"main"}}}' --assert "0._parsed.total_findings>=3" --assert "1._parsed.decision=FAIL" --assert "1._parsed.regressions.#>=1" --assert "2._parsed.total_steps>=2" --evidence mcp/scan-diff-plan.json`. All three tools return structured JSON payloads matching the CLI posture on `repo-app`.
- **Call `latis_verify_step`, `latis_probe` (`discover_only`), and `latis_audit_status` over JSON-RPC 2.0.** Run `"$VERIFY" mcp --run-dir "$RUN_DIR" --repo {repo-app} --send '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"pack":"hardening","step_id":"w1-harden-access","base":"main","head":"step/harden-w1-pass"}}}' --send '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_probe","arguments":{"discover_only":true}}}' --send '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_audit_status","arguments":{}}}' --assert "0._parsed.verdict=passed" --assert "0._parsed.execution_mode=passive" --assert "1._parsed.discover_only=true" --assert "1._parsed.count>=2" --assert "2._parsed.total_findings>=3" --assert "2._parsed.epistemic_note~=audit-state" --evidence mcp/verify-probe-audit.json`. Step verification passes passively, endpoint discovery stays offline, and `latis_audit_status` reads the ledger written in feature 1 with its epistemic provenance note.
- **Verify passive execution and `os.OpenRoot` path-confinement fail closed.** Run `"$VERIFY" mcp --run-dir "$RUN_DIR" --repo {repo-app} --send '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_verify_step","arguments":{"step_id":"w1-runtime-floors","base":"main","head":"step/w1-pass","allow_exec":true}}}' --send '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"latis_scan","arguments":{"subpath":"../outside"}}}' --assert "0.result.isError=true" --assert "0._parsed.error~=disabled" --assert "1.result.isError=true" --assert "1._parsed.error~=escapes" --evidence mcp/fail-closed-guards.json`. Both `allow_exec: true` and `../outside` subpath escape fail closed with `isError: true`.

## Gotchas

- `latis mcp` with `--allow-exec=true` (executing working-directory verify commands over MCP) and `latis_probe` with `discover_only: false` against remote hosts are **not covered** here to keep verification passive and offline.
- `latis mcp` uses newline-delimited JSON-RPC 2.0 over stdin/stdout (not HTTP/SSE); each request must be a single compact JSON line terminated by `\n`.
