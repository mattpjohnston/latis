# Signed receipts and compliance evidence

A caller can authenticate a receipt with an explicitly trusted Ed25519 key and inspect the controls covered by the verified change.

## Sub-features

- `producer` checks signature enforcement with and without replay.
- `control-evidence` maps one signed change to SOC 2 controls.
- `passive-trust` checks the same key through the repository-confined MCP server.

## How to get to it (user POV)

- Run `latis receipt keygen`, `latis receipt sign`, `latis receipt verify --public-key`, and `latis receipt map`.
- Call `latis_receipt_verify` with `public_key` and `require_signature`.

## Driving it with verify-latis

Preconditions:

- Launch the fixture environment and check that `"$VERIFY" doctor --run-dir "$RUN_DIR"` succeeds.
- **Issue a receipt** for the committed LRAT proof. Run `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "verdict=passed" --evidence signing/issue.json -- verify-step {repo-proof} --base main --head proof/lrat-valid --no-exec --lrat-cnf proof/unsat.cnf --lrat-proof proof/unsat.lrat --receipt {repo-proof}/change.json`.
- **Require a signature** even after a matched replay. Run `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "signature_status=required" --assert "replay=matched" --assert "change_accepted=false" --evidence signing/unsigned.json -- receipt verify {repo-proof}/change.json --repo {repo-proof} --replay --require-signature --json`.
- **Create keys** with `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "key_id~=sha256:" --evidence signing/keys.json -- receipt keygen --out-private {scratch}/producer.key --out-public {repo-proof}/trust/producer.pem --json`. The private key stays outside the fixture repository.
- **Sign in place** with `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "receipt_id~=sha256:" --assert-file-json "{repo-proof}/change.json::signature.algorithm=ed25519" --evidence signing/sign.json -- receipt sign --receipt {repo-proof}/change.json --key {scratch}/producer.key --json`.
- **Reject an untrusted producer** with `"$VERIFY" cli --run-dir "$RUN_DIR" --expect-exit 1 --assert "signature_status=rejected" --assert "replay=matched" --assert "change_accepted=false" --evidence signing/untrusted.json -- receipt verify {repo-proof}/change.json --repo {repo-proof} --replay --json`.
- **Accept the trusted signature** without replay. Run `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "trusted_producer=verified" --assert "replay=not_performed" --assert "change_accepted=true" --evidence signing/verified.json -- receipt verify {repo-proof}/change.json --repo {repo-proof} --public-key {repo-proof}/trust --require-signature --require-verified --json`.
- **Map signed evidence** with `"$VERIFY" cli --run-dir "$RUN_DIR" --assert "change_accepted=true" --assert "controls.3.evidence_refs.obligation_ids.0=sat.lrat.unsat" --assert "controls.4.id=CC8.1-attestation" --assert "controls.4.status=satisfied" --assert "controls.4.evidence_refs.trusted_producer=verified" --assert "controls.4.evidence_refs.key_id~=sha256:" --evidence signing/map.json -- receipt map --receipt {repo-proof}/change.json --repo {repo-proof} --public-key {repo-proof}/trust/producer.pem --framework soc2 --json`.
- **Confirm passive verification** with `"$VERIFY" mcp --run-dir "$RUN_DIR" --repo {repo-proof} --send '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"latis_receipt_verify","arguments":{"receipt_path":"change.json","public_key":"trust","require_signature":true,"require_verified":true}}}' --assert "0._parsed.trusted_producer=verified" --assert "0._parsed.satisfied=true" --evidence signing/mcp.json`.

## Gotchas

- This fixture trusts only a public key generated during this run. Key distribution and custody in production remain outside the test.
- Cleanup removes the throwaway private key. Keep only the evidence transcripts.
