package scanner_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestNodeTLSVersionsAndContextsAcrossExtensions(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	validPositiveCases := []struct {
		name string
		file string
		src  string
	}{
		{
			name: "cjs_require_https_createserver",
			file: "srv/app.cjs",
			src: `const https = require('https');
const server = https.createServer({ minVersion: 'TLSv1.3' });
module.exports = server;
`,
		},
		{
			name: "mjs_import_node_tls_connect",
			file: "srv/client.mjs",
			src: `import tls from 'node:tls';
export function dial() {
  return tls.connect(443, 'example.com', { minVersion: 'TLSv1.3' });
}
`,
		},
		{
			name: "js_namespace_import_createSecureContext",
			file: "srv/ctx.js",
			src: `import * as tls from 'tls';
export const ctx = tls.createSecureContext({ minVersion: 'TLSv1.3' });
`,
		},
		{
			name: "js_destructured_import_createserver_and_agent",
			file: "srv/agent.js",
			src: `import { Agent, request } from 'node:https';
const agent = new Agent({ minVersion: 'TLSv1.3' });
export function fetchData() { return request({ agent }); }
`,
		},
		{
			name: "cjs_destructured_aliased_tlssocket",
			file: "srv/socket.cjs",
			src: `const { TLSSocket: SecureSocket } = require('node:tls');
export function wrap(sock) {
  return new SecureSocket(sock, { minVersion: 'TLSv1.3' });
}
`,
		},
		{
			name: "js_new_https_agent_and_tls_socket",
			file: "srv/classes.js",
			src: `const https = require('node:https');
const tls = require('tls');
const ag = new https.Agent({ minVersion: 'TLSv1.3' });
const sk = new tls.TLSSocket(ag, { minVersion: 'TLSv1.3' });
`,
		},
		{
			name: "js_default_min_version_assignment",
			file: "srv/defaults.js",
			src: `import tls from 'node:tls';
tls.DEFAULT_MIN_VERSION = 'TLSv1.3';
`,
		},
		{
			name: "js_separate_options_object_with_tls_call",
			file: "srv/options.js",
			src: `const https = require('https');
const tlsOpts = { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' };
export const srv = https.get('https://example.com', tlsOpts);
`,
		},
		{
			name: "ts_as_const_satisfies_and_generic_call",
			file: "srv/server.ts",
			src: `import https = require('node:https');
const opts = { minVersion: ('TLSv1.' + '3') as const };
export const srv = https.createServer<any, any>(opts);
`,
		},
		{
			name: "ts_type_annotation_referencing_https_does_not_shadow_param",
			file: "srv/typed.ts",
			src: `import https from 'node:https';
export function start(cfg: typeof https.globalAgent) {
  return https.createServer({ minVersion: 'TLSv1.3' }, () => cfg);
}
`,
		},
		{
			name: "tsx_component_with_https_server",
			file: "web/Server.tsx",
			src: `import https from 'node:https';
export function ServerCard() {
  const srv = https.createServer({ minVersion: 'TLSv1.3' });
  return <div>Don't fail {srv ? 'TLSv1.3' : 'off'}</div>;
}
`,
		},
		{
			name: "js_shorthand_minVersion_property",
			file: "srv/shorthand.js",
			src: `const https = require('https');
const minVersion = 'TLSv1.3';
export const srv = https.createServer({ minVersion });
`,
		},
		{
			name: "js_inline_require_createserver",
			file: "srv/inline.js",
			src: `const srv = require('https').createServer({ minVersion: 'TLSv1.3' });
module.exports = srv;
`,
		},
		{
			name: "esm_hoisted_call_before_import",
			file: "srv/hoist.mjs",
			src: `export function mk() { return createServer({ minVersion: 'TLSv1.3' }); }
import { createServer } from 'node:https';
`,
		},
	}

	tlsBase := []byte("const https = require('https');\nconst srv = https.createServer({ minVersion: 'TLSv1.2' });\n")
	for _, tc := range validPositiveCases {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes(tc.file, []byte(tc.src), hybrid, &assets)
			if !fp.TLS.HasTLS13 || fp.TLS.HasLegacyTLS {
				t.Fatalf("%s: expected HasTLS13=true and HasLegacyTLS=false, got %+v", tc.name, fp.TLS)
			}
			if len(fp.Findings) != 0 {
				t.Fatalf("%s: expected 0 findings, got %+v", tc.name, fp.Findings)
			}
			if msg := scanner.VerifyFileRemediation(tc.file, tlsBase, []byte(tc.src), []model.RuleID{policy.RuleTLSVersion}, hybrid); msg != "" {
				t.Fatalf("%s: expected VerifyFileRemediation to pass, got: %s", tc.name, msg)
			}
		})
	}

	legacyCases := []struct {
		name string
		file string
		src  string
	}{
		{
			name: "minVersion_tlsv12",
			file: "srv/legacy12.js",
			src:  `const opts = { minVersion: 'TLSv1.2' };`,
		},
		{
			name: "maxVersion_tlsv12",
			file: "srv/max12.ts",
			src:  `const opts = { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.2' as const };`,
		},
		{
			name: "minVersion_tlsv11",
			file: "srv/legacy11.mjs",
			src:  `export const opts = { minVersion: 'TLSv1.1' };`,
		},
		{
			name: "minVersion_tlsv1",
			file: "srv/legacy10.cjs",
			src:  `module.exports = { minVersion: 'TLSv1' };`,
		},
		{
			name: "minVersion_sslv3_and_sslv2",
			file: "srv/ssl.js",
			src:  `const a = { minVersion: 'SSLv3' }; const b = { maxVersion: 'SSLv2' };`,
		},
		{
			name: "default_min_version_tlsv12",
			file: "srv/defmin.js",
			src:  `const tls = require('tls'); tls.DEFAULT_MIN_VERSION = 'TLSv1.2';`,
		},
		{
			name: "default_max_version_tlsv12",
			file: "srv/defmax.ts",
			src:  `import tls from 'node:tls'; tls.DEFAULT_MAX_VERSION = 'TLSv1.2';`,
		},
		{
			name: "folded_const_legacy_tlsv12",
			file: "srv/folded.js",
			src:  `const PREFIX = 'TLSv1.'; const VER = PREFIX + '2'; const opts = { minVersion: VER };`,
		},
		{
			name: "hex_escaped_legacy_tlsv12",
			file: "srv/escaped.js",
			src:  `const opts = { minVersion: 'TLSv1\x2e2' };`,
		},
		{
			name: "computed_string_key_legacy_tlsv12",
			file: "srv/computed.js",
			src:  `const opts = { ['minVersion']: 'TLSv1.2' };`,
		},
	}

	for _, tc := range legacyCases {
		t.Run("legacy_"+tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes(tc.file, []byte(tc.src), hybrid, &assets)
			if !fp.TLS.HasLegacyTLS {
				t.Fatalf("%s: expected HasLegacyTLS=true, got %+v", tc.name, fp.TLS)
			}
			found := false
			for _, f := range fp.Findings {
				if f.RuleID == policy.RuleTLSVersion && f.Severity == model.SeverityError {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: expected RuleTLSVersion finding, got %+v", tc.name, fp.Findings)
			}
		})
	}
}

func TestNodeConstantFoldingModulusCurveAndOIDs(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("constant_folded_weak_modulus_and_curves", func(t *testing.T) {
		src := `import crypto from 'node:crypto';
const HALF = 1024;
const KEY_BITS = HALF * 2;
const SHIFT_BITS = 1 << 11;
const POW_BITS = 2 ** 11;
const CURVE_OID = '1.2.840.' + '10045.3.1.7';
const ECDH = 'prime' + '256v1';
crypto.generateKeyPairSync('rsa', { modulusLength: KEY_BITS });
crypto.generateKeyPairSync('rsa', { modulusLength: SHIFT_BITS });
crypto.generateKeyPairSync('rsa', { modulusLength: POW_BITS });
crypto.generateKeyPairSync('ec', { namedCurve: CURVE_OID });
crypto.generateKeyPairSync('ec', { namedCurve: '1.3.132.0.33' });
crypto.generateKeyPairSync('ec', { namedCurve: '1.2.840.10045.3.1.1' });
crypto.generateKeyPairSync('ec', { namedCurve: '1.3.132.0.10' });
const srv = { ecdhCurve: ECDH };
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/crypto.mjs", []byte(src), hybrid, &assets)

		asymCount := 0
		kexCount := 0
		for _, f := range fp.Findings {
			switch f.RuleID {
			case policy.RuleAsymWeak:
				asymCount++
			case policy.RuleTLSKEX:
				kexCount++
			}
		}
		if asymCount != 7 {
			t.Fatalf("expected 7 RuleAsymWeak findings (3 folded RSA-2048 + 4 OID curves), got %d (%+v)", asymCount, fp.Findings)
		}
		if kexCount != 1 {
			t.Fatalf("expected 1 RuleTLSKEX finding for folded ecdhCurve, got %d (%+v)", kexCount, fp.Findings)
		}
	})

	t.Run("constant_folded_stopgaps_in_ts", func(t *testing.T) {
		src := `const BASE = 1536;
const RSA_BITS = (BASE * 2) as number;
const P384_OID = '1.3.132.0.34';
const P521_OID = '1.3.132.0.35';
const KEX_PQC = 'X25519' + 'MLKEM768';
export const cfg = {
  modulusLength: RSA_BITS,
  namedCurve: P384_OID,
  altCurve: { namedCurve: P521_OID },
  ecdhCurve: KEX_PQC,
};
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/pqc.ts", []byte(src), hybrid, &assets)
		if len(fp.Findings) != 0 {
			t.Fatalf("expected 0 findings under nsa-hybrid-2026 for RSA-3072 / P-384 / P-521 / X25519MLKEM768, got %+v", fp.Findings)
		}
		if !fp.TLS.HasHybridKEX {
			t.Fatalf("expected HasHybridKEX=true for folded X25519MLKEM768")
		}

		// Under strict CNSA 2.0, RSA-3072, P-384, and P-521 stopgaps must fail.
		var cnsaAssets []model.Asset
		cnsaFP, _ := scanner.ScanFileBytes("app/pqc.ts", []byte(src), cnsa, &cnsaAssets)
		if len(cnsaFP.Findings) != 3 {
			t.Fatalf("expected 3 CNSA 2.0 findings for RSA-3072/P-384/P-521 stopgaps, got %d (%+v)", len(cnsaFP.Findings), cnsaFP.Findings)
		}
	})

	t.Run("ambiguous_and_reassigned_consts_never_fold", func(t *testing.T) {
		src := `const A = 3072;
const A = 4096;
let B = 3072;
B = 4096;
const C = 3072;
C++;
if (false) { const D = 4096; }
export const out = [
  { modulusLength: A },
  { modulusLength: B },
  { modulusLength: C },
  { modulusLength: D },
];
`
		var assets []model.Asset
		scanner.ScanFileBytes("app/ambig.js", []byte(src), hybrid, &assets)
		if len(assets) != 0 {
			t.Fatalf("expected ambiguous/reassigned/dead-branch constants to emit 0 assets, got %+v", assets)
		}
	})
}

func TestNodeVerifyFileRemediationFailClosed(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	tlsBase := []byte("const https = require('https');\nconst srv = https.createServer({ minVersion: 'TLSv1.2' });\n")
	kexBase := []byte("const https = require('https');\nconst srv = https.createServer({ minVersion: 'TLSv1.3', ecdhCurve: 'prime256v1' });\n")
	asymBase := []byte("const crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n")

	tlsRejects := []struct {
		name string
		file string
		head string
	}{
		{
			name: "maxVersion_tlsv13_alone",
			file: "srv/tls.js",
			head: "import https from 'https';\nexport const s = https.createServer({ maxVersion: 'TLSv1.3' });\n",
		},
		{
			name: "default_max_version_tlsv13_alone",
			file: "srv/tls.js",
			head: "import tls from 'node:tls';\ntls.DEFAULT_MAX_VERSION = 'TLSv1.3';\n",
		},
		{
			name: "unimported_options_object",
			file: "srv/tls.js",
			head: "export const opts = { minVersion: 'TLSv1.3' };\n",
		},
		{
			name: "unimported_createServer_call",
			file: "srv/tls.js",
			head: "function createServer(o) { return o; }\nexport const s = createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "imported_https_without_api_call",
			file: "srv/tls.js",
			head: "import https from 'https';\nexport const opts = { minVersion: 'TLSv1.3' };\n",
		},
		{
			name: "ts_import_type_only",
			file: "srv/tls.ts",
			head: "import type https from 'https';\nconst fake: any = {};\nexport const s = fake.createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "ts_import_type_specifier",
			file: "srv/tls.ts",
			head: "import { type createServer } from 'https';\nfunction cs(o: any) { return o; }\nexport const s = cs({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "ts_interface_and_declare_only",
			file: "srv/tls.ts",
			head: "interface Cfg { minVersion: 'TLSv1.3'; }\ndeclare function createServer(c: Cfg): void;\n",
		},
		{
			name: "shadowed_named_import_by_function",
			file: "srv/tls.js",
			head: "import { createServer } from 'https';\nfunction createServer(o) { return o; }\nexport const s = createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "shadowed_module_by_local_const",
			file: "srv/tls.js",
			head: "import tls from 'node:tls';\nfunction fake() {\n  const tls = { createServer: (o) => o };\n  return tls.createServer({ minVersion: 'TLSv1.3' });\n}\n",
		},
		{
			name: "shadowed_module_by_reassignment",
			file: "srv/tls.js",
			head: "let https = require('https');\nhttps = { createServer: (o) => o };\nexport const s = https.createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "shadowed_module_by_method_overwrite",
			file: "srv/tls.js",
			head: "const https = require('https');\nhttps.createServer = (o) => o;\nexport const s = https.createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "shadowed_by_function_param",
			file: "srv/tls.js",
			head: "import https from 'node:https';\nexport function make(https) {\n  return https.createServer({ minVersion: 'TLSv1.3' });\n}\n",
		},
		{
			name: "shadowed_by_arrow_single_param",
			file: "srv/tls.js",
			head: "import https from 'node:https';\nexport const make = https => https.createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "shadowed_by_ts_typed_param",
			file: "srv/tls.ts",
			head: "import https from 'node:https';\nexport function make(https: any, opt?: string) {\n  return https.createServer({ minVersion: 'TLSv1.3' });\n}\n",
		},
		{
			name: "shadowed_by_ts_class_method_param",
			file: "srv/tls.ts",
			head: "import https from 'node:https';\nexport class Svc {\n  init(https: any) { return https.createServer({ minVersion: 'TLSv1.3' }); }\n}\n",
		},
		{
			name: "shadowed_by_catch_clause",
			file: "srv/tls.js",
			head: "import https from 'node:https';\ntry { throw new Error(); } catch (https) { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "shadowed_by_for_of_loop",
			file: "srv/tls.js",
			head: "import https from 'node:https';\nfor (const https of [{}]) { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "block_scoped_require_used_out_of_scope",
			file: "srv/tls.js",
			head: "function init() { const https = require('https'); }\nexport function start() { return https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "shadowed_const_version_param",
			file: "srv/tls.js",
			head: "import https from 'https';\nconst VER = 'TLSv1.3';\nexport function make(VER) { return https.createServer({ minVersion: VER }); }\n",
		},
		{
			name: "dead_branch_if_false",
			file: "srv/tls.js",
			head: "import https from 'https';\nif (false) { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_if_zero",
			file: "srv/tls.js",
			head: "import https from 'https';\nif (0) { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_if_null",
			file: "srv/tls.js",
			head: "import https from 'https';\nif (null) { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_if_undefined",
			file: "srv/tls.js",
			head: "import https from 'https';\nif (undefined) { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_if_empty_string",
			file: "srv/tls.js",
			head: "import https from 'https';\nif ('') { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_if_not_true",
			file: "srv/tls.js",
			head: "import https from 'https';\nif (!true) { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_if_parens_false",
			file: "srv/tls.js",
			head: "import https from 'https';\nif ((false)) { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_else_after_true",
			file: "srv/tls.js",
			head: "import https from 'https';\nif (true) {} else { https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "template_substitution_spoof",
			file: "srv/tls.js",
			head: "import https from 'https';\nconst v = 3;\nhttps.createServer({ minVersion: `TLSv1.${v}` });\n",
		},
		{
			name: "multiline_nested_template_spoof",
			file: "srv/tls.js",
			head: "import https from 'https';\nconst note = `\n${`https.createServer({ minVersion: 'TLSv1.3' })`}\n`;\nexport default note;\n",
		},
		{
			name: "syntax_error_rejected",
			file: "srv/tls.ts",
			head: "import https from 'https';\nhttps.createServer({ minVersion: 'TLSv1.3' }\n",
		},
		{
			name: "mixed_tlsv13_and_legacy_tlsv12_rejected",
			file: "srv/tls.js",
			head: "import https from 'https';\nhttps.createServer({ minVersion: 'TLSv1.3' });\nhttps.createServer({ minVersion: 'TLSv1.2' });\n",
		},
		{
			name: "valid_context_plus_shadowed_call_pair_only",
			file: "srv/tls.js",
			head: "import https from 'https';\nhttps.get('https://example.com');\nfunction decoy(https) { return https.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "https_default_min_version_noop_rejected",
			file: "srv/tls.js",
			head: "import https from 'node:https';\nhttps.DEFAULT_MIN_VERSION = 'TLSv1.3';\n",
		},
		{
			name: "tls_default_min_version_bogus_with_detached_opts",
			file: "srv/tls.js",
			head: "import tls from 'node:tls';\ntls.DEFAULT_MIN_VERSION = 'bogus';\nexport const opts = { minVersion: 'TLSv1.3' };\n",
		},
		{
			name: "shadowed_require_function_hoisted",
			file: "srv/tls.js",
			head: "const tls = require('tls');\ntls.createServer({ minVersion: 'TLSv1.3' });\nfunction require() { return {}; }\n",
		},
		{
			name: "shadowed_require_param_inline",
			file: "srv/tls.js",
			head: "export const f = (require) => require('https').createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "dead_branch_while_false",
			file: "srv/tls.js",
			head: "import tls from 'node:tls';\nwhile (false) { tls.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_for_false",
			file: "srv/tls.js",
			head: "import tls from 'node:tls';\nfor (let i = 0; false; i++) { tls.createServer({ minVersion: 'TLSv1.3' }); }\n",
		},
		{
			name: "dead_branch_ternary_false",
			file: "srv/tls.js",
			head: "import tls from 'node:tls';\nexport const s = false ? tls.createServer({ minVersion: 'TLSv1.3' }) : null;\n",
		},
		{
			name: "dead_branch_and_false_or_true",
			file: "srv/tls.js",
			head: "import tls from 'node:tls';\nfalse && tls.createServer({ minVersion: 'TLSv1.3' });\ntrue || tls.createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "ts_abstract_class_shadows_tls",
			file: "srv/tls.ts",
			head: "import tls from 'node:tls';\nabstract class tls {}\ntls.createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "ts_enum_shadows_tls",
			file: "srv/tls.ts",
			head: "import tls from 'node:tls';\nenum tls { A }\ntls.createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "for_of_rebinds_tls",
			file: "srv/tls.js",
			head: "import tls from 'node:tls';\nfor (tls of [fake]) {}\ntls.createServer({ minVersion: 'TLSv1.3' });\n",
		},
	}

	for _, tc := range tlsRejects {
		t.Run("tls_reject_"+tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation(tc.file, tlsBase, []byte(tc.head), []model.RuleID{policy.RuleTLSVersion}, hybrid); msg == "" {
				t.Fatalf("expected %s to fail closed, but it verified", tc.name)
			}
		})
	}

	kexValidCases := []struct {
		name string
		file string
		head string
	}{
		{
			name: "destructured_named_createServer",
			file: "srv/kex.mjs",
			head: "import { createServer } from 'node:tls';\nexport const s = createServer({ minVersion: 'TLSv1.3' });\n",
		},
		{
			name: "new_https_Agent",
			file: "srv/kex.js",
			head: "import https from 'https';\nexport const a = new https.Agent({ keepAlive: true });\n",
		},
		{
			name: "new_imported_Agent",
			file: "srv/kex.ts",
			head: "import { Agent } from 'node:https';\nexport const a = new Agent({ keepAlive: true });\n",
		},
		{
			name: "new_tls_TLSSocket",
			file: "srv/kex.cjs",
			head: "const tls = require('tls');\nmodule.exports = (s) => new tls.TLSSocket(s, {});\n",
		},
		{
			name: "default_min_version_set",
			file: "srv/kex.js",
			head: "const tls = require('node:tls');\ntls.DEFAULT_MIN_VERSION = 'TLSv1.3';\n",
		},
	}

	for _, tc := range kexValidCases {
		t.Run("kex_accept_"+tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation(tc.file, kexBase, []byte(tc.head), []model.RuleID{policy.RuleTLSKEX}, hybrid); msg != "" {
				t.Fatalf("expected %s to verify, got: %s", tc.name, msg)
			}
		})
	}

	kexRejects := []struct {
		name string
		head string
	}{
		{
			name: "shadowed_https_param",
			head: "import https from 'https';\nexport function make(https) { return https.createServer({}); }\n",
		},
		{
			name: "dead_branch_tls_context",
			head: "if (false) { const https = require('https'); https.createServer({}); }\n",
		},
		{
			name: "dead_branch_hybrid_ecdhCurve",
			head: "if (false) { const x = { ecdhCurve: 'X25519MLKEM768' }; }\n",
		},
		{
			name: "default_min_version_null_gutted",
			head: "const tls = require('tls');\ntls.DEFAULT_MIN_VERSION = null;\n",
		},
		{
			name: "shadowed_destructured_connect",
			head: "const { connect } = require('tls');\nfunction f(connect) { return connect(443); }\n",
		},
	}

	for _, tc := range kexRejects {
		t.Run("kex_reject_"+tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("srv/kex.js", kexBase, []byte(tc.head), []model.RuleID{policy.RuleTLSKEX}, hybrid); msg == "" {
				t.Fatalf("expected %s to fail closed, but it verified", tc.name)
			}
		})
	}

	asymRejects := []struct {
		name string
		file string
		head string
	}{
		{
			name: "mldsa_param_shadow_sign",
			file: "app/sign.js",
			head: "export function run(sign) { return sign('ML-DSA-65'); }\n",
		},
		{
			name: "mldsa_in_dead_branch",
			file: "app/sign.ts",
			head: "import crypto from 'node:crypto';\nif (false) { crypto.generateKeyPairSync('ml-dsa-65'); }\n",
		},
		{
			name: "rsa_4096_in_dead_branch",
			file: "app/sign.js",
			head: "if (0) { crypto.generateKeyPairSync('rsa', { modulusLength: 4096 }); }\n",
		},
		{
			name: "jwt_mldsa_in_dead_branch",
			file: "app/jwt.ts",
			head: "if (!true) { const opts = { algorithm: 'ML-DSA-65' }; }\n",
		},
		{
			name: "param_shadowed_const_modulus",
			file: "app/rsa.js",
			head: "const BITS = 4096;\nexport function gen(BITS) { return { modulusLength: BITS }; }\n",
		},
		{
			name: "mldsa_param_shadow_crypto_member",
			file: "app/sign.js",
			head: "import crypto from 'node:crypto';\nexport function run(crypto) { return crypto.generateKeyPairSync('ML-DSA-87'); }\n",
		},
		{
			name: "mldsa_fake_object_sign",
			file: "app/sign.js",
			head: "const fake = {};\nfake.sign('ML-DSA-87');\n",
		},
	}

	for _, tc := range asymRejects {
		t.Run("asym_reject_"+tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation(tc.file, asymBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
				t.Fatalf("expected %s to fail closed, but it verified", tc.name)
			}
		})
	}

	asymAccepts := []struct {
		name string
		file string
		head string
	}{
		{
			name: "named_import_node_crypto_generateKeyPairSync",
			file: "app/sign.mjs",
			head: "import { generateKeyPairSync } from 'node:crypto';\nexport const kp = generateKeyPairSync('ml-dsa-87');\n",
		},
		{
			name: "named_import_jose_importPKCS8",
			file: "app/jwt.mjs",
			head: "import { importPKCS8 } from 'jose';\nexport const k = importPKCS8(pem, 'ML-DSA-65');\n",
		},
		{
			name: "named_import_jose_SignJWT_chain",
			file: "app/jwt.ts",
			head: "import { SignJWT } from 'jose';\nexport const tok = new SignJWT({}).setProtectedHeader({ alg: 'ML-DSA-87' });\n",
		},
		{
			name: "destructured_aliased_require_crypto",
			file: "app/sign.cjs",
			head: "const { generateKeyPairSync: gen } = require('node:crypto');\nmodule.exports = gen('ml-dsa-65');\n",
		},
		{
			name: "named_import_subtle_webcrypto",
			file: "app/webcrypto.mjs",
			head: "import { subtle } from 'node:crypto';\nexport const k = subtle.generateKey({ name: 'ML-DSA-65' }, true, ['sign']);\n",
		},
	}

	for _, tc := range asymAccepts {
		t.Run("asym_accept_"+tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation(tc.file, asymBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
				t.Fatalf("expected %s to verify, got: %s", tc.name, msg)
			}
		})
	}
}

func TestMinifiedJSWithTLSAndConstsLinearPerformance(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	var multiSB strings.Builder
	multiSB.WriteString("import https from 'node:https';\nconst TLS_VER = 'TLSv1.' + '3';\n")
	for i := 1; i <= 320; i++ {
		fmt.Fprintf(&multiSB, "const K%d = %d + 1;\nfunction f%d(a, b) {\n  const x = a + b * K%d;\n  if (x > 10) { return { k: x, s: 'v%d' }; }\n  return { k: x, s: 't%d' };\n}\n", i, i, i, i, i, i)
	}
	multiSB.WriteString("export const srv = https.createServer({ minVersion: TLS_VER });\n")

	multiLine := []byte(multiSB.String())
	minified := []byte(strings.ReplaceAll(multiSB.String(), "\n", " "))

	multiStart := time.Now()
	var multiAssets []model.Asset
	multiFP, _ := scanner.ScanFileBytes("srv/bundle.js", multiLine, hybrid, &multiAssets)
	multiElapsed := time.Since(multiStart)

	oneStart := time.Now()
	var oneAssets []model.Asset
	oneFP, _ := scanner.ScanFileBytes("srv/bundle.min.js", minified, hybrid, &oneAssets)
	oneElapsed := time.Since(oneStart)

	if !multiFP.TLS.HasTLS13 || !oneFP.TLS.HasTLS13 || len(oneFP.Findings) != 0 {
		t.Fatalf("expected positive HasTLS13=true and 0 findings, got multi=%+v one=%+v", multiFP.TLS, oneFP.TLS)
	}
	ratioLimit := max(3*multiElapsed, 250*time.Millisecond)
	if oneElapsed > ratioLimit || oneElapsed > 4*time.Second {
		t.Fatalf("minified JS with consts/TLS took %v vs multi-line %v (limit <=%v)", oneElapsed, multiElapsed, ratioLimit)
	}
}
