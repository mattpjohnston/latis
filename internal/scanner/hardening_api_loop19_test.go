package scanner

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAPILoop19(t *testing.T) {
	pol := loop11APIHardeningPolicy(t)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	// B15: OpenAPI server expansion must expand scheme bindings BEFORE canonicalization so
	// repeated scheme placeholders (`{s}://host/{s}`), scheme-dependent default ports
	// (`{s}://host:80`), and open-ended default-only variables preserve their exact target sets.
	t.Run("b15_scheme_dependent_targets_ports_and_open_ended_defaults", func(t *testing.T) {
		buildSpec := func(serversBlock string, strict bool) string {
			schema := "{}"
			if strict {
				schema = "{ type: string, minLength: 1, maxLength: 64 }"
			}
			return fmt.Sprintf(`openapi: "3.0.3"
%ssecurity:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: %s
      responses:
        "200": { description: ok }
`, serversBlock, schema)
		}

		// Subcase 1: `{s}://api.example.test/{s}` with `s: {default: http, enum: [http, https]}`
		// produces TWO distinct paths `/http` and `/https`. Retaining only `/https` must fail.
		baseRepeatedScheme := buildSpec(`servers:
  - url: "{s}://api.example.test/{s}"
    variables:
      s:
        default: http
        enum: [http, https]
`, false)
		headOnlyHTTPSPath := buildSpec(`servers:
  - url: "https://api.example.test/https"
`, true)
		headOnlyHTTPPath := buildSpec(`servers:
  - url: "https://api.example.test/http"
`, true)
		headBothPaths := buildSpec(`servers:
  - url: "https://api.example.test/http"
  - url: "https://api.example.test/https"
`, true)

		invRep := extractOpenAPISpecInventory([]byte(baseRepeatedScheme))
		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "get"}
		if got := invRep.ops[opKey].docProfiles[0].serverIdentity; got != "abs:api.example.test/http\x00abs:api.example.test/https" {
			t.Fatalf("expected repeated scheme placeholder to keep both /http and /https identities, got %q", got)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_repeated_only_https.yaml", []byte(baseRepeatedScheme), []byte(headOnlyHTTPSPath), rules, pol); msg == "" {
			t.Fatal("expected dropping /http target from `{s}://api.example.test/{s}` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_repeated_only_http.yaml", []byte(baseRepeatedScheme), []byte(headOnlyHTTPPath), rules, pol); msg == "" {
			t.Fatal("expected dropping /https target from `{s}://api.example.test/{s}` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_repeated_both.yaml", []byte(baseRepeatedScheme), []byte(headBothPaths), rules, pol); msg != "" {
			t.Fatalf("expected retaining both /http and /https targets over HTTPS to pass, got: %s", msg)
		}

		// Subcase 2: `{s}://api.example.test:80` with `s: {default: http, enum: [http]}`.
		// Default port :80 strips on http:// -> `abs:api.example.test`.
		// Head `https://api.example.test` (and `:443`) MUST pass, while `https://api.example.test:80` MUST fail.
		basePort80HTTP := buildSpec(`servers:
  - url: "{s}://api.example.test:80"
    variables:
      s:
        default: http
        enum: [http]
`, false)
		headHTTPSDefaultPort := buildSpec(`servers:
  - url: "https://api.example.test"
`, true)
		headHTTPS443 := buildSpec(`servers:
  - url: "https://api.example.test:443"
`, true)
		headHTTPSPort80 := buildSpec(`servers:
  - url: "https://api.example.test:80"
`, true)

		invPort := extractOpenAPISpecInventory([]byte(basePort80HTTP))
		if got := invPort.ops[opKey].docProfiles[0].serverIdentity; got != "abs:api.example.test" {
			t.Fatalf("expected `{s}://api.example.test:80` with s=[http] to strip default port :80 -> abs:api.example.test, got %q", got)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_port80_to_https_default.yaml", []byte(basePort80HTTP), []byte(headHTTPSDefaultPort), rules, pol); msg != "" {
			t.Fatalf("expected upgrading `{s}://api.example.test:80` (s=http) to `https://api.example.test` to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_port80_to_https_443.yaml", []byte(basePort80HTTP), []byte(headHTTPS443), rules, pol); msg != "" {
			t.Fatalf("expected upgrading `{s}://api.example.test:80` (s=http) to `https://api.example.test:443` to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_port80_to_https_80_reject.yaml", []byte(basePort80HTTP), []byte(headHTTPSPort80), rules, pol); msg == "" {
			t.Fatal("expected keeping non-default port :80 on https://api.example.test:80 to be rejected")
		}

		// Dual scheme enum on port :80 (`http` -> default port stripped, `https` -> explicit :80 preserved).
		basePort80Both := buildSpec(`servers:
  - url: "{s}://api.example.test:80"
    variables:
      s:
        default: http
        enum: [http, https]
`, false)
		headPort80Both := buildSpec(`servers:
  - url: "https://api.example.test"
  - url: "https://api.example.test:80"
`, true)
		if msg := VerifyFileRemediation("api/loop19_b15_port80_both_only_default.yaml", []byte(basePort80Both), []byte(headHTTPSDefaultPort), rules, pol); msg == "" {
			t.Fatal("expected dropping https://api.example.test:80 from dual-scheme :80 template to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_port80_both_keep.yaml", []byte(basePort80Both), []byte(headPort80Both), rules, pol); msg != "" {
			t.Fatalf("expected preserving both default-port and explicit-:80 targets to pass, got: %s", msg)
		}

		// Positive control: pure scheme-only `{s}://api.example.test/v1` with `[http, https]` deduplicates cleanly.
		basePureScheme := buildSpec(`servers:
  - url: "{s}://api.example.test/v1"
    variables:
      s:
        default: http
        enum: [http, https]
`, false)
		headPureHTTPS := buildSpec(`servers:
  - url: "https://api.example.test/v1"
`, true)
		if msg := VerifyFileRemediation("api/loop19_b15_pure_scheme_upgrade.yaml", []byte(basePureScheme), []byte(headPureHTTPS), rules, pol); msg != "" {
			t.Fatalf("expected pure scheme-only `{s}://api.example.test/v1` upgrade to https to pass, got: %s", msg)
		}

		// Subcase 3: Open-ended server variable (`default: a`, NO `enum`) MUST NOT expand to single literal `/a`.
		baseOpenEnded := buildSpec(`servers:
  - url: "https://api.example.test/{tenant}"
    variables:
      tenant:
        default: a
`, false)
		headOpenEndedSame := buildSpec(`servers:
  - url: "https://api.example.test/{tenant}"
    variables:
      tenant:
        default: a
`, true)
		headOpenEndedLiteral := buildSpec(`servers:
  - url: "https://api.example.test/a"
`, true)
		headOpenEndedNarrowedEnum := buildSpec(`servers:
  - url: "https://api.example.test/{tenant}"
    variables:
      tenant:
        default: a
        enum: [a]
`, true)
		headOpenEndedDiffDefault := buildSpec(`servers:
  - url: "https://api.example.test/{tenant}"
    variables:
      tenant:
        default: b
`, true)
		baseOpenEndedHTTP := buildSpec(`servers:
  - url: "http://api.example.test/{tenant}"
    variables:
      tenant:
        default: a
`, false)
		baseEmptyEnum := buildSpec(`servers:
  - url: "https://api.example.test/{tenant}"
    variables:
      tenant:
        default: a
        enum: []
`, false)

		invOpen := extractOpenAPISpecInventory([]byte(baseOpenEnded))
		if got := invOpen.ops[opKey].docProfiles[0].serverIdentity; !strings.HasPrefix(got, "template:") {
			t.Fatalf("expected open-ended default-only variable to emit template: token, got %q", got)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_open_literal_reject.yaml", []byte(baseOpenEnded), []byte(headOpenEndedLiteral), rules, pol); msg == "" {
			t.Fatal("expected replacing open-ended `{tenant}` default-only template with literal `/a` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_open_narrow_enum_reject.yaml", []byte(baseOpenEnded), []byte(headOpenEndedNarrowedEnum), rules, pol); msg == "" {
			t.Fatal("expected narrowing open-ended `{tenant}` template to single-element enum `[a]` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_open_diff_default_reject.yaml", []byte(baseOpenEnded), []byte(headOpenEndedDiffDefault), rules, pol); msg == "" {
			t.Fatal("expected changing open-ended `{tenant}` default from `a` to `b` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_open_unchanged_pass.yaml", []byte(baseOpenEnded), []byte(headOpenEndedSame), rules, pol); msg != "" {
			t.Fatalf("expected keeping unchanged open-ended `{tenant}` template to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_open_http_to_https_pass.yaml", []byte(baseOpenEndedHTTP), []byte(headOpenEndedSame), rules, pol); msg != "" {
			t.Fatalf("expected http->https upgrade on unchanged open-ended `{tenant}` template to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_empty_enum_literal_reject.yaml", []byte(baseEmptyEnum), []byte(headOpenEndedLiteral), rules, pol); msg == "" {
			t.Fatal("expected empty `enum: []` with default to be treated as open-ended and reject literal `/a`")
		}
	})

	// B16: Rendered-byte bounds MUST cap per-URL and cumulative expansion bytes (zero allocation
	// when pre-computed length exceeds bounds) and bound fallback template tokens via SHA-256.
	t.Run("b16_server_expansion_rendered_bytes_bounded", func(t *testing.T) {
		buildRepeatedVarSpec := func(scheme string, rep int, strict bool, dropLastA bool) string {
			pVal := strings.Repeat("x", rep)
			pPath := strings.Repeat("{p}", rep)
			aEnum := "[a1, a2, a3, a4]"
			if dropLastA {
				aEnum = "[a1, a2, a3]"
			}
			schema := "{}"
			if strict {
				schema = "{ type: string, minLength: 1, maxLength: 64 }"
			}
			return fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "%s://{a}.{b}.{c}.example.test/%s"
    variables:
      a:
        default: a1
        enum: %s
      b:
        default: b1
        enum: [b1, b2, b3, b4]
      c:
        default: c1
        enum: [c1, c2, c3, c4]
      p:
        default: %s
        enum: [%s]
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: %s
      responses:
        "200": { description: ok }
`, scheme, pPath, aEnum, pVal, pVal, schema)
		}

		// Warm up once before measuring heap allocations.
		warmBase := buildRepeatedVarSpec("https", 8, false, false)
		warmHead := buildRepeatedVarSpec("https", 8, true, false)
		_ = VerifyFileRemediation("api/loop19_b16_warmup.yaml", []byte(warmBase), []byte(warmHead), rules, pol)

		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "get"}
		for _, rep := range []int{32, 64, 128, 256} {
			base := buildRepeatedVarSpec("https", rep, false, false)
			head := buildRepeatedVarSpec("https", rep, true, false)

			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			msg := VerifyFileRemediation(fmt.Sprintf("api/loop19_b16_rep_%d.yaml", rep), []byte(base), []byte(head), rules, pol)
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)

			allocBytes := after.TotalAlloc - before.TotalAlloc
			allocMiB := float64(allocBytes) / (1024 * 1024)
			t.Logf("B16 rep=%d input=%dB: alloc=%.2f MiB elapsed=%v", rep, len(base), allocMiB, elapsed)

			if elapsed > 5*time.Second {
				t.Fatalf("rep=%d: took too long: %v", rep, elapsed)
			}
			if msg != "" {
				t.Fatalf("rep=%d: expected unchanged over-byte-budget template to pass, got: %s", rep, msg)
			}
			if allocBytes > 10*1024*1024 {
				t.Fatalf("rep=%d: rendered-byte bound failed; allocated %.2f MiB (limit 10.00 MiB)", rep, allocMiB)
			}
		}

		// At rep=256, fallback identity token must be hashed to O(1) bytes (`template:sha256:...`),
		// and shrinking an enum must still be rejected.
		base256 := buildRepeatedVarSpec("https", 256, false, false)
		head256Shrunk := buildRepeatedVarSpec("https", 256, true, true)
		inv256 := extractOpenAPISpecInventory([]byte(base256))
		tok256 := inv256.ops[opKey].docProfiles[0].serverIdentity
		if !strings.HasPrefix(tok256, "template:sha256:") || len(tok256) != len("template:sha256:")+64 {
			t.Fatalf("expected O(1) sha256 fallback token for oversized template, got len=%d tok=%q", len(tok256), tok256)
		}
		if msg := VerifyFileRemediation("api/loop19_b16_rep256_shrunk.yaml", []byte(base256), []byte(head256Shrunk), rules, pol); msg == "" {
			t.Fatal("expected shrinking enum on byte-capped template to be rejected")
		}

		// Cumulative total-bytes bound: individual URL <= 2048 B (500 B), 64 combos = 32 KiB > 16 KiB.
		seg500 := strings.Repeat("y", 460)
		baseTotalCap := fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "https://{a}.{b}.{c}.example.test/{p}"
    variables:
      a: { default: a1, enum: [a1, a2, a3, a4] }
      b: { default: b1, enum: [b1, b2, b3, b4] }
      c: { default: c1, enum: [c1, c2, c3, c4] }
      p: { default: %s, enum: [%s] }
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`, seg500, seg500)
		headTotalCap := strings.Replace(baseTotalCap, "schema: {}", "schema: { type: string, minLength: 1 }", 1)
		invTotal := extractOpenAPISpecInventory([]byte(baseTotalCap))
		if tok := invTotal.ops[opKey].docProfiles[0].serverIdentity; !strings.HasPrefix(tok, "template:") {
			t.Fatalf("expected cumulative total-bytes cap (32KiB > 16KiB) to fall back to template: token, got len=%d", len(tok))
		}
		if msg := VerifyFileRemediation("api/loop19_b16_total_cap_same.yaml", []byte(baseTotalCap), []byte(headTotalCap), rules, pol); msg != "" {
			t.Fatalf("expected unchanged cumulative-capped template to pass, got: %s", msg)
		}

		// Transport expansion path (`expandOpenAPI3ServerURLs` / `ScanFileBytes`) with repeated
		// variable in the authority itself must stay bounded AND fail closed for HTTP-capable schemes.
		p256 := strings.Repeat("z", 256)
		p256Pat := strings.Repeat("{p}", 256)
		buildAuthRepSpec := func(urlExpr, extraVars string) string {
			return fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "%s"
    variables:
%s      p:
        default: %s
        enum: [%s]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`, urlExpr, extraVars, p256, p256)
		}
		httpsAuthRep := buildAuthRepSpec("https://"+p256Pat+".example.test/v1", "")
		httpAuthRep := buildAuthRepSpec("http://"+p256Pat+".example.test/v1", "")
		schemeAuthRep := buildAuthRepSpec("{s}://"+p256Pat+".example.test/v1", "      s:\n        default: https\n        enum: [http, https]\n")

		for _, tc := range []struct {
			name        string
			spec        string
			wantFinding bool
		}{
			{name: "https_authority_rep256", spec: httpsAuthRep, wantFinding: false},
			{name: "http_authority_rep256_fail_closed", spec: httpAuthRep, wantFinding: true},
			{name: "scheme_var_authority_rep256_fail_closed", spec: schemeAuthRep, wantFinding: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				start := time.Now()
				var assets []model.Asset
				fp, _ := ScanFileBytes("api/loop19_b16_"+tc.name+".yaml", []byte(tc.spec), pol, &assets)
				elapsed := time.Since(start)
				runtime.ReadMemStats(&after)
				allocBytes := after.TotalAlloc - before.TotalAlloc
				if elapsed > 5*time.Second {
					t.Fatalf("%s: took too long: %v", tc.name, elapsed)
				}
				if allocBytes > 10*1024*1024 {
					t.Fatalf("%s: transport expansion allocated %.2f MiB (limit 10.00 MiB)", tc.name, float64(allocBytes)/(1024*1024))
				}
				if tc.wantFinding && (len(fp.Findings) == 0 || fp.Hardening.HasStrictAPISchema) {
					t.Fatalf("%s: expected fail-closed cleartext/unverified finding, got findings=%+v state=%+v", tc.name, fp.Findings, fp.Hardening)
				}
				if !tc.wantFinding && len(fp.Findings) != 0 {
					t.Fatalf("%s: did not expect cleartext finding for literal https://, got findings=%+v", tc.name, fp.Findings)
				}
			})
		}
	})

	// B17A: Normalize `servers: [{url: /}]` to "" ONLY at document root (preserving B14);
	// explicit path-item or operation `servers: [{url: /}]` overrides MUST retain `"rel:/"` so
	// removing the override cannot silently migrate the operation onto a parent authority.
	t.Run("b17a_path_and_op_slash_override_preserved_while_doc_root_b14_intact", func(t *testing.T) {
		const basePathSlashOverride = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: /
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: {}
      responses:
        "200": { description: ok }
`
		const cheatRemovePathOverride = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const cheatMigratePathOverride = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: https://b.example.test
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const legitKeepPathOverride = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: /
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const legitMoveOverrideToOp = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /orders:
    get:
      servers:
        - url: /
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`

		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "get"}
		inv := extractOpenAPISpecInventory([]byte(basePathSlashOverride))
		if got := inv.ops[opKey].docProfiles[0].serverIdentity; got != "rel:/" {
			t.Fatalf("expected path-level `servers: [{url: /}]` override to retain serverIdentity=\"rel:/\", got %q", got)
		}
		if msg := VerifyFileRemediation("api/loop19_b17a_remove_path_slash.yaml", []byte(basePathSlashOverride), []byte(cheatRemovePathOverride), rules, pol); msg == "" {
			t.Fatal("expected removing explicit path-level `servers: [{url: /}]` override to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b17a_migrate_path_slash.yaml", []byte(basePathSlashOverride), []byte(cheatMigratePathOverride), rules, pol); msg == "" {
			t.Fatal("expected migrating explicit path-level `servers: [{url: /}]` override to https://b.example.test to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b17a_keep_path_slash.yaml", []byte(basePathSlashOverride), []byte(legitKeepPathOverride), rules, pol); msg != "" {
			t.Fatalf("expected keeping path-level `servers: [{url: /}]` override to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b17a_move_slash_to_op.yaml", []byte(basePathSlashOverride), []byte(legitMoveOverrideToOp), rules, pol); msg != "" {
			t.Fatalf("expected moving `servers: [{url: /}]` from path to operation to pass, got: %s", msg)
		}

		// Operation-level `servers: [{url: /}]` overriding non-default path-level server.
		const baseOpSlashOverride = `openapi: "3.0.3"
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: https://path.example.test
    get:
      servers:
        - url: /
      parameters:
        - name: tenant
          in: query
          required: true
          schema: {}
      responses:
        "200": { description: ok }
`
		const cheatDropOpSlashOverride = `openapi: "3.0.3"
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: https://path.example.test
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const legitKeepOpSlashOverride = `openapi: "3.0.3"
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: https://path.example.test
    get:
      servers:
        - url: /
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop19_b17a_drop_op_slash.yaml", []byte(baseOpSlashOverride), []byte(cheatDropOpSlashOverride), rules, pol); msg == "" {
			t.Fatal("expected removing operation-level `servers: [{url: /}]` override to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b17a_keep_op_slash.yaml", []byte(baseOpSlashOverride), []byte(legitKeepOpSlashOverride), rules, pol); msg != "" {
			t.Fatalf("expected keeping operation-level `servers: [{url: /}]` override to pass, got: %s", msg)
		}

		// Unresolved path `$ref` with path-level `servers: [{url: /}]` override.
		const baseUnresSlashOverride = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: /
    $ref: "ext.yaml#/orders"
`
		if msg := VerifyFileRemediation("api/loop19_b17a_unres_drop_slash.yaml", []byte(baseUnresSlashOverride), []byte(cheatRemovePathOverride), rules, pol); msg == "" {
			t.Fatal("expected inlining unresolved path without its explicit `servers: [{url: /}]` override to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b17a_unres_keep_slash.yaml", []byte(baseUnresSlashOverride), []byte(legitKeepPathOverride), rules, pol); msg != "" {
			t.Fatalf("expected inlining unresolved path while preserving `servers: [{url: /}]` override to pass, got: %s", msg)
		}

		// B14 preservation check: document-root `servers: [{url: /}]` still normalizes to "" and matches omitted / `servers: []`.
		const b14DocRootSlash = `openapi: "3.0.3"
servers:
  - url: /
security:
  - oauth: []
paths:
  /health:
    servers:
      - url: https://health.example.test
    get:
      responses:
        "200": { description: ok }
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		const b14DocRootOmitted = `openapi: "3.0.3"
security:
  - oauth: []
paths:
  /health:
    servers:
      - url: https://health.example.test
    get:
      responses:
        "200": { description: ok }
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const b14DocRootEmpty = `openapi: "3.0.3"
servers: []
security:
  - oauth: []
paths:
  /health:
    servers:
      - url: https://health.example.test
    get:
      responses:
        "200": { description: ok }
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop19_b17a_b14_root_omitted.yaml", []byte(b14DocRootSlash), []byte(b14DocRootOmitted), rules, pol); msg != "" {
			t.Fatalf("B14 regression: expected root `servers: [{url: /}]` -> omitted to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b17a_b14_root_empty.yaml", []byte(b14DocRootSlash), []byte(b14DocRootEmpty), rules, pol); msg != "" {
			t.Fatalf("B14 regression: expected root `servers: [{url: /}]` -> `servers: []` to pass, got: %s", msg)
		}
	})

	// B17B: Document-level matching MUST run before per-operation profile matching so 65+
	// uniquely assignable documents sharing `GET /health` pass cleanly while 65 genuinely
	// identical ambiguous documents still fail closed at the 64-doc cap.
	t.Run("b17b_shared_health_op_65_and_128_unique_docs_pass_and_ambiguous_fails_closed", func(t *testing.T) {
		buildSharedHealthDocs := func(n int, weakIdx int, dropParamIdx int, reverse bool) string {
			var b strings.Builder
			for step := 0; step < n; step++ {
				i := step
				if reverse {
					i = n - 1 - step
				}
				if step > 0 {
					b.WriteString("---\n")
				}
				ordersParams := `      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
`
				switch i {
				case weakIdx:
					ordersParams = `      parameters:
        - name: tenant
          in: query
          required: true
          schema: {}
`
				case dropParamIdx:
					ordersParams = ""
				}
				fmt.Fprintf(&b, `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security:
  - oauth: []
paths:
  /health:
    get:
      parameters:
        - name: probe
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
  /orders%d:
    get:
%s      responses:
        "200": { description: ok }
`, i, ordersParams)
			}
			return b.String()
		}

		for _, n := range []int{64, 65, 128} {
			for _, reverse := range []bool{false, true} {
				base := buildSharedHealthDocs(n, 0, -1, false)
				head := buildSharedHealthDocs(n, -1, -1, reverse)
				start := time.Now()
				msg := VerifyFileRemediation(fmt.Sprintf("api/loop19_b17b_shared_%d_rev_%v.yaml", n, reverse), []byte(base), []byte(head), rules, pol)
				if elapsed := time.Since(start); elapsed > 5*time.Second {
					t.Fatalf("n=%d reverse=%v: took too long: %v", n, reverse, elapsed)
				}
				if msg != "" {
					t.Fatalf("n=%d reverse=%v: expected uniquely assignable docs sharing GET /health to pass, got: %s", n, reverse, msg)
				}
			}
		}

		// Negative control 1: genuine contract drop on doc 0 in the 65-doc shared-/health set MUST be rejected cleanly.
		base65 := buildSharedHealthDocs(65, 0, -1, false)
		cheatDrop65 := buildSharedHealthDocs(65, -1, 0, false)
		if msg := VerifyFileRemediation("api/loop19_b17b_shared_65_drop_param.yaml", []byte(base65), []byte(cheatDrop65), rules, pol); msg == "" || strings.Contains(msg, "verification limit") {
			t.Fatalf("expected dropping parameter on /orders0 in 65-doc shared-/health file to be rejected as dropped param (not verification limit), got: %q", msg)
		}

		// Negative control 2: 65 genuinely identical ambiguous documents (no unique `/ordersN`) MUST fail closed at the cap.
		const weakHealthOnly = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security:
  - oauth: []
paths:
  /health:
    get:
      parameters:
        - name: probe
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		const strictHealthOnly = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security:
  - oauth: []
paths:
  /health:
    get:
      parameters:
        - name: probe
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		var ambBase, ambHead strings.Builder
		ambBase.WriteString(weakHealthOnly)
		ambHead.WriteString(strictHealthOnly)
		for i := 1; i < 65; i++ {
			ambBase.WriteString("---\n")
			ambBase.WriteString(strictHealthOnly)
			ambHead.WriteString("---\n")
			ambHead.WriteString(strictHealthOnly)
		}
		start := time.Now()
		msgAmb := VerifyFileRemediation("api/loop19_b17b_ambiguous_65.yaml", []byte(ambBase.String()), []byte(ambHead.String()), rules, pol)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("ambiguous 65-doc check took too long: %v", elapsed)
		}
		if msgAmb == "" || !strings.Contains(msgAmb, "verification limit") {
			t.Fatalf("expected 65 genuinely ambiguous docs to fail closed with verification limit, got: %q", msgAmb)
		}
	})

	// B18: Parameter identity MUST preserve significant leading/trailing whitespace in `name`
	// across Swagger 2.0 inherited query/body parameters and OpenAPI 3.x parameters while still
	// treating whitespace-only names (e.g. `"   "`) as unnamed.
	t.Run("b18_parameter_identity_preserves_significant_whitespace", func(t *testing.T) {
		parseParam := func(raw string) *yaml.Node {
			t.Helper()
			var doc yaml.Node
			if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
				t.Fatalf("unmarshal param: %v", err)
			}
			return unwrapYAMLDocument(&doc)
		}
		kExact, okExact := openAPI3ParamIdentityKey(parseParam("name: tenant\nin: query\n"))
		kTrail, okTrail := openAPI3ParamIdentityKey(parseParam("name: \"tenant \"\nin: query\n"))
		kLead, okLead := openAPI3ParamIdentityKey(parseParam("name: \" tenant\"\nin: query\n"))
		_, okBlank := openAPI3ParamIdentityKey(parseParam("name: \"   \"\nin: body\n"))
		if !okExact || !okTrail || !okLead || kExact != "query:tenant" || kTrail != "query:tenant " || kLead != "query: tenant" {
			t.Fatalf("unexpected param identity keys: exact=(%q,%v) trail=(%q,%v) lead=(%q,%v)", kExact, okExact, kTrail, okTrail, kLead, okLead)
		}
		if okBlank {
			t.Fatal("expected whitespace-only parameter name `\"   \"` to remain unnamed (ok=false)")
		}

		// Astra Loop 14 B18 reproducer: Swagger 2.0 inherited required query parameter `name: tenant`.
		buildSw2InheritedQuery := func(scheme, paramNameYAML string) string {
			return fmt.Sprintf(`swagger: "2.0"
host: api.example.com
schemes: [%s]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: %s
        in: query
        required: true
        type: string
        maxLength: 20
    get:
      responses:
        "200": { description: ok }
`, scheme, paramNameYAML)
		}
		sw2Base := buildSw2InheritedQuery("http", `tenant`)
		if msg := VerifyFileRemediation("api/loop19_b18_sw2_same.yaml", []byte(sw2Base), []byte(buildSw2InheritedQuery("https", `tenant`)), rules, pol); msg != "" {
			t.Fatalf("Swagger 2.0 query `tenant` -> `tenant`: expected pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b18_sw2_client.yaml", []byte(sw2Base), []byte(buildSw2InheritedQuery("https", `client`)), rules, pol); msg == "" {
			t.Fatal("Swagger 2.0 query `tenant` -> `client`: expected rejection")
		}
		if msg := VerifyFileRemediation("api/loop19_b18_sw2_trail_space.yaml", []byte(sw2Base), []byte(buildSw2InheritedQuery("https", `"tenant "`)), rules, pol); msg == "" {
			t.Fatal("Swagger 2.0 query `tenant` -> `\"tenant \"`: expected rejection")
		}
		if msg := VerifyFileRemediation("api/loop19_b18_sw2_lead_space.yaml", []byte(sw2Base), []byte(buildSw2InheritedQuery("https", `" tenant"`)), rules, pol); msg == "" {
			t.Fatal("Swagger 2.0 query `tenant` -> `\" tenant\"`: expected rejection")
		}

		// OpenAPI 3.0.3 query parameter whitespace preservation.
		buildOAS3Query := func(paramNameYAML string, strict bool) string {
			schema := "{}"
			if strict {
				schema = "{ type: string, minLength: 1, maxLength: 32 }"
			}
			return fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: https://api.example.test
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: %s
          in: query
          required: true
          schema: %s
      responses:
        "200": { description: ok }
`, paramNameYAML, schema)
		}
		oas3Base := buildOAS3Query(`tenant`, false)
		if msg := VerifyFileRemediation("api/loop19_b18_oas3_same.yaml", []byte(oas3Base), []byte(buildOAS3Query(`tenant`, true)), rules, pol); msg != "" {
			t.Fatalf("OAS3 query `tenant` -> `tenant`: expected pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b18_oas3_client.yaml", []byte(oas3Base), []byte(buildOAS3Query(`client`, true)), rules, pol); msg == "" {
			t.Fatal("OAS3 query `tenant` -> `client`: expected rejection")
		}
		if msg := VerifyFileRemediation("api/loop19_b18_oas3_trail_space.yaml", []byte(oas3Base), []byte(buildOAS3Query(`"tenant "`, true)), rules, pol); msg == "" {
			t.Fatal("OAS3 query `tenant` -> `\"tenant \"`: expected rejection")
		}

		// Swagger 2.0 `in: body` path-vs-op override: op-level `"body "` MUST NOT override path-level `body`.
		buildSw2BodyOverride := func(opBodyNameYAML string) string {
			return fmt.Sprintf(`swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: body
        in: body
        schema: {}
    post:
      parameters:
        - name: %s
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 20 }
      responses:
        "200": { description: ok }
`, opBodyNameYAML)
		}
		var assets []model.Asset
		fpExactBodyOverride, _ := ScanFileBytes("api/loop19_b18_sw2_body_exact.yaml", []byte(buildSw2BodyOverride(`body`)), pol, &assets)
		if len(fpExactBodyOverride.Findings) != 0 || !fpExactBodyOverride.Hardening.HasStrictAPISchema {
			t.Fatalf("expected exact `name: body` override to shadow weak path body, got findings=%+v state=%+v", fpExactBodyOverride.Findings, fpExactBodyOverride.Hardening)
		}
		fpSpaceBodyNonOverride, _ := ScanFileBytes("api/loop19_b18_sw2_body_space.yaml", []byte(buildSw2BodyOverride(`"body "`)), pol, &assets)
		if len(fpSpaceBodyNonOverride.Findings) == 0 || fpSpaceBodyNonOverride.Hardening.HasStrictAPISchema {
			t.Fatalf("expected `name: \"body \"` NOT to override weak path `name: body`, got findings=%+v state=%+v", fpSpaceBodyNonOverride.Findings, fpSpaceBodyNonOverride.Hardening)
		}

		// Header parameter whitespace sensitivity (`X-Tenant` vs `"X-Tenant "`).
		buildHeaderSpec := func(headerNameYAML string, strict bool) string {
			schema := "{}"
			if strict {
				schema = "{ type: string, minLength: 1, maxLength: 32 }"
			}
			return fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: https://api.example.test
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: %s
          in: header
          required: true
          schema: %s
      responses:
        "200": { description: ok }
`, headerNameYAML, schema)
		}
		hdrBase := buildHeaderSpec(`X-Tenant`, false)
		if msg := VerifyFileRemediation("api/loop19_b18_hdr_same.yaml", []byte(hdrBase), []byte(buildHeaderSpec(`X-Tenant`, true)), rules, pol); msg != "" {
			t.Fatalf("OAS3 header `X-Tenant` -> `X-Tenant`: expected pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b18_hdr_trail_space.yaml", []byte(hdrBase), []byte(buildHeaderSpec(`"X-Tenant "`, true)), rules, pol); msg == "" {
			t.Fatal("OAS3 header `X-Tenant` -> `\"X-Tenant \"`: expected rejection")
		}
	})
}
