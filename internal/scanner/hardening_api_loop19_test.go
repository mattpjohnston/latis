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

		// Subcase 4 (Loop 15 B15): Open-ended template identity MUST preserve placeholder
		// case/position (`{Host}.{host}` != `{host}.{Host}`) and preserve scheme semantics
		// whenever a port remains symbolic (`http://host:{port}` != `https://host:{port}`).
		baseCaseHost := buildSpec(`servers:
  - url: "https://{Host}.{host}.example.test"
    variables:
      Host:
        default: private
      host:
        default: public
`, false)
		headSwappedCaseHost := buildSpec(`servers:
  - url: "https://{host}.{Host}.example.test"
    variables:
      Host:
        default: private
      host:
        default: public
`, true)
		headStaticUpperCaseHost := buildSpec(`servers:
  - url: "https://{Host}.{host}.EXAMPLE.TEST"
    variables:
      Host:
        default: private
      host:
        default: public
`, true)
		if msg := VerifyFileRemediation("api/loop19_b15_case_placeholder_swap_reject.yaml", []byte(baseCaseHost), []byte(headSwappedCaseHost), rules, pol); msg == "" {
			t.Fatal("expected swapping `{Host}.{host}` to `{host}.{Host}` in open-ended template to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_case_static_host_pass.yaml", []byte(baseCaseHost), []byte(headStaticUpperCaseHost), rules, pol); msg != "" {
			t.Fatalf("expected normalizing only static hostname case while preserving `{Host}.{host}` to pass, got: %s", msg)
		}

		baseSymbolicPortHTTP := buildSpec(`servers:
  - url: "http://api.example.test:{port}"
    variables:
      port:
        default: "80"
`, false)
		headSymbolicPortHTTPS := buildSpec(`servers:
  - url: "https://api.example.test:{port}"
    variables:
      port:
        default: "80"
`, true)
		baseSymbolicPortHTTPS := buildSpec(`servers:
  - url: "https://api.example.test:{port}"
    variables:
      port:
        default: "8443"
`, false)
		headSymbolicPortHTTPSSame := buildSpec(`servers:
  - url: "https://api.example.test:{port}"
    variables:
      port:
        default: "8443"
`, true)
		baseConcretePort80OpenPath := buildSpec(`servers:
  - url: "http://api.example.test:80/{tenant}"
    variables:
      tenant:
        default: a
`, false)
		headConcretePort80Kept := buildSpec(`servers:
  - url: "https://api.example.test:80/{tenant}"
    variables:
      tenant:
        default: a
`, true)
		baseHostValueWithPortHTTP := buildSpec(`servers:
  - url: "http://{host}"
    variables:
      host:
        default: "api.example.test:80"
`, false)
		headHostValueWithPortHTTPS := buildSpec(`servers:
  - url: "https://{host}"
    variables:
      host:
        default: "api.example.test:80"
`, true)
		if msg := VerifyFileRemediation("api/loop19_b15_symbolic_port_http_to_https_reject.yaml", []byte(baseSymbolicPortHTTP), []byte(headSymbolicPortHTTPS), rules, pol); msg == "" {
			t.Fatal("expected upgrading `http://api.example.test:{port}` (default 80) to `https://api.example.test:{port}` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_symbolic_port_https_same_pass.yaml", []byte(baseSymbolicPortHTTPS), []byte(headSymbolicPortHTTPSSame), rules, pol); msg != "" {
			t.Fatalf("expected keeping unchanged `https://api.example.test:{port}` to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_concrete_port80_open_path_pass.yaml", []byte(baseConcretePort80OpenPath), []byte(headOpenEndedSame), rules, pol); msg != "" {
			t.Fatalf("expected upgrading `http://api.example.test:80/{tenant}` to `https://api.example.test/{tenant}` to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop19_b15_concrete_port80_open_path_keep80_reject.yaml", []byte(baseConcretePort80OpenPath), []byte(headConcretePort80Kept), rules, pol); msg == "" {
			t.Fatal("expected keeping `:80` on `https://api.example.test:80/{tenant}` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b15_host_var_with_port_http_to_https_reject.yaml", []byte(baseHostValueWithPortHTTP), []byte(headHostValueWithPortHTTPS), rules, pol); msg == "" {
			t.Fatal("expected upgrading `http://{host}` with default `api.example.test:80` to `https://{host}` to be rejected")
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

		// Loop 15 B16: Within-budget 64-combination 200-byte localhost transport expansion
		// (64 * 200 B = 12,800 B < 16,384 B) MUST enumerate once without duplicate budget
		// debits and emit 0 findings.
		t.Run("within_budget_64_combo_200b_localhost_zero_findings", func(t *testing.T) {
			url := "http://{a}.{b}." + strings.Repeat(strings.Repeat("c", 44)+".", 4) + "localhost"
			var aEnum, bEnum strings.Builder
			for i := 0; i < 8; i++ {
				fmt.Fprintf(&aEnum, "          - \"%d\"\n", i)
				fmt.Fprintf(&bEnum, "          - \"%d\"\n", i)
			}
			spec := fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "%s"
    variables:
      a:
        default: "0"
        enum:
%s      b:
        default: "0"
        enum:
%ssecurity: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`, url, aEnum.String(), bEnum.String())
			var assets []model.Asset
			fp, _ := ScanFileBytes("api/loop19_b16_64combo_200b_localhost.yaml", []byte(spec), pol, &assets)
			if len(fp.Findings) != 0 || fp.Hardening.HasWeakAPISchema {
				t.Fatalf("expected 64-combo 200B localhost template (12,800B < 16,384B) to emit 0 findings, got findings=%+v state=%+v", fp.Findings, fp.Hardening)
			}

			// Negative control: replacing one suffix in the 64-combo template with a non-localhost domain MUST emit a finding.
			badURL := "http://{a}.{b}." + strings.Repeat(strings.Repeat("c", 44)+".", 4) + "{dom}"
			badSpec := fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "%s"
    variables:
      a:
        default: "0"
        enum: ["0", "1", "2", "3"]
      b:
        default: "0"
        enum: ["0", "1", "2", "3", "4", "5", "6", "7"]
      dom:
        default: localhost
        enum: [localhost, example.test]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`, badURL)
			fpBad, _ := ScanFileBytes("api/loop19_b16_64combo_200b_nonlocal.yaml", []byte(badSpec), pol, &assets)
			if len(fpBad.Findings) == 0 || !fpBad.Hardening.HasWeakAPISchema {
				t.Fatalf("expected 64-combo 200B template with one non-localhost combo to emit finding, got findings=%+v state=%+v", fpBad.Findings, fpBad.Hardening)
			}
		})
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

		// Loop 15 B17A: Removing a redundant path-level or operation-level `servers: [{url: /}]`
		// override when the inherited document server is already equivalent to `/` (omitted, `[]`,
		// or `[{url: /}]`) MUST PASS across all 6 combinations.
		docServersVariants := []struct {
			name  string
			block string
		}{
			{name: "doc_omitted", block: ""},
			{name: "doc_empty", block: "servers: []\n"},
			{name: "doc_slash", block: "servers:\n  - url: /\n"},
		}
		for _, dv := range docServersVariants {
			basePathRedundant := fmt.Sprintf(`openapi: "3.0.3"
%ssecurity:
  - oauth: []
paths:
  /health:
    servers:
      - url: https://health.example.test
    get:
      responses:
        "200": { description: ok }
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
`, dv.block)
			baseOpRedundant := fmt.Sprintf(`openapi: "3.0.3"
%ssecurity:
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
      servers:
        - url: /
      parameters:
        - name: tenant
          in: query
          required: true
          schema: {}
      responses:
        "200": { description: ok }
`, dv.block)
			headCleaned := fmt.Sprintf(`openapi: "3.0.3"
%ssecurity:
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
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`, dv.block)
			if msg := VerifyFileRemediation("api/loop19_b17a_redundant_path_"+dv.name+".yaml", []byte(basePathRedundant), []byte(headCleaned), rules, pol); msg != "" {
				t.Fatalf("%s path redundant `servers: [{url: /}]` removal should pass, got: %s", dv.name, msg)
			}
			if msg := VerifyFileRemediation("api/loop19_b17a_redundant_op_"+dv.name+".yaml", []byte(baseOpRedundant), []byte(headCleaned), rules, pol); msg != "" {
				t.Fatalf("%s op redundant `servers: [{url: /}]` removal should pass, got: %s", dv.name, msg)
			}
		}

		// Refactoring a non-default doc server off root onto its sibling path while removing the
		// now-redundant path `servers: [{url: /}]` preserves effective targets and MUST PASS.
		const refactorBase = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security: [{ oauth: [] }]
paths:
  /health:
    get:
      parameters:
        - name: probe
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
  /orders:
    servers:
      - url: /
    get:
      parameters:
        - name: tenant
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		const refactorHead = `openapi: "3.0.3"
security: [{ oauth: [] }]
paths:
  /health:
    servers:
      - url: https://a.example.test
    get:
      parameters:
        - name: probe
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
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
		if msg := VerifyFileRemediation("api/loop19_b17a_refactor_root_off.yaml", []byte(refactorBase), []byte(refactorHead), rules, pol); msg != "" {
			t.Fatalf("expected moving root server to /health and dropping now-redundant /orders slash override to pass, got: %s", msg)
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

		// Loop 15 B17B: Failed document matching on 100/200/400 docs sharing 16 strict operations
		// (removing one extra unparameterized op from doc 0 and tightening one schema) MUST NOT
		// rebuild quadratic per-operation diagnostic graphs.
		t.Run("failed_doc_match_diagnostic_allocation_linear", func(t *testing.T) {
			buildShared16Docs := func(n int, dropExtraDoc0 bool, tightenDoc0 bool) string {
				var b strings.Builder
				for i := 0; i < n; i++ {
					if i > 0 {
						b.WriteString("---\n")
					}
					b.WriteString("openapi: \"3.0.3\"\nservers:\n  - url: https://api.example.test\nsecurity:\n  - oauth: []\npaths:\n")
					for opIdx := 0; opIdx < 16; opIdx++ {
						schema := "{ type: string, minLength: 1, maxLength: 32 }"
						if i == 0 && opIdx == 0 && !tightenDoc0 {
							schema = "{}"
						}
						fmt.Fprintf(&b, "  /shared%d:\n    get:\n      parameters:\n        - name: p\n          in: query\n          schema: %s\n      responses:\n        \"200\": { description: ok }\n", opIdx, schema)
					}
					if i == 0 && !dropExtraDoc0 {
						b.WriteString("  /extra0:\n    get:\n      responses:\n        \"200\": { description: ok }\n")
					}
				}
				return b.String()
			}

			// Warm up once.
			wBase := buildShared16Docs(10, false, false)
			wHead := buildShared16Docs(10, true, true)
			_ = VerifyFileRemediation("api/loop19_b17b_diag_warm.yaml", []byte(wBase), []byte(wHead), rules, pol)

			allocs := make(map[int]uint64, 3)
			for _, n := range []int{100, 200, 400} {
				base := buildShared16Docs(n, false, false)
				head := buildShared16Docs(n, true, true)

				// Measure inventory extraction baseline vs verifyOpenAPIHardeningIdentity to isolate
				// matching + diagnostic allocation (must be < 5 MiB at 400 docs vs 96.26 MiB before).
				runtime.GC()
				var invBefore, invAfter runtime.MemStats
				runtime.ReadMemStats(&invBefore)
				_ = extractOpenAPISpecInventory([]byte(base))
				_ = extractOpenAPISpecInventory([]byte(head))
				runtime.ReadMemStats(&invAfter)
				invAlloc := invAfter.TotalAlloc - invBefore.TotalAlloc

				runtime.GC()
				var vBefore, vAfter runtime.MemStats
				runtime.ReadMemStats(&vBefore)
				vStart := time.Now()
				diagMsg := verifyOpenAPIHardeningIdentity(fmt.Sprintf("api/loop19_b17b_diag_%d.yaml", n), []byte(base), []byte(head))
				vElapsed := time.Since(vStart)
				runtime.ReadMemStats(&vAfter)
				verifyAlloc := vAfter.TotalAlloc - vBefore.TotalAlloc
				var matchDiagDelta uint64
				if verifyAlloc > invAlloc {
					matchDiagDelta = verifyAlloc - invAlloc
				}

				if diagMsg == "" || strings.Contains(diagMsg, "verification limit") {
					t.Fatalf("n=%d: expected dropped extra op to fail cleanly (not verification limit), got: %q", n, diagMsg)
				}
				if vElapsed > 15*time.Second {
					t.Fatalf("n=%d: verifyOpenAPIHardeningIdentity took too long: %v", n, vElapsed)
				}
				if matchDiagDelta > 5*1024*1024 {
					t.Fatalf("n=%d: matching/diagnostic overhead allocated %.2f MiB (limit 5.00 MiB)", n, float64(matchDiagDelta)/(1024*1024))
				}

				runtime.GC()
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				start := time.Now()
				msg := VerifyFileRemediation(fmt.Sprintf("api/loop19_b17b_diag_full_%d.yaml", n), []byte(base), []byte(head), rules, pol)
				elapsed := time.Since(start)
				runtime.ReadMemStats(&after)
				totalAlloc := after.TotalAlloc - before.TotalAlloc
				allocs[n] = totalAlloc
				t.Logf("B17B failed-match docs=%d: invAlloc=%.2f MiB verifyAlloc=%.2f MiB matchDiagDelta=%.2f MiB totalAlloc=%.2f MiB elapsed=%v",
					n, float64(invAlloc)/(1024*1024), float64(verifyAlloc)/(1024*1024), float64(matchDiagDelta)/(1024*1024), float64(totalAlloc)/(1024*1024), elapsed)

				if msg == "" || strings.Contains(msg, "verification limit") {
					t.Fatalf("n=%d: expected VerifyFileRemediation to reject dropped extra op cleanly, got: %q", n, msg)
				}
				if elapsed > 30*time.Second {
					t.Fatalf("n=%d: VerifyFileRemediation took too long: %v", n, elapsed)
				}
			}
			// Total allocation from 100 -> 400 docs (4x docs) should scale roughly linearly (< 6x).
			if allocs[100] > 0 && allocs[400] > allocs[100]*6 {
				t.Fatalf("expected linear total allocation from 100 to 400 docs, got 100=%.2f MiB 200=%.2f MiB 400=%.2f MiB",
					float64(allocs[100])/(1024*1024), float64(allocs[200])/(1024*1024), float64(allocs[400])/(1024*1024))
			}

			// Boundary case: 64 docs sharing 16 ops with dropped extra op must stay bounded by shared diagWorkLeft.
			base64 := buildShared16Docs(64, false, false)
			head64 := buildShared16Docs(64, true, true)
			runtime.GC()
			var invB64, invA64 runtime.MemStats
			runtime.ReadMemStats(&invB64)
			_ = extractOpenAPISpecInventory([]byte(base64))
			_ = extractOpenAPISpecInventory([]byte(head64))
			runtime.ReadMemStats(&invA64)
			inv64 := invA64.TotalAlloc - invB64.TotalAlloc

			runtime.GC()
			var b64, a64 runtime.MemStats
			runtime.ReadMemStats(&b64)
			msg64 := verifyOpenAPIHardeningIdentity("api/loop19_b17b_diag_64.yaml", []byte(base64), []byte(head64))
			runtime.ReadMemStats(&a64)
			alloc64 := a64.TotalAlloc - b64.TotalAlloc
			var delta64 uint64
			if alloc64 > inv64 {
				delta64 = alloc64 - inv64
			}
			if msg64 == "" || strings.Contains(msg64, "verification limit") {
				t.Fatalf("n=64: expected dropped extra op to fail cleanly, got: %q", msg64)
			}
			if delta64 > 5*1024*1024 {
				t.Fatalf("n=64: shared diagnostic budget overhead exceeded limit: %.2f MiB", float64(delta64)/(1024*1024))
			}
		})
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
		_, okBlankOA3 := openAPI3ParamIdentityKey(parseParam("name: \"   \"\nin: query\n"))
		_, okBlankSw2 := openAPIParamIdentityKey(parseParam("name: \"   \"\nin: body\n"), false)
		_, okSpaceLocSw2 := openAPIParamIdentityKey(parseParam("name: payload\nin: \"body \"\n"), false)
		_, okSpaceLocOA3 := openAPI3ParamIdentityKey(parseParam("name: tenant\nin: \"query \"\n"))
		_, okBodyInOA3 := openAPI3ParamIdentityKey(parseParam("name: payload\nin: body\n"))
		kCookieOA3, okCookieOA3 := openAPI3ParamIdentityKey(parseParam("name: sid\nin: cookie\n"))
		kFormSw2, okFormSw2 := openAPIParamIdentityKey(parseParam("name: file\nin: formData\n"), false)
		if !okExact || !okTrail || !okLead || kExact != "query:tenant" || kTrail != "query:tenant " || kLead != "query: tenant" {
			t.Fatalf("unexpected param identity keys: exact=(%q,%v) trail=(%q,%v) lead=(%q,%v)", kExact, okExact, kTrail, okTrail, kLead, okLead)
		}
		if okBlankOA3 || okBlankSw2 {
			t.Fatal("expected whitespace-only parameter name `\"   \"` to remain unnamed (ok=false)")
		}
		if okSpaceLocSw2 || okSpaceLocOA3 || okBodyInOA3 {
			t.Fatalf("expected malformed/invalid parameter locations to be rejected: sw2Space=%v oa3Space=%v oa3Body=%v", okSpaceLocSw2, okSpaceLocOA3, okBodyInOA3)
		}
		if !okCookieOA3 || kCookieOA3 != "cookie:sid" || !okFormSw2 || kFormSw2 != "formdata:file" {
			t.Fatalf("expected valid version-specific locations cookie/formData to pass: cookie=(%q,%v) form=(%q,%v)", kCookieOA3, okCookieOA3, kFormSw2, okFormSw2)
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

		// Loop 15 B18: Malformed location `in: "body "` (trailing space) MUST NOT fall through
		// to strict non-body credit or accept HTTP-to-HTTPS-only remediation.
		const sw2QuotedBodyLocHTTP = `swagger: "2.0"
host: api.example.com
schemes: [http]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: "body "
          schema: {}
      responses:
        "200": { description: ok }
`
		const sw2QuotedBodyLocHTTPS = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: "body "
          schema: {}
      responses:
        "200": { description: ok }
`
		const sw2QuotedBodyLocStrictSchemaHTTPS = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: "body "
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 20 }
      responses:
        "200": { description: ok }
`
		const sw2QuotedBodyLocDropped = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
		const sw2QuotedBodyLocFixed = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 20 }
      responses:
        "200": { description: ok }
`
		fpQuotedBody, _ := ScanFileBytes("api/loop19_b18_sw2_quoted_body_loc.yaml", []byte(sw2QuotedBodyLocHTTPS), pol, &assets)
		if len(fpQuotedBody.Findings) == 0 || fpQuotedBody.Hardening.HasStrictAPISchema {
			t.Fatalf("expected Swagger 2.0 `in: \"body \"` with `schema: {}` to emit finding and withhold strict credit, got findings=%+v state=%+v", fpQuotedBody.Findings, fpQuotedBody.Hardening)
		}
		fpQuotedBodyStrict, _ := ScanFileBytes("api/loop19_b18_sw2_quoted_body_loc_strict.yaml", []byte(sw2QuotedBodyLocStrictSchemaHTTPS), pol, &assets)
		if len(fpQuotedBodyStrict.Findings) == 0 || fpQuotedBodyStrict.Hardening.HasStrictAPISchema {
			t.Fatalf("expected malformed Swagger 2.0 `in: \"body \"` to withhold strict credit even with strict schema, got findings=%+v state=%+v", fpQuotedBodyStrict.Findings, fpQuotedBodyStrict.Hardening)
		}
		if msg := VerifyFileRemediation("api/loop19_b18_sw2_quoted_body_http_only.yaml", []byte(sw2QuotedBodyLocHTTP), []byte(sw2QuotedBodyLocHTTPS), rules, pol); msg == "" {
			t.Fatal("expected HTTP->HTTPS-only remediation retaining malformed `in: \"body \"` with `schema: {}` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b18_sw2_quoted_body_dropped.yaml", []byte(sw2QuotedBodyLocHTTP), []byte(sw2QuotedBodyLocDropped), rules, pol); msg == "" {
			t.Fatal("expected dropping malformed `in: \"body \"` parameter during remediation to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop19_b18_sw2_quoted_body_fixed.yaml", []byte(sw2QuotedBodyLocHTTP), []byte(sw2QuotedBodyLocFixed), rules, pol); msg != "" {
			t.Fatalf("expected fixing `in: \"body \"` to `in: body` with strict schema to pass, got: %s", msg)
		}

		// OAS 3 malformed `in: "query "` MUST also emit finding and withhold strict credit.
		const oas3QuotedQueryLoc = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: "query "
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		fpOAS3QuotedLoc, _ := ScanFileBytes("api/loop19_b18_oas3_quoted_query_loc.yaml", []byte(oas3QuotedQueryLoc), pol, &assets)
		if len(fpOAS3QuotedLoc.Findings) == 0 || fpOAS3QuotedLoc.Hardening.HasStrictAPISchema {
			t.Fatalf("expected OAS 3 `in: \"query \"` to emit finding and withhold strict credit, got findings=%+v state=%+v", fpOAS3QuotedLoc.Findings, fpOAS3QuotedLoc.Hardening)
		}

		// Loop 16 B18: whitespace-malformed parameter locations MUST retain their recoverable
		// `(trimmed-in, exact-name)` obligation so unrelated parameter substitutions fail closed.
		const oas3BadQueryLocBase = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: "query "
          required: true
          schema: {}
      responses:
        "200": { description: ok }
`
		const oas3BadQueryLocSubst = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: unrelated
          in: query
          required: true
          schema: { type: integer }
      responses:
        "200": { description: ok }
`
		const oas3BadQueryLocWrongIn = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: header
          required: true
          schema: { type: integer }
      responses:
        "200": { description: ok }
`
		const oas3BadQueryLocFixed = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop16_b18_oas3_subst.yaml", []byte(oas3BadQueryLocBase), []byte(oas3BadQueryLocSubst), rules, pol); msg == "" {
			t.Fatal("expected replacing OAS 3 `{name: sku, in: \"query \"}` with `{name: unrelated, in: query}` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop16_b18_oas3_wrong_in.yaml", []byte(oas3BadQueryLocBase), []byte(oas3BadQueryLocWrongIn), rules, pol); msg == "" {
			t.Fatal("expected changing OAS 3 `{name: sku, in: \"query \"}` to `in: header` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop16_b18_oas3_fixed.yaml", []byte(oas3BadQueryLocBase), []byte(oas3BadQueryLocFixed), rules, pol); msg != "" {
			t.Fatalf("expected fixing OAS 3 `{name: sku, in: \"query \"}` in place to pass, got: %s", msg)
		}

		// Swagger 2.0 `{name: data, in: "body ", schema: {}}` MUST reject substitution with a query
		// param or a differently-named body param while accepting in-place repair.
		const sw2BadBodyBase = `swagger: "2.0"
host: api.example.com
schemes: [http]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: data
          in: "body "
          schema: {}
      responses:
        "200": { description: ok }
`
		const sw2BadBodyToQuery = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: page
          in: query
          type: integer
      responses:
        "200": { description: ok }
`
		const sw2BadBodyToOtherBody = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: other
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: integer }
      responses:
        "200": { description: ok }
`
		const sw2BadBodyFixed = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: data
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: integer }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop16_b18_sw2_to_query.yaml", []byte(sw2BadBodyBase), []byte(sw2BadBodyToQuery), rules, pol); msg == "" {
			t.Fatal("expected replacing Swagger `{name: data, in: \"body \"}` with `{name: page, in: query}` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop16_b18_sw2_other_body.yaml", []byte(sw2BadBodyBase), []byte(sw2BadBodyToOtherBody), rules, pol); msg == "" {
			t.Fatal("expected replacing Swagger `{name: data, in: \"body \"}` with `{name: other, in: body}` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop16_b18_sw2_fixed.yaml", []byte(sw2BadBodyBase), []byte(sw2BadBodyFixed), rules, pol); msg != "" {
			t.Fatalf("expected fixing Swagger `{name: data, in: \"body \"}` in place to pass, got: %s", msg)
		}

		// Swagger 2.0 non-body `{name: sku, in: "query "}` MUST also reject unrelated substitution.
		const sw2BadQueryBase = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: "query "
          type: string
      responses:
        "200": { description: ok }
`
		const sw2BadQuerySubst = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /items:
    get:
      parameters:
        - name: unrelated
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		const sw2BadQueryFixed = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop16_b18_sw2_query_subst.yaml", []byte(sw2BadQueryBase), []byte(sw2BadQuerySubst), rules, pol); msg == "" {
			t.Fatal("expected replacing Swagger `{name: sku, in: \"query \"}` with `unrelated` to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop16_b18_sw2_query_fixed.yaml", []byte(sw2BadQueryBase), []byte(sw2BadQueryFixed), rules, pol); msg != "" {
			t.Fatalf("expected fixing Swagger `{name: sku, in: \"query \"}` in place to pass, got: %s", msg)
		}
	})

	t.Run("loop16_b15_singleton_fixed_port_and_cached_colon_check", func(t *testing.T) {
		mkSpec := func(scheme, portVarDef, schema string) []byte {
			return []byte(fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "%s://api.example.test:{p}/{market}"
    variables:
      p:
%s      market:
        default: west
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: query
          schema: %s
      responses:
        "200": { description: ok }
`, scheme, portVarDef, schema))
		}
		const strictSchema = `{ type: string, minLength: 1, maxLength: 32 }`

		// Fixed non-default singleton enum port "8443" (and multi-value non-default ["8443","8444"])
		// MUST allow valid HTTP->HTTPS upgrade even with open-ended `{market}`.
		for _, tc := range []struct {
			name   string
			varDef string
		}{
			{"singleton_8443", "        default: \"8443\"\n        enum: [\"8443\"]\n"},
			{"multi_nondefault_8443_8444", "        default: \"8443\"\n        enum: [\"8443\", \"8444\"]\n"},
		} {
			t.Run("accept_"+tc.name, func(t *testing.T) {
				base := mkSpec("http", tc.varDef, "{}")
				head := mkSpec("https", tc.varDef, strictSchema)
				if msg := VerifyFileRemediation("api/loop16_b15_"+tc.name+".yaml", base, head, rules, pol); msg != "" {
					t.Fatalf("expected HTTPS upgrade for %s to pass, got: %s", tc.name, msg)
				}
			})
		}

		// Default-port enums ("80", "443", mixed ["80","8443"]) and open-ended port variables
		// MUST remain scheme-sensitive and reject HTTP->HTTPS upgrade retaining `{p}`.
		for _, tc := range []struct {
			name   string
			varDef string
		}{
			{"singleton_80", "        default: \"80\"\n        enum: [\"80\"]\n"},
			{"singleton_443", "        default: \"443\"\n        enum: [\"443\"]\n"},
			{"mixed_80_8443", "        default: \"80\"\n        enum: [\"80\", \"8443\"]\n"},
			{"open_ended_8443", "        default: \"8443\"\n"},
			{"open_ended_80", "        default: \"80\"\n"},
		} {
			t.Run("reject_"+tc.name, func(t *testing.T) {
				base := mkSpec("http", tc.varDef, "{}")
				head := mkSpec("https", tc.varDef, strictSchema)
				if msg := VerifyFileRemediation("api/loop16_b15_"+tc.name+".yaml", base, head, rules, pol); msg == "" {
					t.Fatalf("expected HTTPS upgrade for %s to be rejected", tc.name)
				}
			})
		}

		// Literal HTTP `:80` removal with open-ended `{market}` MUST still pass.
		litBase := []byte(`openapi: "3.0.3"
servers:
  - url: "http://api.example.test:80/{market}"
    variables:
      market: { default: west }
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`)
		litHead := []byte(`openapi: "3.0.3"
servers:
  - url: "https://api.example.test/{market}"
    variables:
      market: { default: west }
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`)
		if msg := VerifyFileRemediation("api/loop16_b15_lit_80_removed.yaml", litBase, litHead, rules, pol); msg != "" {
			t.Fatalf("expected literal HTTP :80 removal on HTTPS upgrade to pass, got: %s", msg)
		}

		// Cached per-variable colon check prevents quadratic CPU growth when `{h}` is repeated
		// N times with N distinct colon-free enum values.
		const nCPU = 2048
		var vals strings.Builder
		for i := 0; i < nCPU; i++ {
			fmt.Fprintf(&vals, "          - h%d\n", i)
		}
		cpuBase := []byte(fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "https://%s.example.test"
    variables:
      h:
        default: h0
        enum:
%s  - url: "https://fixed.example.test"
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`, strings.Repeat("{h}", nCPU), vals.String()))
		cpuHead := []byte(strings.Replace(string(cpuBase), "schema: {}", "schema: "+strictSchema, 1))
		start := time.Now()
		if msg := VerifyFileRemediation("api/loop16_b15_cpu_linear.yaml", cpuBase, cpuHead, rules, pol); msg != "" {
			t.Fatalf("expected repeated-var linear CPU fixture to pass, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("expected cached colon check to run quickly for N=%d, took %v", nCPU, elapsed)
		}

		// Loop 17 nit: repeated bracketed singleton enum value `[a:bbb...]` MUST be cached
		// after its first scan so repeated `{h}` stays linear in N.
		const nBracket = 4096
		bracketVal := "[a:" + strings.Repeat("b", nBracket) + "]"
		bracketBase := []byte(fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "https://%s.example.test/{market}"
    variables:
      h:
        default: "%s"
        enum: ["%s"]
      market:
        default: west
  - url: "https://fixed.example.test"
security: [{ oauth: [] }]
paths:
  /items:
    get:
      parameters:
        - name: sku
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`, strings.Repeat("{h}", nBracket), bracketVal, bracketVal))
		bracketHead := []byte(strings.Replace(string(bracketBase), "schema: {}", "schema: "+strictSchema, 1))
		bStart := time.Now()
		if msg := VerifyFileRemediation("api/loop17_bracketed_singleton_cpu.yaml", bracketBase, bracketHead, rules, pol); msg != "" {
			t.Fatalf("expected repeated bracketed singleton enum fixture to pass, got: %s", msg)
		}
		if elapsed := time.Since(bStart); elapsed > 2*time.Second {
			t.Fatalf("expected cached bracketed singleton check to run quickly for N=%d, took %v", nBracket, elapsed)
		}
	})
}
