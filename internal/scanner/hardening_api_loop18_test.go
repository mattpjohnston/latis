package scanner

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAPILoop18(t *testing.T) {
	t.Parallel()
	pol := loop11APIHardeningPolicy(t)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	// B11: Relative OpenAPI server URLs (e.g. `api.example.test`) MUST remain distinct from
	// authority-bearing absolute server URLs (`https://api.example.test`), while `http://` and
	// `https://` on the same authority remain compatible for transport upgrades.
	t.Run("b11_relative_vs_absolute_server_url_kind_distinct", func(t *testing.T) {
		if gotRel, gotAbs := canonicalOpenAPIServerURL("api.example.test"), canonicalOpenAPIServerURL("https://api.example.test"); gotRel == gotAbs || gotRel != "rel:api.example.test" || gotAbs != "abs:api.example.test" {
			t.Fatalf("expected distinct rel/abs canonical URLs, got rel=%q abs=%q", gotRel, gotAbs)
		}
		if gotHTTP, gotHTTPS := canonicalOpenAPIServerURL("http://api.example.test:80/v1/"), canonicalOpenAPIServerURL("https://API.EXAMPLE.TEST:443/v1"); gotHTTP != gotHTTPS || gotHTTPS != "abs:api.example.test/v1" {
			t.Fatalf("expected http->https canonical match, got http=%q https=%q", gotHTTP, gotHTTPS)
		}
		if gotWS, gotWSS := canonicalOpenAPIServerURL("ws://api.example.test:80/stream"), canonicalOpenAPIServerURL("wss://api.example.test:443/stream"); gotWS != gotWSS || gotWSS != "abs:ws://api.example.test/stream" {
			t.Fatalf("expected ws->wss canonical match, got ws=%q wss=%q", gotWS, gotWSS)
		}

		// Astra Loop 13 B11 reproducer: moving a required query contract from relative
		// `api.example.test` to absolute `https://api.example.test` must be rejected,
		// while tightening in place on the same relative server passes.
		const relWeakBase = `openapi: "3.0.3"
servers:
  - url: api.example.test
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
          required: true
          schema: {}
      responses:
        "200": { description: ok }
`
		const absStrictHead = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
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
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const relStrictHead = `openapi: "3.0.3"
servers:
  - url: api.example.test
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
          required: true
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop18_b11_single_rel_to_abs.yaml", []byte(relWeakBase), []byte(absStrictHead), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject migrating contract from relative `api.example.test` to absolute `https://api.example.test`")
		}
		if msg := VerifyFileRemediation("api/loop18_b11_single_rel_same.yaml", []byte(relWeakBase), []byte(relStrictHead), rules, pol); msg != "" {
			t.Fatalf("expected tightening contract on same relative server to pass, got: %s", msg)
		}

		// Multi-doc variant: Doc 0 has relative `api.example.test` + weak param; Doc 1 has absolute `https://api.example.test` bare.
		const absBare = `openapi: "3.0.3"
servers:
  - url: https://api.example.test
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		const relBare = `openapi: "3.0.3"
servers:
  - url: api.example.test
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
      responses:
        "200": { description: ok }
`
		multiBase := relWeakBase + "---\n" + absBare
		multiCheat := relBare + "---\n" + absStrictHead
		multiLegit := absBare + "---\n" + relStrictHead
		if msg := VerifyFileRemediation("api/loop18_b11_multi_cheat.yaml", []byte(multiBase), []byte(multiCheat), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject migrating contract from relative doc to absolute doc")
		}
		if msg := VerifyFileRemediation("api/loop18_b11_multi_legit.yaml", []byte(multiBase), []byte(multiLegit), rules, pol); msg != "" {
			t.Fatalf("expected reordered multi-doc keeping relative contract on relative doc to pass, got: %s", msg)
		}
	})

	// B12: OpenAPI server URL template identity MUST expand the complete bounded Cartesian
	// product across scheme, authority, AND path variables, and emit a distinct `template:`
	// identity when the budget (64) is exceeded or a variable is undefined.
	t.Run("b12_server_template_complete_cartesian_and_cap_token", func(t *testing.T) {
		const templateBase = `openapi: "3.0.3"
servers:
  - url: https://api.example.test/{tenant}/{version}
    variables:
      tenant:
        default: a
        enum: [a, b]
      version:
        default: v1
        enum: [v1, v2]
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		const templateUnchangedHead = `openapi: "3.0.3"
servers:
  - url: https://api.example.test/{tenant}/{version}
    variables:
      tenant:
        default: a
        enum: [a, b]
      version:
        default: v1
        enum: [v1, v2]
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		const expandedAllFourHead = `openapi: "3.0.3"
servers:
  - url: https://api.example.test/b/v2
  - url: https://api.example.test/a/v1
  - url: https://api.example.test/b/v1
  - url: https://api.example.test/a/v2
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		const expandedThreeMissingB2Head = `openapi: "3.0.3"
servers:
  - url: https://api.example.test/a/v1
  - url: https://api.example.test/a/v2
  - url: https://api.example.test/b/v1
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop18_b12_unchanged.yaml", []byte(templateBase), []byte(templateUnchangedHead), rules, pol); msg != "" {
			t.Fatalf("expected unchanged template head to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop18_b12_all4.yaml", []byte(templateBase), []byte(expandedAllFourHead), rules, pol); msg != "" {
			t.Fatalf("expected exact 4-target Cartesian expansion to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop18_b12_missing_b_v2.yaml", []byte(templateBase), []byte(expandedThreeMissingB2Head), rules, pol); msg == "" {
			t.Fatal("expected incomplete 3-target expansion omitting /b/v2 to be rejected")
		}

		// Over-cap template (9 x 9 = 81 > 64): unchanged template (and http->https upgrade)
		// must pass while incomplete manual expansion or shrunk enum must fail closed.
		buildOverCap := func(scheme string, nA, nB int, strict bool) string {
			var aVals, bVals strings.Builder
			for i := 1; i <= nA; i++ {
				fmt.Fprintf(&aVals, "          - a%d\n", i)
			}
			for i := 1; i <= nB; i++ {
				fmt.Fprintf(&bVals, "          - b%d\n", i)
			}
			schema := "{}"
			if strict {
				schema = "{ type: string, minLength: 1, maxLength: 32 }"
			}
			return fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: %s://api.example.test/{a}/{b}
    variables:
      a:
        default: a1
        enum:
%s      b:
        default: b1
        enum:
%ssecurity:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: %s
      responses:
        "200": { description: ok }
`, scheme, aVals.String(), bVals.String(), schema)
		}
		overCapBase := buildOverCap("http", 9, 9, false)
		overCapUnchangedHTTPS := buildOverCap("https", 9, 9, true)
		overCapShrunk := buildOverCap("https", 9, 8, true)
		if msg := VerifyFileRemediation("api/loop18_b12_overcap_same.yaml", []byte(overCapBase), []byte(overCapUnchangedHTTPS), rules, pol); msg != "" {
			t.Fatalf("expected http->https upgrade on unchanged over-cap template to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop18_b12_overcap_shrunk.yaml", []byte(overCapBase), []byte(overCapShrunk), rules, pol); msg == "" {
			t.Fatal("expected shrinking enum on over-cap template to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop18_b12_overcap_manual.yaml", []byte(overCapBase), []byte(expandedAllFourHead), rules, pol); msg == "" {
			t.Fatal("expected partial manual expansion of over-cap template to be rejected")
		}

		// Undefined template variable (no default/enum): unchanged passes, concrete substitution fails.
		const undefBase = `openapi: "3.0.3"
servers:
  - url: https://api.example.test/{tenant}
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		const undefSameHead = `openapi: "3.0.3"
servers:
  - url: https://api.example.test/{tenant}
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		const undefConcreteHead = `openapi: "3.0.3"
servers:
  - url: https://api.example.test/prod
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop18_b12_undef_same.yaml", []byte(undefBase), []byte(undefSameHead), rules, pol); msg != "" {
			t.Fatalf("expected unchanged undefined-variable template to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop18_b12_undef_concrete.yaml", []byte(undefBase), []byte(undefConcreteHead), rules, pol); msg == "" {
			t.Fatal("expected replacing undefined-variable template with concrete URL to be rejected")
		}
	})

	// B13: A sibling concrete operation (`/ping`) MUST NOT disable unresolved-path server
	// verification on `/orders`.
	t.Run("b13_sibling_op_preserves_unresolved_path_server_verification", func(t *testing.T) {
		const b13Base = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /ping:
    servers:
      - url: https://shared.example.test
    get:
      responses:
        "200": { description: ok }
  /orders:
    $ref: "ext.yaml#/orders"
`
		// Astra Loop 13 B13 reproducer: changes root server to b.example.test, keeps /ping,
		// and inlines /orders under b.example.test.
		const b13CheatMigrateRoot = `openapi: "3.0.3"
servers:
  - url: https://b.example.test
security:
  - oauth: []
paths:
  /ping:
    servers:
      - url: https://shared.example.test
    get:
      responses:
        "200": { description: ok }
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		// Cheat variant: keeps root a.example.test but overrides /orders onto b.example.test.
		const b13CheatOpOverride = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /ping:
    servers:
      - url: https://shared.example.test
    get:
      responses:
        "200": { description: ok }
  /orders:
    servers:
      - url: https://b.example.test
    get:
      responses:
        "200": { description: ok }
`
		// Legitimate resolution: keeps /orders on a.example.test.
		const b13LegitSameRoot = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security:
  - oauth: []
paths:
  /ping:
    servers:
      - url: https://shared.example.test
    get:
      responses:
        "200": { description: ok }
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		// Legitimate resolution with explicit path-level server matching base inherited a.example.test.
		const b13LegitPathOverride = `openapi: "3.0.3"
servers:
  - url: https://shared.example.test
security:
  - oauth: []
paths:
  /ping:
    get:
      responses:
        "200": { description: ok }
  /orders:
    servers:
      - url: https://a.example.test
    get:
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop18_b13_cheat_root.yaml", []byte(b13Base), []byte(b13CheatMigrateRoot), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject migrating unresolved /orders from a.example.test to b.example.test even when sibling /ping exists")
		}
		if msg := VerifyFileRemediation("api/loop18_b13_cheat_override.yaml", []byte(b13Base), []byte(b13CheatOpOverride), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject overriding inlined /orders onto b.example.test")
		}
		if msg := VerifyFileRemediation("api/loop18_b13_legit_same_root.yaml", []byte(b13Base), []byte(b13LegitSameRoot), rules, pol); msg != "" {
			t.Fatalf("expected inlining /orders on a.example.test to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop18_b13_legit_path_override.yaml", []byte(b13Base), []byte(b13LegitPathOverride), rules, pol); msg != "" {
			t.Fatalf("expected preserving effective servers for both /ping and inlined /orders to pass, got: %s", msg)
		}
	})

	// B14: Per OpenAPI 3.0.3, `servers: [{url: /}]`, `servers: []`, and omitted `servers`
	// are equivalent default root servers.
	t.Run("b14_equivalent_default_root_server_normalization", func(t *testing.T) {
		buildSpec := func(serversBlock string, strict bool) string {
			schema := "{}"
			if strict {
				schema = "{ type: string, minLength: 1, maxLength: 32 }"
			}
			return fmt.Sprintf(`openapi: "3.0.3"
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
          schema: %s
      responses:
        "200": { description: ok }
`, serversBlock, schema)
		}
		baseSlash := buildSpec("servers:\n  - url: /\n", false)
		headOmitted := buildSpec("", true)
		headEmpty := buildSpec("servers: []\n", true)
		headSlash := buildSpec("servers:\n  - url: /\n", true)
		headExplicitHTTPS := buildSpec("servers:\n  - url: https://api.example.test\n", true)

		if msg := VerifyFileRemediation("api/loop18_b14_slash_to_omitted.yaml", []byte(baseSlash), []byte(headOmitted), rules, pol); msg != "" {
			t.Fatalf("expected removing redundant `servers: [{url: /}]` to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop18_b14_slash_to_empty.yaml", []byte(baseSlash), []byte(headEmpty), rules, pol); msg != "" {
			t.Fatalf("expected replacing `servers: [{url: /}]` with `servers: []` to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop18_b14_omitted_to_slash.yaml", []byte(buildSpec("", false)), []byte(headSlash), rules, pol); msg != "" {
			t.Fatalf("expected adding redundant `servers: [{url: /}]` to omitted servers to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop18_b14_slash_to_https_single.yaml", []byte(baseSlash), []byte(headExplicitHTTPS), rules, pol); msg != "" {
			t.Fatalf("expected single-doc upgrading default `/` server to explicit https server to pass, got: %s", msg)
		}

		// Negative control: non-root relative `/v1` MUST NOT collapse to default `/`.
		baseV1 := buildSpec("servers:\n  - url: /v1\n", false)
		if msg := VerifyFileRemediation("api/loop18_b14_v1_to_omitted_rejected.yaml", []byte(baseV1), []byte(headOmitted), rules, pol); msg == "" {
			t.Fatal("expected dropping non-root relative `/v1` server to be rejected")
		}
	})

	// B15: 65+ independent documents with distinct operations MUST pass quickly, while 65
	// identical/ambiguous documents sharing one operation MUST still fail closed at the per-component 64 cap.
	t.Run("b15_independent_65_plus_docs_pass_and_65_ambiguous_fail_closed", func(t *testing.T) {
		buildIndependentDocs := func(n int, weakIdx int, reverse bool) string {
			var b strings.Builder
			for step := 0; step < n; step++ {
				i := step
				if reverse {
					i = n - 1 - step
				}
				if step > 0 {
					b.WriteString("---\n")
				}
				schema := "{ type: string, minLength: 1, maxLength: 32 }"
				if i == weakIdx {
					schema = "{}"
				}
				fmt.Fprintf(&b, `openapi: "3.0.3"
servers:
  - url: https://svc-%d.example.test
security:
  - oauth: []
paths:
  /svc-%d:
    get:
      parameters:
        - name: tenant
          in: query
          schema: %s
      responses:
        "200": { description: ok }
`, i, i, schema)
			}
			return b.String()
		}

		for _, n := range []int{65, 128} {
			base := buildIndependentDocs(n, 0, false)
			head := buildIndependentDocs(n, -1, true)
			start := time.Now()
			msg := VerifyFileRemediation(fmt.Sprintf("api/loop18_b15_indep_%d.yaml", n), []byte(base), []byte(head), rules, pol)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("independent %d docs took too long: %v", n, elapsed)
			}
			if msg != "" {
				t.Fatalf("expected %d independent OpenAPI docs (reversed on head) to pass, got: %s", n, msg)
			}
		}

		// Negative control: 65 identical/ambiguous documents sharing the same operation & server MUST fail closed.
		const weakShared = `openapi: "3.0.3"
servers:
  - url: https://shared.example.test
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		const strictShared = `openapi: "3.0.3"
servers:
  - url: https://shared.example.test
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		var ambBase, ambHead strings.Builder
		ambBase.WriteString(weakShared)
		ambHead.WriteString(strictShared)
		for i := 1; i < 65; i++ {
			ambBase.WriteString("---\n")
			ambBase.WriteString(strictShared)
			ambHead.WriteString("---\n")
			ambHead.WriteString(strictShared)
		}
		start := time.Now()
		msgAmb := VerifyFileRemediation("api/loop18_b15_ambiguous_65.yaml", []byte(ambBase.String()), []byte(ambHead.String()), rules, pol)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("ambiguous 65-doc cap check took too long: %v", elapsed)
		}
		if msgAmb == "" || !strings.Contains(msgAmb, "verification limit") {
			t.Fatalf("expected 65 identical/ambiguous docs to fail closed with verification limit, got: %q", msgAmb)
		}
	})

	// B16: Swagger 2.0 MUST compute effective parameters (op-over-path `(in, name)` overrides)
	// before scanning body schemas and recording weakness flags.
	t.Run("b16_swagger2_overridden_weak_path_body_no_finding_and_partial_override_flagged", func(t *testing.T) {
		const soleOpOverriddenSpec = `swagger: "2.0"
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
        - name: body
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 20 }
      responses:
        "200": { description: ok }
`
		var assets []model.Asset
		fpSole, _ := ScanFileBytes("api/loop18_b16_sole_override.yaml", []byte(soleOpOverriddenSpec), pol, &assets)
		if len(fpSole.Findings) != 0 || fpSole.Hardening.HasWeakAPISchema || !fpSole.Hardening.HasStrictAPISchema {
			t.Fatalf("expected sole-op overridden weak path body to emit 0 findings and HasStrictAPISchema=true, got findings=%+v hardening=%+v", fpSole.Findings, fpSole.Hardening)
		}

		// Remediation: upgrading http->https while keeping overridden weak path body MUST pass.
		soleHTTPBase := strings.Replace(soleOpOverriddenSpec, "schemes: [https]", "schemes: [http]", 1)
		if msg := VerifyFileRemediation("api/loop18_b16_remed_keep_shadowed.yaml", []byte(soleHTTPBase), []byte(soleOpOverriddenSpec), rules, pol); msg != "" {
			t.Fatalf("expected http->https remediation with overridden weak path body to pass, got: %s", msg)
		}

		// Negative control: adding PUT /orders that does NOT override `(body, body)` MUST emit a finding on PUT!
		const multiOpPartialOverrideSpec = `swagger: "2.0"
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
        - name: body
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 20 }
      responses:
        "200": { description: ok }
    put:
      responses:
        "200": { description: ok }
`
		fpPartial, _ := ScanFileBytes("api/loop18_b16_partial_override.yaml", []byte(multiOpPartialOverrideSpec), pol, &assets)
		if len(fpPartial.Findings) == 0 || !fpPartial.Hardening.HasWeakAPISchema || fpPartial.Hardening.HasStrictAPISchema {
			t.Fatalf("expected PUT inheriting weak path body to emit a finding, got findings=%+v hardening=%+v", fpPartial.Findings, fpPartial.Hardening)
		}
		foundPutFinding := false
		for _, f := range fpPartial.Findings {
			if strings.Contains(f.Message, "PUT /orders") {
				foundPutFinding = true
			}
			if strings.Contains(f.Message, "POST /orders") {
				t.Fatalf("did not expect finding on POST /orders (which overrode body), got: %+v", f)
			}
		}
		if !foundPutFinding {
			t.Fatalf("expected finding specifically on PUT /orders, got: %+v", fpPartial.Findings)
		}
	})

	// B17: Swagger 2.0 `GET` (and all non-state-changing methods) MUST inventory inherited
	// path-level parameters and `$ref` parameters so deleting them during remediation is rejected.
	t.Run("b17_swagger2_get_inherited_path_param_deletion_rejected", func(t *testing.T) {
		for _, method := range []string{"get", "head", "options", "delete", "post", "put", "patch"} {
			t.Run(method, func(t *testing.T) {
				base := fmt.Sprintf(`swagger: "2.0"
host: api.example.com
schemes: [http]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: tenant
        in: query
        required: true
        type: string
        maxLength: 20
    %s:
      responses:
        "200": { description: ok }
`, method)
				cheatDelete := fmt.Sprintf(`swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    %s:
      responses:
        "200": { description: ok }
`, method)
				legitKeepPath := strings.Replace(base, "schemes: [http]", "schemes: [https]", 1)
				legitMoveToOp := fmt.Sprintf(`swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    %s:
      parameters:
        - name: tenant
          in: query
          required: true
          type: string
          maxLength: 20
      responses:
        "200": { description: ok }
`, method)
				if msg := VerifyFileRemediation("api/loop18_b17_"+method+"_cheat.yaml", []byte(base), []byte(cheatDelete), rules, pol); msg == "" {
					t.Fatalf("%s: expected deleting inherited path query:tenant during http->https remediation to be rejected", method)
				}
				if msg := VerifyFileRemediation("api/loop18_b17_"+method+"_keep.yaml", []byte(base), []byte(legitKeepPath), rules, pol); msg != "" {
					t.Fatalf("%s: expected preserving path query:tenant during http->https remediation to pass, got: %s", method, msg)
				}
				if msg := VerifyFileRemediation("api/loop18_b17_"+method+"_move.yaml", []byte(base), []byte(legitMoveToOp), rules, pol); msg != "" {
					t.Fatalf("%s: expected moving inherited path query:tenant onto operation to pass, got: %s", method, msg)
				}
			})
		}

		// Path-level external `$ref` parameter on GET /orders also cannot be deleted during remediation.
		const getPathRefBase = `swagger: "2.0"
host: api.example.com
schemes: [http]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - $ref: "external.yaml#/TenantQuery"
    get:
      responses:
        "200": { description: ok }
`
		const getPathRefCheatDelete = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		const getPathRefLegitInline = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: tenant
        in: query
        required: true
        type: string
        maxLength: 20
    get:
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop18_b17_get_ref_delete.yaml", []byte(getPathRefBase), []byte(getPathRefCheatDelete), rules, pol); msg == "" {
			t.Fatal("expected deleting path-level external $ref parameter on GET /orders to be rejected")
		}
		if msg := VerifyFileRemediation("api/loop18_b17_get_ref_inline.yaml", []byte(getPathRefBase), []byte(getPathRefLegitInline), rules, pol); msg != "" {
			t.Fatalf("expected resolving path-level external $ref parameter on GET /orders to inline query param to pass, got: %s", msg)
		}
	})
}
