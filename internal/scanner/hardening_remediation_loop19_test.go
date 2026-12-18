package scanner_test

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningRemediationLoop19(t *testing.T) {
	pol := hardeningPolicy(t, model.PackHardening)
	apiRules := []model.RuleID{policy.RuleHardeningAPISchema}

	// Black-box E2E verification of B15, B16, B17A, B17B, and B18 through public APIs.
	t.Run("b15_e2e_scheme_dependent_and_open_ended_server_templates", func(t *testing.T) {
		const repeatedSchemeBase = `openapi: "3.0.3"
servers:
  - url: "{s}://api.example.test/{s}"
    variables:
      s:
        default: http
        enum: [http, https]
security: [{ oauth: [] }]
paths:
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
		const repeatedSchemeDropHTTP = `openapi: "3.0.3"
servers:
  - url: "https://api.example.test/https"
security: [{ oauth: [] }]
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
		const repeatedSchemeKeepBoth = `openapi: "3.0.3"
servers:
  - url: "https://api.example.test/http"
  - url: "https://api.example.test/https"
security: [{ oauth: [] }]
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
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b15_drop_http_path.yaml", []byte(repeatedSchemeBase), []byte(repeatedSchemeDropHTTP), apiRules, pol); msg == "" {
			t.Fatal("expected black-box E2E rejection when `{s}://api.example.test/{s}` drops `/http`")
		}
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b15_keep_both_paths.yaml", []byte(repeatedSchemeBase), []byte(repeatedSchemeKeepBoth), apiRules, pol); msg != "" {
			t.Fatalf("expected black-box E2E acceptance when both `/http` and `/https` targets are retained, got: %s", msg)
		}

		const port80Base = `openapi: "3.0.3"
servers:
  - url: "{s}://api.example.test:80"
    variables:
      s:
        default: http
        enum: [http]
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
`
		const port80ToDefaultHTTPS = `openapi: "3.0.3"
servers:
  - url: "https://api.example.test"
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const port80ToExplicitHTTPS80 = `openapi: "3.0.3"
servers:
  - url: "https://api.example.test:80"
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b15_port80_pass.yaml", []byte(port80Base), []byte(port80ToDefaultHTTPS), apiRules, pol); msg != "" {
			t.Fatalf("expected `{s}://api.example.test:80` (s=http) -> `https://api.example.test` to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b15_port80_reject.yaml", []byte(port80Base), []byte(port80ToExplicitHTTPS80), apiRules, pol); msg == "" {
			t.Fatal("expected `{s}://api.example.test:80` (s=http) -> `https://api.example.test:80` to be rejected")
		}

		const openEndedBase = `openapi: "3.0.3"
servers:
  - url: "https://api.example.test/{tenant}"
    variables:
      tenant:
        default: a
security: [{ oauth: [] }]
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
		const openEndedLiteralHead = `openapi: "3.0.3"
servers:
  - url: "https://api.example.test/a"
security: [{ oauth: [] }]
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
		const openEndedKeptHead = `openapi: "3.0.3"
servers:
  - url: "https://api.example.test/{tenant}"
    variables:
      tenant:
        default: a
security: [{ oauth: [] }]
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
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b15_open_literal.yaml", []byte(openEndedBase), []byte(openEndedLiteralHead), apiRules, pol); msg == "" {
			t.Fatal("expected replacing open-ended default-only server variable with single literal `/a` to be rejected")
		}
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b15_open_kept.yaml", []byte(openEndedBase), []byte(openEndedKeptHead), apiRules, pol); msg != "" {
			t.Fatalf("expected keeping unchanged open-ended server template to pass, got: %s", msg)
		}
	})

	t.Run("b16_e2e_64_target_repeated_var_allocation_bounded", func(t *testing.T) {
		pVal := strings.Repeat("a", 256)
		pPath := strings.Repeat("{p}", 256)
		base := fmt.Sprintf(`openapi: "3.0.3"
servers:
  - url: "https://{v1}.{v2}.{v3}.example.test/%s"
    variables:
      v1: { default: a, enum: [a, b, c, d] }
      v2: { default: a, enum: [a, b, c, d] }
      v3: { default: a, enum: [a, b, c, d] }
      p: { default: %s, enum: [%s] }
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: id
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`, pPath, pVal, pVal)
		head := strings.Replace(base, "schema: {}", "schema: { type: string, minLength: 1, maxLength: 32 }", 1)

		// Warmup before heap measurement.
		_ = scanner.VerifyFileRemediation("api/e2e_l19_b16_warm.yaml", []byte(head), []byte(head), apiRules, pol)

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		msg := scanner.VerifyFileRemediation("api/e2e_l19_b16_256.yaml", []byte(base), []byte(head), apiRules, pol)
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)

		allocBytes := after.TotalAlloc - before.TotalAlloc
		t.Logf("E2E B16 rep=256 input=%dB alloc=%.2f MiB elapsed=%v", len(base), float64(allocBytes)/(1024*1024), elapsed)
		if elapsed > 5*time.Second {
			t.Fatalf("E2E B16 took too long: %v", elapsed)
		}
		if allocBytes > 10*1024*1024 {
			t.Fatalf("E2E B16 allocated %.2f MiB (limit 10.00 MiB)", float64(allocBytes)/(1024*1024))
		}
		if msg != "" {
			t.Fatalf("expected unchanged over-byte-budget server template to pass E2E, got: %s", msg)
		}
	})

	t.Run("b17_e2e_path_slash_override_and_65_shared_health_docs", func(t *testing.T) {
		const pathSlashBase = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security: [{ oauth: [] }]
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
		const pathSlashRemoved = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		const pathSlashKept = `openapi: "3.0.3"
servers:
  - url: https://a.example.test
security: [{ oauth: [] }]
paths:
  /orders:
    servers:
      - url: /
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b17a_removed.yaml", []byte(pathSlashBase), []byte(pathSlashRemoved), apiRules, pol); msg == "" {
			t.Fatal("expected E2E rejection when path-level `servers: [{url: /}]` override is removed")
		}
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b17a_kept.yaml", []byte(pathSlashBase), []byte(pathSlashKept), apiRules, pol); msg != "" {
			t.Fatalf("expected E2E acceptance when path-level `servers: [{url: /}]` override is preserved, got: %s", msg)
		}

		var base65, head65 strings.Builder
		for i := 0; i < 65; i++ {
			if i > 0 {
				base65.WriteString("---\n")
				head65.WriteString("---\n")
			}
			baseSchema := "{ type: string, minLength: 1, maxLength: 32 }"
			if i == 0 {
				baseSchema = "{}"
			}
			fmt.Fprintf(&base65, `openapi: "3.0.3"
servers: [{ url: https://api.example.test }]
security: [{ oauth: [] }]
paths:
  /health:
    get:
      parameters:
        - name: probe
          in: query
          schema: { type: string, minLength: 1, maxLength: 16 }
      responses:
        "200": { description: ok }
  /orders%d:
    get:
      parameters:
        - name: tenant
          in: query
          schema: %s
      responses:
        "200": { description: ok }
`, i, baseSchema)
			fmt.Fprintf(&head65, `openapi: "3.0.3"
servers: [{ url: https://api.example.test }]
security: [{ oauth: [] }]
paths:
  /health:
    get:
      parameters:
        - name: probe
          in: query
          schema: { type: string, minLength: 1, maxLength: 16 }
      responses:
        "200": { description: ok }
  /orders%d:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1, maxLength: 32 }
      responses:
        "200": { description: ok }
`, i)
		}
		start := time.Now()
		msg65 := scanner.VerifyFileRemediation("api/e2e_l19_b17b_65_shared_health.yaml", []byte(base65.String()), []byte(head65.String()), apiRules, pol)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("E2E B17B 65 docs took too long: %v", elapsed)
		}
		if msg65 != "" {
			t.Fatalf("expected E2E 65 uniquely assignable docs sharing GET /health to pass, got: %s", msg65)
		}
	})

	t.Run("b18_e2e_swagger_and_openapi_param_whitespace_sensitivity", func(t *testing.T) {
		const sw2Base = `swagger: "2.0"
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
    get:
      responses:
        "200": { description: ok }
`
		sw2Same := strings.Replace(sw2Base, "schemes: [http]", "schemes: [https]", 1)
		sw2Client := strings.Replace(sw2Same, "name: tenant", "name: client", 1)
		sw2Space := strings.Replace(sw2Same, "name: tenant", `name: "tenant "`, 1)

		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b18_same.yaml", []byte(sw2Base), []byte(sw2Same), apiRules, pol); msg != "" {
			t.Fatalf("expected exact Swagger 2.0 param name `tenant` to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b18_client.yaml", []byte(sw2Base), []byte(sw2Client), apiRules, pol); msg == "" {
			t.Fatal("expected renaming Swagger 2.0 param `tenant` -> `client` to be rejected")
		}
		if msg := scanner.VerifyFileRemediation("api/e2e_l19_b18_space.yaml", []byte(sw2Base), []byte(sw2Space), apiRules, pol); msg == "" {
			t.Fatal("expected renaming Swagger 2.0 param `tenant` -> `\"tenant \"` to be rejected")
		}

		// Also verify ScanFileBytes distinguishes `"body "` from `body` in Swagger 2.0 path-vs-op overrides.
		const sw2BodySpaceOverride = `swagger: "2.0"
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
        - name: "body "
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
		fp, _ := scanner.ScanFileBytes("api/e2e_l19_b18_body_space.yaml", []byte(sw2BodySpaceOverride), pol, &assets)
		if len(fp.Findings) == 0 || fp.Hardening.HasStrictAPISchema {
			t.Fatalf("expected Swagger 2.0 op `name: \"body \"` NOT to shadow weak path `name: body`, got findings=%+v state=%+v", fp.Findings, fp.Hardening)
		}
	})
}
