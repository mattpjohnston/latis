package scanner_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAPILoop5(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("valid_json_in_yaml_yml_and_json_unicode_escapes", func(t *testing.T) {
		longKey := "x-" + strings.Repeat("k", 1100)
		cases := []struct {
			name     string
			relPath  string
			content  string
			minCount int
		}{
			{
				name:    "escaped_slash_and_surrogate_in_yaml",
				relPath: "api/openapi.yaml",
				content: `{
  "openapi": "3.0.3",
  "info": {"title": "Pay \ud83d\udcb3 API", "version": "1.0.0"},
  "servers": [{"url": "http:\/\/api.example.com\/v1"}],
  "paths": {
    "\/pay": {
      "post": {
        "security": [],
        "requestBody": {
          "content": {
            "application\/json": {
              "schema": {"type": "object", "properties": {"id": {"type": "string"}}}
            }
          }
        }
      }
    }
  }
}`,
				minCount: 3,
			},
			{
				name:     "leading_tab_in_yml",
				relPath:  "api/openapi.yml",
				content:  "\t" + `{"openapi":"3.0.3","servers":[{"url":"http://api.example.com"}],"paths":{"/pay":{"post":{"security":[],"requestBody":{"content":{"application/json":{"schema":{}}}}}}}}`,
				minCount: 3,
			},
			{
				name:     "over_1024_byte_key_in_yaml",
				relPath:  "api/longkey.yaml",
				content:  fmt.Sprintf(`{"openapi":"3.0.3",%q:"meta","servers":[{"url":"http://api.example.com"}],"paths":{"/pay":{"post":{"security":[]}}}}`, longKey),
				minCount: 2,
			},
			{
				name:     "unicode_escaped_openapi_key_in_yaml",
				relPath:  "api/escaped.yaml",
				content:  `{"\u006fpenapi":"3.0.3","servers":[{"url":"http://api.example.com"}],"paths":{"/pay":{"post":{"security":[]}}}}`,
				minCount: 2,
			},
			{
				name:     "unicode_escaped_openapi_key_in_json",
				relPath:  "api/escaped.json",
				content:  `{"\u006fpenapi":"3.0.3","servers":[{"url":"http://api.example.com"}],"paths":{"/pay":{"post":{"security":[]}}}}`,
				minCount: 2,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes(tc.relPath, []byte(tc.content), pol, &assets)
				got := countRule(fp.Findings, policy.RuleHardeningAPISchema)
				if got < tc.minCount {
					t.Fatalf("%s: expected >=%d LATIS-HARD-003 findings, got %d: %+v", tc.relPath, tc.minCount, got, fp.Findings)
				}
				if !fp.Hardening.HasWeakAPISchema || fp.Hardening.HasStrictAPISchema || len(fp.Hardening.APISchemaControls) != 0 {
					t.Fatalf("%s: expected HasWeakAPISchema=true, HasStrictAPISchema=false, empty controls; got %+v", tc.relPath, fp.Hardening)
				}
			})
		}

		// Leading-tab JSON remediation identity check must also preserve POST /pay (never skip via yaml.v3 error).
		baseTabJSON := "\t" + `{"openapi":"3.0.3","servers":[{"url":"http://api.example.com"}],"paths":{"/pay":{"post":{"security":[]}}}}`
		cheatHealthJSON := `{"openapi":"3.0.3","servers":[{"url":"https://api.example.com"}],"security":[{"oauth":[]}],"paths":{"/health":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
		for _, rel := range []string{"api/openapi.json", "api/openapi.yaml"} {
			if msg := scanner.VerifyFileRemediation(rel, []byte(baseTabJSON), []byte(cheatHealthJSON), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
				t.Fatalf("%s: expected VerifyFileRemediation to reject dropping POST /pay from leading-tab JSON OpenAPI", rel)
			}
		}
	})

	t.Run("case_distinct_openapi_keys_keep_strict_posture", func(t *testing.T) {
		strictCaseDistinctYAML := `openapi: 3.0.3
info:
  title: Orders API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
security:
  - bearerAuth: []
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Order"
  /legacy-orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/order"
components:
  schemas:
    Order:
      type: object
      additionalProperties: false
      properties:
        id:
          type: string
        ID:
          type: string
    order:
      type: object
      additionalProperties: false
      properties:
        code:
          type: string
        CODE:
          type: string
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("api/case_distinct.yaml", []byte(strictCaseDistinctYAML), pol, &assets)
		if len(fp.Findings) != 0 {
			t.Fatalf("expected 0 findings for case-distinct OpenAPI keys, got %+v", fp.Findings)
		}
		if fp.Hardening.HasWeakAPISchema || !fp.Hardening.HasStrictAPISchema {
			t.Fatalf("expected HasStrictAPISchema=true and HasWeakAPISchema=false, got %+v", fp.Hardening)
		}
		for _, want := range []string{
			"openapi-strict:post:/orders",
			"openapi-auth:post:/orders",
			"openapi-body:post:/orders",
			"openapi-strict:post:/legacy-orders",
			"openapi-auth:post:/legacy-orders",
			"openapi-body:post:/legacy-orders",
		} {
			if !slices.Contains(fp.Hardening.APISchemaControls, want) {
				t.Fatalf("expected APISchemaControls to contain %q, got %v", want, fp.Hardening.APISchemaControls)
			}
		}

		// Genuine remediation to a case-distinct strict spec must be accepted.
		baseWeak := strings.Replace(strictCaseDistinctYAML, "https://api.example.com/v1", "http://api.example.com/v1", 1)
		if msg := scanner.VerifyFileRemediation("api/case_distinct.yaml", []byte(baseWeak), []byte(strictCaseDistinctYAML), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept case-distinct strict OpenAPI remediation, got: %s", msg)
		}
	})

	t.Run("root_yaml_merge_key_supplying_openapi_or_swagger_fails_closed", func(t *testing.T) {
		rootMergeOA3 := `x-meta: &meta
  openapi: "3.0.3"
<<: *meta
servers:
  - url: http://api.example.com
paths:
  /orders:
    post:
      security: []
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("api/root_merge_oa3.yaml", []byte(rootMergeOA3), pol, &assets)
		if countRule(fp.Findings, policy.RuleHardeningAPISchema) < 3 {
			t.Fatalf("expected merge-key + HTTP + disabled-auth LATIS-HARD-003 findings, got %+v", fp.Findings)
		}
		if !fp.Hardening.HasWeakAPISchema || fp.Hardening.HasStrictAPISchema || len(fp.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected root << merge OpenAPI doc to fail closed, got %+v", fp.Hardening)
		}

		var hasMergeFinding bool
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleHardeningAPISchema && strings.Contains(f.Message, "YAML merge key '<<'") {
				hasMergeFinding = true
			}
		}
		if !hasMergeFinding {
			t.Fatalf("expected YAML merge key finding on root << OpenAPI doc, got %+v", fp.Findings)
		}

		// Sequence-of-aliases root merge supplying `swagger: "2.0"` must also be detected and fail closed.
		rootMergeSeqSw2 := `x-info: &info
  info:
    title: Legacy
    version: "1.0"
x-ver: &ver
  swagger: "2.0"
<<: [*info, *ver]
host: api.example.com
schemes:
  - https
security:
  - apiKey: []
paths:
  /orders:
    get:
      responses:
        "200":
          description: ok
`
		fpSw, _ := scanner.ScanFileBytes("api/root_merge_sw2.yaml", []byte(rootMergeSeqSw2), pol, &assets)
		if countRule(fpSw.Findings, policy.RuleHardeningAPISchema) == 0 {
			t.Fatalf("expected LATIS-HARD-003 for sequence root << merge supplying swagger 2.0, got %+v", fpSw.Findings)
		}
		if !fpSw.Hardening.HasWeakAPISchema || fpSw.Hardening.HasStrictAPISchema || len(fpSw.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected sequence root << merge Swagger doc to fail closed, got %+v", fpSw.Hardening)
		}

		// Remediation identity must also detect root << merge OpenAPI docs and reject dropping POST /orders.
		cheatDropOrders := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /health:
    get:
      responses:
        "200":
          description: ok
`
		if msg := scanner.VerifyFileRemediation("api/root_merge_oa3.yaml", []byte(rootMergeOA3), []byte(cheatDropOrders), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping POST /orders from root << merge OpenAPI doc")
		}
	})

	t.Run("quoted_merge_key_literal_not_misflagged_and_self_ref_cycle_fails_closed", func(t *testing.T) {
		quotedMergeYAML := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /ops:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                "<<":
                  type: string
`
		var assets []model.Asset
		fpYAML, _ := scanner.ScanFileBytes("api/quoted_merge.yaml", []byte(quotedMergeYAML), pol, &assets)
		if len(fpYAML.Findings) != 0 || !fpYAML.Hardening.HasStrictAPISchema || fpYAML.Hardening.HasWeakAPISchema {
			t.Fatalf("quoted YAML \"<<\" property must not be falsely flagged as merge key; got findings=%+v state=%+v", fpYAML.Findings, fpYAML.Hardening)
		}

		quotedMergeJSON := `{
  "openapi": "3.0.3",
  "servers": [{"url": "https://api.example.com"}],
  "security": [{"oauth": []}],
  "paths": {
    "/ops": {
      "post": {
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                  "<<": {"type": "string"}
                }
              }
            }
          }
        }
      }
    }
  }
}`
		fpJSON, _ := scanner.ScanFileBytes("api/quoted_merge.json", []byte(quotedMergeJSON), pol, &assets)
		if len(fpJSON.Findings) != 0 || !fpJSON.Hardening.HasStrictAPISchema || fpJSON.Hardening.HasWeakAPISchema {
			t.Fatalf("JSON \"<<\" property must not be falsely flagged as merge key; got findings=%+v state=%+v", fpJSON.Findings, fpJSON.Hardening)
		}

		// Self-referential `$ref` cycle (`Loop -> Loop`) must fail closed (never credited as strict).
		selfRefCycleYAML := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /loop:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Loop"
components:
  schemas:
    Loop:
      $ref: "#/components/schemas/Loop"
`
		fpLoop, _ := scanner.ScanFileBytes("api/self_ref_loop.yaml", []byte(selfRefCycleYAML), pol, &assets)
		if countRule(fpLoop.Findings, policy.RuleHardeningAPISchema) == 0 {
			t.Fatalf("expected LATIS-HARD-003 for self-referential Loop -> Loop $ref cycle, got %+v", fpLoop.Findings)
		}
		if !fpLoop.Hardening.HasWeakAPISchema || fpLoop.Hardening.HasStrictAPISchema || len(fpLoop.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected Loop -> Loop cycle to withhold strict posture, got %+v", fpLoop.Hardening)
		}

		// Two-node unguarded `$ref` cycle (`A -> B -> A`) inside `allOf` must also fail closed.
		allOfCycleYAML := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /loop:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/A"
                - type: object
                  additionalProperties: false
components:
  schemas:
    A:
      $ref: "#/components/schemas/B"
    B:
      $ref: "#/components/schemas/A"
`
		fpAllOfLoop, _ := scanner.ScanFileBytes("api/allof_ref_loop.yaml", []byte(allOfCycleYAML), pol, &assets)
		if countRule(fpAllOfLoop.Findings, policy.RuleHardeningAPISchema) == 0 || fpAllOfLoop.Hardening.HasStrictAPISchema {
			t.Fatalf("expected allOf A -> B -> A cycle to fail closed, got findings=%+v state=%+v", fpAllOfLoop.Findings, fpAllOfLoop.Hardening)
		}
	})

	t.Run("pathitem_ref_with_siblings_inspected", func(t *testing.T) {
		pathItemSiblingsYAML := `openapi: 3.1.0
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    $ref: "#/components/pathItems/ReadOnly"
    servers:
      - url: http://insecure.example.com
    parameters:
      - name: filter
        in: query
        schema: {}
    post:
      security: []
      requestBody:
        content:
          application/json:
            schema: {}
components:
  pathItems:
    ReadOnly:
      get:
        responses:
          "200":
            description: ok
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("api/pathitem_siblings.yaml", []byte(pathItemSiblingsYAML), pol, &assets)
		if countRule(fp.Findings, policy.RuleHardeningAPISchema) < 4 {
			t.Fatalf("expected >=4 LATIS-HARD-003 findings on PathItem $ref siblings (HTTP server, param schema, disabled auth, empty body schema), got %+v", fp.Findings)
		}
		if !fp.Hardening.HasWeakAPISchema || fp.Hardening.HasStrictAPISchema || len(fp.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected PathItem $ref with weak siblings to withhold strict posture, got %+v", fp.Hardening)
		}

		// Remediation identity must also inspect sibling operations alongside PathItem $ref.
		dropPostCheat := `openapi: 3.1.0
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    $ref: "#/components/pathItems/ReadOnly"
components:
  pathItems:
    ReadOnly:
      get:
        responses:
          "200":
            description: ok
`
		if msg := scanner.VerifyFileRemediation("api/pathitem_siblings.yaml", []byte(pathItemSiblingsYAML), []byte(dropPostCheat), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping sibling POST /orders from PathItem $ref")
		}
	})

	t.Run("depth_over_32_ref_chain_fails_closed", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /deep:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/S0"
components:
  schemas:
`)
		for i := 0; i < 33; i++ {
			fmt.Fprintf(&b, "    S%d:\n      $ref: \"#/components/schemas/S%d\"\n", i, i+1)
		}
		b.WriteString("    S33: {}\n")

		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("api/deep_chain.yaml", []byte(b.String()), pol, &assets)
		if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
			t.Fatalf("expected LATIS-HARD-003 for 33-hop $ref chain, got %+v", fp.Findings)
		}
		if !fp.Hardening.HasWeakAPISchema || fp.Hardening.HasStrictAPISchema || len(fp.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected 33-hop $ref chain to fail closed, got %+v", fp.Hardening)
		}
		var hasDepthMsg bool
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleHardeningAPISchema && strings.Contains(f.Message, "maximum static verification depth") {
				hasDepthMsg = true
			}
		}
		if !hasDepthMsg {
			t.Fatalf("expected finding mentioning maximum static verification depth, got %+v", fp.Findings)
		}

		// Deep `allOf` $ref chain (> 32 hops) must also fail closed in collectOpenAPIAllOfPart.
		var bAllOf strings.Builder
		bAllOf.WriteString(`openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /deep-allof:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/S0"
                - type: object
                  additionalProperties: false
components:
  schemas:
`)
		for i := 0; i < 33; i++ {
			fmt.Fprintf(&bAllOf, "    S%d:\n      $ref: \"#/components/schemas/S%d\"\n", i, i+1)
		}
		bAllOf.WriteString("    S33: {}\n")
		fpAllOf, _ := scanner.ScanFileBytes("api/deep_allof_chain.yaml", []byte(bAllOf.String()), pol, &assets)
		if countRule(fpAllOf.Findings, policy.RuleHardeningAPISchema) == 0 || fpAllOf.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 33-hop allOf $ref chain to fail closed, got findings=%+v state=%+v", fpAllOf.Findings, fpAllOf.Hardening)
		}
	})

	t.Run("per_operation_auth_and_body_control_keys", func(t *testing.T) {
		mixedSpec := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /secrets:
    get:
      responses:
        "200":
          description: ok
  /payments:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                amount:
                  type: integer
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("api/mixed.yaml", []byte(mixedSpec), pol, &assets)
		if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
			t.Fatalf("expected clean strict mixed spec, got findings=%+v state=%+v", fp.Findings, fp.Hardening)
		}
		for _, want := range []string{
			"openapi-strict:get:/secrets",
			"openapi-auth:get:/secrets",
			"openapi-strict:post:/payments",
			"openapi-auth:post:/payments",
			"openapi-body:post:/payments",
		} {
			if !slices.Contains(fp.Hardening.APISchemaControls, want) {
				t.Fatalf("expected APISchemaControls to contain %q, got %v", want, fp.Hardening.APISchemaControls)
			}
		}

		// Adding `security: []` on GET /secrets must drop `openapi-auth:get:/secrets`.
		getNoAuthSpec := strings.Replace(mixedSpec, "    get:\n", "    get:\n      security: []\n", 1)
		fpNoGetAuth, _ := scanner.ScanFileBytes("api/mixed.yaml", []byte(getNoAuthSpec), pol, &assets)
		if slices.Contains(fpNoGetAuth.Hardening.APISchemaControls, "openapi-auth:get:/secrets") {
			t.Fatalf("expected security: [] on GET /secrets to remove openapi-auth:get:/secrets, got %v", fpNoGetAuth.Hardening.APISchemaControls)
		}
		if !slices.Contains(fpNoGetAuth.Hardening.APISchemaControls, "openapi-auth:post:/payments") {
			t.Fatalf("expected POST /payments auth control to remain present, got %v", fpNoGetAuth.Hardening.APISchemaControls)
		}

		// Removing top-level security from read-only GET /secrets spec must drop `openapi-auth:get:/secrets`.
		readOnlyBase := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /secrets:
    get:
      responses:
        "200":
          description: ok
`
		readOnlyNoSec := strings.Replace(readOnlyBase, "security:\n  - oauth: []\n", "", 1)
		fpROBase, _ := scanner.ScanFileBytes("api/readonly.yaml", []byte(readOnlyBase), pol, &assets)
		fpRONoSec, _ := scanner.ScanFileBytes("api/readonly.yaml", []byte(readOnlyNoSec), pol, &assets)
		if !slices.Contains(fpROBase.Hardening.APISchemaControls, "openapi-auth:get:/secrets") {
			t.Fatalf("expected read-only GET /secrets with top-level security to emit openapi-auth:get:/secrets, got %v", fpROBase.Hardening.APISchemaControls)
		}
		if slices.Contains(fpRONoSec.Hardening.APISchemaControls, "openapi-auth:get:/secrets") {
			t.Fatalf("expected removing top-level security on GET /secrets to drop openapi-auth:get:/secrets, got %v", fpRONoSec.Hardening.APISchemaControls)
		}

		// Deleting requestBody from POST /payments must drop `openapi-body:post:/payments`.
		postNoBodySpec := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /payments:
    post:
      responses:
        "200":
          description: ok
`
		fpNoBody, _ := scanner.ScanFileBytes("api/mixed.yaml", []byte(postNoBodySpec), pol, &assets)
		if slices.Contains(fpNoBody.Hardening.APISchemaControls, "openapi-body:post:/payments") {
			t.Fatalf("expected deleting requestBody from POST /payments to drop openapi-body:post:/payments, got %v", fpNoBody.Hardening.APISchemaControls)
		}
		if !slices.Contains(fpNoBody.Hardening.APISchemaControls, "openapi-auth:post:/payments") {
			t.Fatalf("expected POST /payments without requestBody to still emit openapi-auth:post:/payments, got %v", fpNoBody.Hardening.APISchemaControls)
		}

		// Swagger 2.0 strict body parameter must also emit `openapi-body:post:/payments` and `openapi-auth:get:/secrets`.
		swagger2Spec := `swagger: "2.0"
host: api.example.com
schemes:
  - https
security:
  - apiKey: []
paths:
  /secrets:
    get:
      responses:
        "200":
          description: ok
  /payments:
    post:
      parameters:
        - name: body
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              amount:
                type: integer
      responses:
        "200":
          description: ok
`
		fpSw2, _ := scanner.ScanFileBytes("api/swagger2.yaml", []byte(swagger2Spec), pol, &assets)
		if len(fpSw2.Findings) != 0 || !fpSw2.Hardening.HasStrictAPISchema {
			t.Fatalf("expected strict Swagger 2.0 spec to pass, got findings=%+v state=%+v", fpSw2.Findings, fpSw2.Hardening)
		}
		for _, want := range []string{
			"openapi-strict:get:/secrets",
			"openapi-auth:get:/secrets",
			"openapi-strict:post:/payments",
			"openapi-auth:post:/payments",
			"openapi-body:post:/payments",
		} {
			if !slices.Contains(fpSw2.Hardening.APISchemaControls, want) {
				t.Fatalf("expected Swagger 2.0 APISchemaControls to contain %q, got %v", want, fpSw2.Hardening.APISchemaControls)
			}
		}
	})

	t.Run("remediation_identity_rejects_deleting_oa3_param_and_noncanonical_method_ops", func(t *testing.T) {
		dummyHealth := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /health:
    get:
      responses:
        "200":
          description: ok
`
		// 1. Operation-level OpenAPI 3 parameter with unconstrained object schema on GET /orders.
		vulnOpParam := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          schema:
            type: object
            properties:
              status:
                type: string
      responses:
        "200":
          description: ok
`
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(vulnOpParam), []byte(dummyHealth), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting vulnerable OpenAPI 3 parameter op GET /orders")
		} else if !strings.Contains(msg, "GET /orders") {
			t.Fatalf("expected remediation error mentioning GET /orders, got: %s", msg)
		}

		// Legitimate fix adding additionalProperties: false on the query parameter schema must pass.
		fixedOpParam := strings.Replace(vulnOpParam, "            type: object\n", "            type: object\n            additionalProperties: false\n", 1)
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(vulnOpParam), []byte(fixedOpParam), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept constraining GET /orders parameter schema, got: %s", msg)
		}

		// 2. Path-level OpenAPI 3 parameter with unconstrained object schema on /orders.
		vulnPathParam := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    parameters:
      - name: filter
        in: query
        schema: {}
    get:
      responses:
        "200":
          description: ok
`
		if msg := scanner.VerifyFileRemediation("api/path_params.yaml", []byte(vulnPathParam), []byte(dummyHealth), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting GET /orders with vulnerable path-level parameter")
		}

		// 3. Non-canonical HTTP method `POST` on `/orders`.
		vulnNonCanonical := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    POST:
      security: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                id:
                  type: string
`
		if msg := scanner.VerifyFileRemediation("api/noncanon.yaml", []byte(vulnNonCanonical), []byte(dummyHealth), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting vulnerable non-canonical POST /orders")
		} else if !strings.Contains(msg, "POST /orders") {
			t.Fatalf("expected remediation error mentioning POST /orders, got: %s", msg)
		}

		// Renaming POST -> post while dropping requestBody must also be rejected.
		cheatDropBody := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      responses:
        "200":
          description: ok
`
		if msg := scanner.VerifyFileRemediation("api/noncanon.yaml", []byte(vulnNonCanonical), []byte(cheatDropBody), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject canonicalizing POST -> post while dropping weak requestBody")
		}

		// Legitimate fix canonicalizing POST -> post, restoring auth, and tightening requestBody must pass.
		fixedCanonical := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
`
		if msg := scanner.VerifyFileRemediation("api/noncanon.yaml", []byte(vulnNonCanonical), []byte(fixedCanonical), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept canonicalized strict post /orders, got: %s", msg)
		}
	})
}
