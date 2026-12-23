package scanner

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func loop11APIHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop11CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningAPILoop11(t *testing.T) {
	t.Parallel()
	pol := loop11APIHardeningPolicy(t)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	t.Run("relaxed_to_strict_self_ref_bypasses_fail_closed", func(t *testing.T) {
		const weakOAS3Base = `openapi: "3.0.3"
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
            schema: {}
      responses:
        "200":
          description: ok
`
		const weakSw2Base = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema: {}
      responses:
        "200":
          description: ok
`

		cases := []struct {
			name string
			base string
			spec string
		}{
			{
				name: "oas30_allof_self_ref_items",
				base: weakOAS3Base,
				spec: `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    OpenArr:
      items:
        $ref: "#/components/schemas/OpenArr"
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/OpenArr"
                - type: array
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "swagger2_allof_self_ref_items",
				base: weakSw2Base,
				spec: `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
definitions:
  OpenArr:
    items:
      $ref: "#/definitions/OpenArr"
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            allOf:
              - $ref: "#/definitions/OpenArr"
              - type: array
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "oas31_allof_yaml_alias_unevaluated_properties",
				base: weakOAS3Base,
				spec: `openapi: "3.1.0"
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
              allOf:
                - &openNode
                  type: object
                  properties:
                    child: *openNode
              unevaluatedProperties: false
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "oas31_ref_sibling_unevaluated_properties_self_ref",
				base: weakOAS3Base,
				spec: `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    OpenBase:
      type: object
      properties:
        child:
          $ref: "#/components/schemas/OpenBase"
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/OpenBase"
              unevaluatedProperties: false
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "oas31_dependent_schemas_self_ref",
				base: weakOAS3Base,
				spec: `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    Bypass:
      properties:
        evil:
          $ref: "#/components/schemas/Bypass"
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
              dependentSchemas:
                id:
                  $ref: "#/components/schemas/Bypass"
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "oas31_if_then_else_self_ref",
				base: weakOAS3Base,
				spec: `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    CondBypass:
      properties:
        evil:
          $ref: "#/components/schemas/CondBypass"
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
                kind:
                  type: string
              if:
                properties:
                  kind:
                    const: special
              then:
                $ref: "#/components/schemas/CondBypass"
              else:
                type: object
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "oas31_then_yaml_alias_self_ref",
				base: weakOAS3Base,
				spec: `openapi: "3.1.0"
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
                kind:
                  type: string
              then: &condBypass
                properties:
                  evil: *condBypass
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "oas31_allof_pattern_properties_self_ref",
				base: weakOAS3Base,
				spec: `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    PatBypass:
      type: object
      patternProperties:
        "^x-":
          $ref: "#/components/schemas/PatBypass"
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/PatBypass"
              unevaluatedProperties: false
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "oas31_allof_prefix_items_self_ref",
				base: weakOAS3Base,
				spec: `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    TupleBypass:
      prefixItems:
        - $ref: "#/components/schemas/TupleBypass"
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/TupleBypass"
                - type: array
                - items: false
      responses:
        "200":
          description: ok
`,
			},
			{
				name: "oas31_nested_allof_referencing_outer_unclosed_allof_part",
				base: weakOAS3Base,
				spec: `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    OpenObj:
      type: object
      properties:
        nested:
          allOf:
            - $ref: "#/components/schemas/OpenObj"
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/OpenObj"
              unevaluatedProperties: false
      responses:
        "200":
          description: ok
`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var assets []model.Asset
				rel := "api/" + tc.name + ".yaml"
				fp, _ := ScanFileBytes(rel, []byte(tc.spec), pol, &assets)
				if loop11CountRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 || fp.Hardening.HasStrictAPISchema {
					t.Fatalf("%s: expected LATIS-HARD-003 findings > 0 and HasStrictAPISchema=false, got findings=%+v state=%+v",
						tc.name, fp.Findings, fp.Hardening)
				}
				if msg := VerifyFileRemediation(rel, []byte(tc.base), []byte(tc.spec), rules, pol); msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject weak -> bypass remediation", tc.name)
				}
			})
		}
	})

	t.Run("relaxed_memoization_never_pollutes_strict_cache", func(t *testing.T) {
		// POST /composed uses Part inside `allOf` with `unevaluatedProperties: false` (clean in relaxed allOf mode)
		// and `dependentSchemas` uses DepPart (clean in relaxed cond mode).
		// POST /direct_part and POST /direct_dep reference Part and DepPart standalone, where both MUST fail closed.
		spec := `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    Part:
      type: object
      properties:
        id:
          type: string
    DepPart:
      properties:
        tag:
          type: string
paths:
  /composed:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/Part"
              unevaluatedProperties: false
              dependentSchemas:
                id:
                  $ref: "#/components/schemas/DepPart"
      responses:
        "200":
          description: ok
  /direct_part:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Part"
      responses:
        "200":
          description: ok
  /direct_dep:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/DepPart"
      responses:
        "200":
          description: ok
`
		var assets []model.Asset
		fp, _ := ScanFileBytes("api/memo_isolation.yaml", []byte(spec), pol, &assets)
		if got := loop11CountRule(fp.Findings, policy.RuleHardeningAPISchema); got != 2 || fp.Hardening.HasStrictAPISchema {
			t.Fatalf("expected exactly 2 LATIS-HARD-003 findings (/direct_part and /direct_dep) and HasStrictAPISchema=false, got count=%d findings=%+v state=%+v",
				got, fp.Findings, fp.Hardening)
		}
	})

	t.Run("valid_self_recursive_strict_schemas_still_pass", func(t *testing.T) {
		cases := map[string]string{
			"oas30_strict_recursive_object_ref": `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    Node:
      type: object
      additionalProperties: false
      properties:
        id:
          type: string
        child:
          $ref: "#/components/schemas/Node"
paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Node"
      responses:
        "200":
          description: ok
`,
			"swagger2_strict_recursive_object_ref": `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
definitions:
  Node:
    type: object
    additionalProperties: false
    properties:
      id:
        type: string
      child:
        $ref: "#/definitions/Node"
paths:
  /tree:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            $ref: "#/definitions/Node"
      responses:
        "200":
          description: ok
`,
			"oas30_strict_recursive_yaml_alias": `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema: &node
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
                child: *node
      responses:
        "200":
          description: ok
`,
			"oas30_strict_recursive_allof_standalone_strict_ref": `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    StrictNode:
      type: object
      additionalProperties: false
      properties:
        id:
          type: string
        child:
          allOf:
            - $ref: "#/components/schemas/StrictNode"
          description: recursive child
paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/StrictNode"
      responses:
        "200":
          description: ok
`,
			"oas31_strict_recursive_allof_outer_ref": `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    Base:
      type: object
      properties:
        id:
          type: string
    TreeNode:
      allOf:
        - $ref: "#/components/schemas/Base"
        - type: object
          properties:
            child:
              $ref: "#/components/schemas/TreeNode"
      unevaluatedProperties: false
paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/TreeNode"
      responses:
        "200":
          description: ok
`,
			"oas31_strict_recursive_allof_outer_yaml_alias": `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema: &tree
              allOf:
                - type: object
                  properties:
                    id:
                      type: string
                    child: *tree
              unevaluatedProperties: false
      responses:
        "200":
          description: ok
`,
			"oas31_strict_recursive_dependent_schemas": `openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    StrictDep:
      type: object
      additionalProperties: false
      properties:
        id:
          type: string
        child:
          $ref: "#/components/schemas/StrictDep"
paths:
  /tree:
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
              dependentSchemas:
                id:
                  $ref: "#/components/schemas/StrictDep"
      responses:
        "200":
          description: ok
`,
		}

		for name, spec := range cases {
			t.Run(name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
					t.Fatalf("%s: expected 0 findings and HasStrictAPISchema=true, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("malformed_tag_directive_before_json_fails_closed", func(t *testing.T) {
		// Use a >1024-byte key so yaml/v3 rejects it and parseHardeningStructuredDocs
		// exercises stripLeadingYAMLCommentsAndDocMarker directly.
		longKey := "x-" + strings.Repeat("k", 1100)
		strictJSON := fmt.Sprintf(`{"openapi":"3.0.3",%q:"meta","servers":[{"url":"https:\/\/api.example.com"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}}}},"responses":{"200":{"description":"ok"}}}}}}`, longKey)
		vulnJSON := fmt.Sprintf(`{"openapi":"3.0.3",%q:"meta","servers":[{"url":"http:\/\/api.example.com"}],"paths":{"/orders":{"post":{"responses":{"200":{"description":"ok"}}}}}}`, longKey)
		baseVulnYAML := `openapi: "3.0.3"
servers:
  - url: http://api.example.com
paths:
  /orders:
    post:
      responses:
        "200":
          description: ok
`

		malformedHeaders := map[string]string{
			"bare_tag":              "%TAG\n---\n",
			"tag_space_only":        "%TAG \n---\n",
			"tag_tab_only":          "%TAG\t\n---\n",
			"missing_bang_handle":   "%TAG foo\n---\n",
			"missing_bang_two_toks": "%TAG foo tag:example.com,2000:\n---\n",
			"unclosed_handle":       "%TAG !x tag:example.com,2000:\n---\n",
			"triple_bang_handle":    "%TAG !!! tag:example.com,2000:\n---\n",
			"handle_underscore":     "%TAG !x_y! tag:example.com,2000:\n---\n",
			"handle_trailing_chars": "%TAG !x!y tag:example.com,2000:\n---\n",
			"missing_prefix":        "%TAG !x!\n---\n",
			"missing_prefix_spaces": "%TAG !x!   \n---\n",
			"comment_as_prefix":     "%TAG !x! # comment\n---\n",
			"extra_token":           "%TAG !x! a b\n---\n",
			"extra_token_tab":       "%TAG !x! a\tb\n---\n",
			"invalid_percent_hex":   "%TAG !x! tag:example.com/%ZZ\n---\n",
			"flow_indicator_prefix": "%TAG !x! ,bad\n---\n",
			"brace_in_prefix":       "%TAG !x! tag:{bad}\n---\n",
			"duplicate_handle":      "%TAG !x! tag:example.com,2000:a/\n%TAG !x! tag:example.com,2000:b/\n---\n",
			"missing_doc_start":     "%TAG !x! tag:example.com,2000:app/\n",
		}
		for name, hdr := range malformedHeaders {
			t.Run("reject_"+name, func(t *testing.T) {
				raw := []byte(hdr + strictJSON + "\n")
				if unwrapped, _ := stripLeadingYAMLCommentsAndDocMarker(raw); len(unwrapped) > 0 && strings.HasPrefix(string(unwrapped), "{") {
					t.Fatalf("%s: expected stripLeadingYAMLCommentsAndDocMarker to reject malformed %%TAG, got %q", name, string(unwrapped[:min(len(unwrapped), 40)]))
				}
				var assets []model.Asset
				fp, _ := ScanFileBytes("api/bad_tag_"+name+".yaml", raw, pol, &assets)
				if fp.Hardening.HasStrictAPISchema {
					t.Fatalf("%s: expected malformed %%TAG before JSON NOT to earn HasStrictAPISchema, got %+v", name, fp.Hardening)
				}
				if msg := VerifyFileRemediation("api/bad_tag_"+name+".yaml", []byte(baseVulnYAML), raw, rules, pol); msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject malformed %%TAG before JSON", name)
				}
			})
		}

		validHeaders := map[string]string{
			"primary_global":       "%YAML 1.2\n%TAG ! tag:example.com,2000:app/\n---\n",
			"primary_local":        "%YAML 1.2\n%TAG ! !\n---\n",
			"secondary_handle":     "%YAML 1.2\n%TAG !! tag:yaml.org,2002:\n---\n",
			"named_hyphen_comment": "%YAML 1.2\n%TAG !my-tag! tag:example.com,2000:app/%20v1 # valid comment\n---\n",
			"two_distinct_handles": "%YAML 1.2\n%TAG ! !local/\n%TAG !e! tag:example.com,2000:app/\n---\n",
		}
		for name, hdr := range validHeaders {
			t.Run("accept_"+name, func(t *testing.T) {
				var assets []model.Asset
				vulnRaw := []byte(hdr + vulnJSON + "\n")
				fixedRaw := []byte(hdr + strictJSON + "\n")

				fpVuln, _ := ScanFileBytes("api/good_tag_"+name+".yaml", vulnRaw, pol, &assets)
				if loop11CountRule(fpVuln.Findings, policy.RuleHardeningAPISchema) < 2 || fpVuln.Hardening.HasStrictAPISchema {
					t.Fatalf("%s vuln: expected >=2 findings and HasStrictAPISchema=false, got findings=%+v state=%+v",
						name, fpVuln.Findings, fpVuln.Hardening)
				}

				fpFixed, _ := ScanFileBytes("api/good_tag_"+name+".yaml", fixedRaw, pol, &assets)
				if len(fpFixed.Findings) != 0 || !fpFixed.Hardening.HasStrictAPISchema {
					t.Fatalf("%s fixed: expected 0 findings and HasStrictAPISchema=true, got findings=%+v state=%+v",
						name, fpFixed.Findings, fpFixed.Hardening)
				}

				if msg := VerifyFileRemediation("api/good_tag_"+name+".yaml", vulnRaw, fixedRaw, rules, pol); msg != "" {
					t.Fatalf("%s: expected VerifyFileRemediation to pass, got: %s", name, msg)
				}
			})
		}
	})

	t.Run("multidoc_openapi_inventory_per_op_isOpenAPI3", func(t *testing.T) {
		const swaggerDoc = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /legacy:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
      responses:
        "200": { description: ok }
`
		const oas3Doc = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /v3/orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string }
      responses:
        "200": { description: ok }
`

		t.Run("swagger2_then_oas3", func(t *testing.T) {
			inv := extractOpenAPISpecInventory([]byte(swaggerDoc + "---\n" + oas3Doc))
			if !inv.isOpenAPI {
				t.Fatalf("expected inv.isOpenAPI=true, got %+v", inv)
			}
			legacyOp := inv.ops[openAPIOpKey{isOpenAPI3: false, path: "/legacy", method: "post"}]
			if legacyOp == nil || legacyOp.opCount != 1 {
				t.Fatalf("expected Swagger 2.0 /legacy post op (opCount=1) in inventory, got %+v", legacyOp)
			}
			if inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/legacy", method: "post"}] != nil {
				t.Fatalf("expected no OpenAPI 3.0 entry for Swagger 2.0 /legacy")
			}
			if legacyOp.swaggerBodySchemas != 1 {
				t.Fatalf("expected /legacy swaggerBodySchemas=1, got %d", legacyOp.swaggerBodySchemas)
			}

			v3Op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/v3/orders", method: "post"}]
			if v3Op == nil || v3Op.opCount != 1 {
				t.Fatalf("expected OpenAPI 3.0 /v3/orders post op (opCount=1) in inventory, got %+v", v3Op)
			}
			if inv.ops[openAPIOpKey{isOpenAPI3: false, path: "/v3/orders", method: "post"}] != nil {
				t.Fatalf("expected no Swagger 2.0 entry for OpenAPI 3.0 /v3/orders")
			}
			if !v3Op.mediaTypesWithSchema["application/json"] || v3Op.mediaTypeSchemaCounts["application/json"] != 1 {
				t.Fatalf("expected /v3/orders mediaTypesWithSchema[application/json]=true and count=1, got %+v / %+v", v3Op.mediaTypesWithSchema, v3Op.mediaTypeSchemaCounts)
			}
		})

		t.Run("oas3_then_swagger2", func(t *testing.T) {
			inv := extractOpenAPISpecInventory([]byte(oas3Doc + "---\n" + swaggerDoc))
			if !inv.isOpenAPI {
				t.Fatalf("expected inv.isOpenAPI=true, got %+v", inv)
			}
			legacyOp := inv.ops[openAPIOpKey{isOpenAPI3: false, path: "/legacy", method: "post"}]
			if legacyOp == nil || legacyOp.opCount != 1 {
				t.Fatalf("expected Swagger 2.0 op /legacy (opCount=1), got %+v", legacyOp)
			}
			if inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/legacy", method: "post"}] != nil {
				t.Fatalf("expected no OpenAPI 3.0 entry for Swagger 2.0 /legacy")
			}
			v3Op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/v3/orders", method: "post"}]
			if v3Op == nil || v3Op.opCount != 1 {
				t.Fatalf("expected OpenAPI 3.0 op /v3/orders (opCount=1), got %+v", v3Op)
			}
			if inv.ops[openAPIOpKey{isOpenAPI3: false, path: "/v3/orders", method: "post"}] != nil {
				t.Fatalf("expected no Swagger 2.0 entry for OpenAPI 3.0 /v3/orders")
			}
		})

		t.Run("single_doc_swagger2_vs_oas3", func(t *testing.T) {
			swInv := extractOpenAPISpecInventory([]byte(swaggerDoc))
			if !swInv.isOpenAPI {
				t.Fatalf("expected pure Swagger 2.0 inv.isOpenAPI=true, got %+v", swInv)
			}
			if op := swInv.ops[openAPIOpKey{isOpenAPI3: false, path: "/legacy", method: "post"}]; op == nil || op.opCount != 1 {
				t.Fatalf("expected pure Swagger 2.0 op (opCount=1), got %+v", op)
			}
			if op := swInv.ops[openAPIOpKey{isOpenAPI3: true, path: "/legacy", method: "post"}]; op != nil {
				t.Fatalf("expected no OpenAPI 3.0 op entry in pure Swagger 2.0 doc, got %+v", op)
			}

			v3Inv := extractOpenAPISpecInventory([]byte(oas3Doc))
			if !v3Inv.isOpenAPI {
				t.Fatalf("expected pure OpenAPI 3.0 inv.isOpenAPI=true, got %+v", v3Inv)
			}
			if op := v3Inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/v3/orders", method: "post"}]; op == nil || op.opCount != 1 {
				t.Fatalf("expected pure OpenAPI 3.0 op (opCount=1), got %+v", op)
			}
			if op := v3Inv.ops[openAPIOpKey{isOpenAPI3: false, path: "/v3/orders", method: "post"}]; op != nil {
				t.Fatalf("expected no Swagger 2.0 op entry in pure OpenAPI 3.0 doc, got %+v", op)
			}
		})

		t.Run("colliding_path_method_preserves_oas3_and_swagger_bodies_order_independently", func(t *testing.T) {
			const swShared = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /shared:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
      responses:
        "200": { description: ok }
`
			const oas3Shared = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /shared:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string }
      responses:
        "200": { description: ok }
`
			for name, payload := range map[string]string{
				"swagger_first": swShared + "---\n" + oas3Shared,
				"oas3_first":    oas3Shared + "---\n" + swShared,
			} {
				inv := extractOpenAPISpecInventory([]byte(payload))
				swOp := inv.ops[openAPIOpKey{isOpenAPI3: false, path: "/shared", method: "post"}]
				if swOp == nil {
					t.Fatalf("%s: expected Swagger 2.0 /shared post op", name)
				}
				if swOp.opCount != 1 || swOp.swaggerBodySchemas != 1 || len(swOp.mediaTypesWithSchema) != 0 {
					t.Fatalf("%s: expected isolated Swagger 2.0 op (opCount=1, swaggerBodySchemas=1), got %+v", name, swOp)
				}
				oas3Op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/shared", method: "post"}]
				if oas3Op == nil {
					t.Fatalf("%s: expected OpenAPI 3.0 /shared post op", name)
				}
				if oas3Op.opCount != 1 || oas3Op.swaggerBodySchemas != 0 || !oas3Op.mediaTypesWithSchema["application/json"] || oas3Op.mediaTypeSchemaCounts["application/json"] != 1 {
					t.Fatalf("%s: expected isolated OpenAPI 3.0 op (opCount=1, application/json schema count=1), got %+v", name, oas3Op)
				}
			}
		})
	})
}
