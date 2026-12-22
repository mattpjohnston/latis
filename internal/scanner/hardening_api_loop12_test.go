package scanner

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func loop12APIHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop12CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func buildOAS3RecursiveAllOfSpec(k int, nullableIdiom bool, rootViaAllOf bool, extraProp string) string {
	var b strings.Builder
	b.WriteString(`openapi: "3.0.3"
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
`)
	for i := 1; i <= k; i++ {
		if nullableIdiom {
			fmt.Fprintf(&b, `        p%d:
          nullable: true
          allOf:
            - $ref: "#/components/schemas/Node"
`, i)
		} else {
			fmt.Fprintf(&b, `        p%d:
          allOf:
            - $ref: "#/components/schemas/Node"
            - type: object
              additionalProperties: false
`, i)
		}
	}
	if extraProp != "" {
		b.WriteString(extraProp)
	}
	if rootViaAllOf {
		b.WriteString(`paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/Node"
      responses:
        "200":
          description: ok
`)
	} else {
		b.WriteString(`paths:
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
`)
	}
	return b.String()
}

func buildSwagger2RecursiveAllOfSpec(k int) string {
	var b strings.Builder
	b.WriteString(`swagger: "2.0"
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
`)
	for i := 1; i <= k; i++ {
		fmt.Fprintf(&b, `      p%d:
        allOf:
          - $ref: "#/definitions/Node"
          - type: object
            additionalProperties: false
`, i)
	}
	b.WriteString(`paths:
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
`)
	return b.String()
}

func buildOAS31RecursiveRefSiblingSpec(k int, closedWithUnevaluated bool) string {
	var b strings.Builder
	b.WriteString(`openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    Node:
      type: object
`)
	if !closedWithUnevaluated {
		b.WriteString("      additionalProperties: false\n")
	}
	b.WriteString(`      properties:
        id:
          type: string
`)
	for i := 1; i <= k; i++ {
		if closedWithUnevaluated {
			fmt.Fprintf(&b, `        p%d:
          $ref: "#/components/schemas/Node"
          unevaluatedProperties: false
`, i)
		} else {
			fmt.Fprintf(&b, `        p%d:
          $ref: "#/components/schemas/Node"
          type: object
          additionalProperties: false
`, i)
		}
	}
	b.WriteString(`paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Node"
`)
	if closedWithUnevaluated {
		b.WriteString("              unevaluatedProperties: false\n")
	}
	b.WriteString(`      responses:
        "200":
          description: ok
`)
	return b.String()
}

func TestHardeningAPILoop12(t *testing.T) {
	t.Parallel()
	pol := loop12APIHardeningPolicy(t)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	t.Run("recursive_allof_high_fanout_strict_passes_quickly", func(t *testing.T) {
		var yamlAnchorSpec strings.Builder
		yamlAnchorSpec.WriteString(`openapi: "3.0.3"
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
`)
		for i := 1; i <= 12; i++ {
			fmt.Fprintf(&yamlAnchorSpec, `                p%d:
                  nullable: true
                  allOf:
                    - *node
`, i)
		}
		yamlAnchorSpec.WriteString(`      responses:
        "200":
          description: ok
`)

		cases := map[string]string{
			"oas30_k7_allof_ref":                  buildOAS3RecursiveAllOfSpec(7, false, false, ""),
			"oas30_k12_allof_ref":                 buildOAS3RecursiveAllOfSpec(12, false, false, ""),
			"oas30_k12_allof_root_entry":          buildOAS3RecursiveAllOfSpec(12, false, true, ""),
			"oas30_k12_nullable_allof_idiom":      buildOAS3RecursiveAllOfSpec(12, true, false, ""),
			"oas30_k12_nullable_allof_root_entry": buildOAS3RecursiveAllOfSpec(12, true, true, ""),
			"oas30_k12_yaml_alias_allof":          yamlAnchorSpec.String(),
			"swagger2_k7_allof_ref":               buildSwagger2RecursiveAllOfSpec(7),
			"swagger2_k12_allof_ref":              buildSwagger2RecursiveAllOfSpec(12),
			"oas31_k10_ref_sibling_additional":    buildOAS31RecursiveRefSiblingSpec(10, false),
			"oas31_k10_ref_sibling_unevaluated":   buildOAS31RecursiveRefSiblingSpec(10, true),
		}

		for name, spec := range cases {
			t.Run(name, func(t *testing.T) {
				var assets []model.Asset
				start := time.Now()
				fp, _ := ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				elapsed := time.Since(start)
				if elapsed > 5*time.Second {
					t.Fatalf("%s: expected scan in <5s, took %v", name, elapsed)
				}
				if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
					t.Fatalf("%s: expected 0 findings and HasStrictAPISchema=true (elapsed=%v), got findings=%+v state=%+v",
						name, elapsed, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("recursive_allof_summary_shortcut_never_hides_weakness", func(t *testing.T) {
		var badMixinSpec strings.Builder
		badMixinSpec.WriteString(`openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    BadMixin:
      type: object
      additionalProperties: false
      properties:
        evil: {}
    Node:
      properties:
        id:
          type: string
`)
		for i := 1; i <= 8; i++ {
			fmt.Fprintf(&badMixinSpec, `        p%d:
          nullable: true
          allOf:
            - $ref: "#/components/schemas/Node"
`, i)
		}
		badMixinSpec.WriteString(`      allOf:
        - $ref: "#/components/schemas/BadMixin"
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
`)

		var unclosedNestedAllOfSpec strings.Builder
		unclosedNestedAllOfSpec.WriteString(`openapi: "3.1.0"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    OpenNode:
      type: object
      properties:
        id:
          type: string
`)
		for i := 1; i <= 8; i++ {
			fmt.Fprintf(&unclosedNestedAllOfSpec, `        p%d:
          allOf:
            - $ref: "#/components/schemas/OpenNode"
`, i)
		}
		unclosedNestedAllOfSpec.WriteString(`paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/OpenNode"
              unevaluatedProperties: false
      responses:
        "200":
          description: ok
`)

		const directAllOfCycleSpec = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
components:
  schemas:
    Loop:
      allOf:
        - $ref: "#/components/schemas/Loop"
        - type: object
          additionalProperties: false
paths:
  /loop:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Loop"
      responses:
        "200":
          description: ok
`

		cases := map[string]string{
			"k7_allof_plus_unconstrained_bad_prop": buildOAS3RecursiveAllOfSpec(7, false, false, "        bad: {}\n"),
			"k7_allof_plus_weak_sibling_branch": buildOAS3RecursiveAllOfSpec(7, false, false, `        pbad:
          allOf:
            - $ref: "#/components/schemas/Node"
            - properties:
                evil: {}
`),
			"k8_allof_plus_bad_mixin_never_cached_by_summary_only": badMixinSpec.String(),
			"k8_unclosed_outer_allof_part_nested_allof":            unclosedNestedAllOfSpec.String(),
			"direct_same_epoch_allof_cycle":                        directAllOfCycleSpec,
		}

		for name, spec := range cases {
			t.Run(name, func(t *testing.T) {
				var assets []model.Asset
				start := time.Now()
				fp, _ := ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				elapsed := time.Since(start)
				if elapsed > 5*time.Second {
					t.Fatalf("%s: expected scan in <5s, took %v", name, elapsed)
				}
				if loop12CountRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 || fp.Hardening.HasStrictAPISchema {
					t.Fatalf("%s: expected LATIS-HARD-003 findings > 0 and HasStrictAPISchema=false, got findings=%+v state=%+v",
						name, fp.Findings, fp.Hardening)
				}
				for _, f := range fp.Findings {
					if strings.Contains(f.Message, openAPISchemaBudgetExceededReason) {
						t.Fatalf("%s: expected real schema weakness rather than traversal budget exhaustion, got %q", name, f.Message)
					}
				}
			})
		}
	})

	t.Run("multidoc_swagger2_and_oas3_colliding_path_method_isolated_in_remediation", func(t *testing.T) {
		const weakSwaggerDoc = `swagger: "2.0"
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
      responses:
        "200":
          description: ok
`
		const strictSwaggerDoc = `swagger: "2.0"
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
              id:
                type: string
      responses:
        "200":
          description: ok
`
		const bodyDroppedSwaggerDoc = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200":
          description: ok
`
		const strictOAS3Doc = `openapi: "3.0.3"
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
      responses:
        "200":
          description: ok
`

		orders := map[string]struct {
			base         string
			fixedBoth    string
			droppedBody  string
			droppedSwDoc string
			droppedV3Doc string
		}{
			"swagger_first": {
				base:         weakSwaggerDoc + "---\n" + strictOAS3Doc,
				fixedBoth:    strictSwaggerDoc + "---\n" + strictOAS3Doc,
				droppedBody:  bodyDroppedSwaggerDoc + "---\n" + strictOAS3Doc,
				droppedSwDoc: strictOAS3Doc,
				droppedV3Doc: strictSwaggerDoc,
			},
			"oas3_first": {
				base:         strictOAS3Doc + "---\n" + weakSwaggerDoc,
				fixedBoth:    strictOAS3Doc + "---\n" + strictSwaggerDoc,
				droppedBody:  strictOAS3Doc + "---\n" + bodyDroppedSwaggerDoc,
				droppedSwDoc: strictOAS3Doc,
				droppedV3Doc: strictSwaggerDoc,
			},
		}

		for name, tc := range orders {
			t.Run(name, func(t *testing.T) {
				inv := extractOpenAPISpecInventory([]byte(tc.base))
				if !inv.isOpenAPI {
					t.Fatalf("expected inv.isOpenAPI=true, got %+v", inv)
				}
				swOp := inv.ops[openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}]
				if swOp == nil || swOp.opCount != 1 || !swOp.hasBodyFinding || swOp.swaggerBodySchemas != 1 || len(swOp.mediaTypesWithSchema) != 0 {
					t.Fatalf("expected isolated weak Swagger 2.0 POST /orders entry, got %+v", swOp)
				}
				v3Op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
				if v3Op == nil || v3Op.opCount != 1 || v3Op.hasBodyFinding || v3Op.swaggerBodySchemas != 0 || !v3Op.mediaTypesWithSchema["application/json"] {
					t.Fatalf("expected isolated strict OpenAPI 3.0 POST /orders entry, got %+v", v3Op)
				}

				rel := "api/colliding_" + name + ".yaml"

				// Cheat 1: delete the entire weak Swagger 2.0 document while keeping strict OAS 3.0 POST /orders.
				if msg := VerifyFileRemediation(rel, []byte(tc.base), []byte(tc.droppedSwDoc), rules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to reject deleting colliding Swagger 2.0 document")
				}

				// Cheat 2: keep the Swagger 2.0 document but drop its weak body parameter.
				if msg := VerifyFileRemediation(rel, []byte(tc.base), []byte(tc.droppedBody), rules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to reject dropping colliding Swagger 2.0 body parameter")
				}

				// Cheat 3: fix Swagger 2.0 but delete the strict OpenAPI 3.0 document.
				if msg := VerifyFileRemediation(rel, []byte(tc.base), []byte(tc.droppedV3Doc), rules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to reject deleting colliding strict OpenAPI 3.0 document")
				}

				// Legitimate remediation: constrain Swagger 2.0 POST /orders while preserving both docs.
				if msg := VerifyFileRemediation(rel, []byte(tc.base), []byte(tc.fixedBoth), rules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to accept fixing Swagger 2.0 alongside colliding OAS 3.0, got: %s", msg)
				}
			})
		}
	})
}
