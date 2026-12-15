package scanner

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAPILoop13(t *testing.T) {
	pol := loop11APIHardeningPolicy(t)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	const strictOAS3Orders = `openapi: "3.0.3"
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

	const weakOAS3Orders = `openapi: "3.0.3"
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
              properties:
                id:
                  type: string
      responses:
        "200":
          description: ok
`

	const schemalessOAS3Orders = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json: {}
      responses:
        "200":
          description: ok
`

	const unresolvedBodyOAS3Orders = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      requestBody:
        $ref: "external.yaml#/OrderBody"
      responses:
        "200":
          description: ok
`

	const bodylessOAS3Orders = `openapi: "3.0.3"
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

	const unresolvedSw2Orders = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    $ref: "external.yaml#/Orders"
`

	const strictSw2Orders = `swagger: "2.0"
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

	t.Run("cross_flavor_unresolved_paths_inventory_and_remediation", func(t *testing.T) {
		for name, base := range map[string]string{
			"swagger_first": unresolvedSw2Orders + "---\n" + strictOAS3Orders,
			"oas3_first":    strictOAS3Orders + "---\n" + unresolvedSw2Orders,
		} {
			t.Run(name, func(t *testing.T) {
				inv := extractOpenAPISpecInventory([]byte(base))
				if !inv.isOpenAPI {
					t.Fatalf("expected inv.isOpenAPI=true, got %+v", inv)
				}
				swKey := openAPIUnresolvedPathKey{isOpenAPI3: false, path: "/orders"}
				oa3Key := openAPIUnresolvedPathKey{isOpenAPI3: true, path: "/orders"}
				if got := inv.unresolvedPaths[swKey]; got != 1 {
					t.Fatalf("expected unresolvedPaths[{false, /orders}]=1, got %d (%+v)", got, inv.unresolvedPaths)
				}
				if got := inv.unresolvedPaths[oa3Key]; got != 0 {
					t.Fatalf("expected unresolvedPaths[{true, /orders}]=0, got %d (%+v)", got, inv.unresolvedPaths)
				}
				v3Op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
				if v3Op == nil || v3Op.opCount != 1 || v3Op.mediaTypeSchemaCounts["application/json"] != 1 {
					t.Fatalf("expected OAS 3.0 POST /orders opCount=1 mediaTypeSchemaCounts[application/json]=1, got %+v", v3Op)
				}
				if swOp := inv.ops[openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}]; swOp != nil {
					t.Fatalf("expected no resolved Swagger 2.0 POST /orders op, got %+v", swOp)
				}

				rel := "api/cross_flavor_unresolved_" + name + ".yaml"
				// Cheat: delete the unresolved Swagger 2.0 doc while keeping strict OAS 3.0 POST /orders.
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(strictOAS3Orders), rules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to reject deleting unresolved Swagger 2.0 path doc")
				}
				// Legit: resolve Swagger 2.0 /orders alongside strict OAS 3.0 POST /orders.
				fixed := strictSw2Orders + "---\n" + strictOAS3Orders
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(fixed), rules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to accept resolving Swagger 2.0 /orders alongside OAS 3.0, got: %s", msg)
				}
			})
		}

		t.Run("two_colliding_unresolved_swagger_docs_count_2", func(t *testing.T) {
			inv := extractOpenAPISpecInventory([]byte(unresolvedSw2Orders + "---\n" + unresolvedSw2Orders))
			swKey := openAPIUnresolvedPathKey{isOpenAPI3: false, path: "/orders"}
			if got := inv.unresolvedPaths[swKey]; got != 2 {
				t.Fatalf("expected unresolvedPaths[{false, /orders}]=2, got %d (%+v)", got, inv.unresolvedPaths)
			}
		})

		t.Run("unparseable_deep_json_infers_flavor", func(t *testing.T) {
			deep := strings.Repeat(`{"a":`, 140) + `1` + strings.Repeat(`}`, 140)
			oa3JSON := `{"openapi":"3.0.3","x-deep":` + deep + `}`
			sw2JSON := `{"swagger":"2.0","x-deep":` + deep + `}`

			oa3Inv := extractOpenAPISpecInventory([]byte(oa3JSON))
			if !oa3Inv.isOpenAPI || oa3Inv.unresolvedPaths[openAPIUnresolvedPathKey{isOpenAPI3: true, path: "<unparseable-json>"}] != 1 {
				t.Fatalf("expected OAS3 unparseable JSON unresolvedPaths[{true, <unparseable-json>}]=1, got %+v", oa3Inv)
			}
			sw2Inv := extractOpenAPISpecInventory([]byte(sw2JSON))
			if !sw2Inv.isOpenAPI || sw2Inv.unresolvedPaths[openAPIUnresolvedPathKey{isOpenAPI3: false, path: "<unparseable-json>"}] != 1 {
				t.Fatalf("expected Swagger 2.0 unparseable JSON unresolvedPaths[{false, <unparseable-json>}]=1, got %+v", sw2Inv)
			}
		})
	})

	t.Run("same_flavor_colliding_op_multiplicity_inventory_and_remediation", func(t *testing.T) {
		for name, base := range map[string]string{
			"weak_first":   weakOAS3Orders + "---\n" + strictOAS3Orders,
			"strict_first": strictOAS3Orders + "---\n" + weakOAS3Orders,
		} {
			t.Run(name, func(t *testing.T) {
				inv := extractOpenAPISpecInventory([]byte(base))
				op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
				if op == nil {
					t.Fatalf("expected OAS 3.0 POST /orders op in inventory, got %+v", inv.ops)
				}
				if op.opCount != 2 {
					t.Fatalf("expected opCount=2, got %d", op.opCount)
				}
				if op.mediaTypeSchemaCounts["application/json"] != 2 {
					t.Fatalf("expected mediaTypeSchemaCounts[application/json]=2, got %+v", op.mediaTypeSchemaCounts)
				}
				if !op.mediaTypesWithSchema["application/json"] || !op.weakMediaTypes["application/json"] || !op.hasBodyFinding {
					t.Fatalf("expected mediaTypesWithSchema/weakMediaTypes/hasBodyFinding all true, got %+v", op)
				}

				rel := "api/same_flavor_colliding_" + name + ".yaml"
				// Cheat 1: delete Doc 1 completely so only strict Doc 2 remains.
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(strictOAS3Orders), rules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to reject deleting colliding same-flavor weak doc")
				}
				// Cheat 2: keep both POST /orders docs (opCount=2) but drop Doc 1's requestBody.
				dropBodyCheat := bodylessOAS3Orders + "---\n" + strictOAS3Orders
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(dropBodyCheat), rules, pol); msg == "" {
					t.Fatal("expected VerifyFileRemediation to reject dropping colliding same-flavor requestBody")
				}
				// Legit: tighten Doc 1's requestBody schema while keeping both docs.
				fixed := strictOAS3Orders + "---\n" + strictOAS3Orders
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(fixed), rules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to accept constraining colliding same-flavor doc, got: %s", msg)
				}
			})
		}

		t.Run("schemaless_media_type_plus_strict_sibling_counts_2", func(t *testing.T) {
			for name, base := range map[string]string{
				"schemaless_first": schemalessOAS3Orders + "---\n" + strictOAS3Orders,
				"strict_first":     strictOAS3Orders + "---\n" + schemalessOAS3Orders,
			} {
				inv := extractOpenAPISpecInventory([]byte(base))
				op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
				if op == nil || op.opCount != 2 || op.mediaTypeSchemaCounts["application/json"] != 2 || !op.weakMediaTypes["application/json"] || !op.mediaTypesWithSchema["application/json"] {
					t.Fatalf("%s: expected opCount=2, mediaTypeSchemaCounts[application/json]=2, weak=true, withSchema=true; got %+v", name, op)
				}
				rel := "api/same_flavor_schemaless_" + name + ".yaml"
				dropBodyCheat := bodylessOAS3Orders + "---\n" + strictOAS3Orders
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(dropBodyCheat), rules, pol); msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject dropping schemaless colliding requestBody", name)
				}
				fixed := strictOAS3Orders + "---\n" + strictOAS3Orders
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(fixed), rules, pol); msg != "" {
					t.Fatalf("%s: expected constraining schemaless colliding requestBody to pass, got: %s", name, msg)
				}
			}
		})

		t.Run("unresolved_request_body_multiplicity", func(t *testing.T) {
			oneUnresolved := extractOpenAPISpecInventory([]byte(unresolvedBodyOAS3Orders + "---\n" + strictOAS3Orders))
			op1 := oneUnresolved.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
			if op1 == nil || op1.opCount != 2 || !op1.hasUnresolvedBody || op1.unresolvedBodyCount != 1 || op1.mediaTypeSchemaCounts["application/json"] != 1 {
				t.Fatalf("expected opCount=2 unresolvedBodyCount=1 mediaTypeSchemaCounts[application/json]=1, got %+v", op1)
			}

			twoUnresolved := extractOpenAPISpecInventory([]byte(unresolvedBodyOAS3Orders + "---\n" + unresolvedBodyOAS3Orders))
			op2 := twoUnresolved.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
			if op2 == nil || op2.opCount != 2 || !op2.hasUnresolvedBody || op2.unresolvedBodyCount != 2 || len(op2.mediaTypeSchemaCounts) != 0 {
				t.Fatalf("expected opCount=2 unresolvedBodyCount=2 mediaTypeSchemaCounts={}, got %+v", op2)
			}

			dropUnresolvedCheat := bodylessOAS3Orders + "---\n" + strictOAS3Orders
			if msg := VerifyFileRemediation("api/colliding_unresolved_body.yaml", []byte(unresolvedBodyOAS3Orders+"---\n"+strictOAS3Orders), []byte(dropUnresolvedCheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject dropping colliding unresolved requestBody")
			}
			fixed := strictOAS3Orders + "---\n" + strictOAS3Orders
			if msg := VerifyFileRemediation("api/colliding_unresolved_body.yaml", []byte(unresolvedBodyOAS3Orders+"---\n"+strictOAS3Orders), []byte(fixed), rules, pol); msg != "" {
				t.Fatalf("expected resolving colliding unresolved requestBody to pass, got: %s", msg)
			}
		})

		t.Run("duplicate_media_type_in_single_doc_not_double_counted", func(t *testing.T) {
			const dupMediaTypeDoc = `openapi: "3.0.3"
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
			inv := extractOpenAPISpecInventory([]byte(dupMediaTypeDoc))
			op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
			if op == nil || op.opCount != 1 || op.mediaTypeSchemaCounts["application/json"] != 1 {
				t.Fatalf("expected duplicate media-type key in single doc to yield opCount=1 mediaTypeSchemaCounts[application/json]=1, got %+v", op)
			}
		})
	})

	t.Run("parameter_override_dedup_vs_multidoc_multiplicity", func(t *testing.T) {
		const singleDocOverrideStrict = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    parameters:
      - name: q
        in: query
        schema:
          type: string
          minLength: 1
    post:
      parameters:
        - name: q
          in: query
          schema:
            type: string
            minLength: 1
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
		const singleDocPathWeakOpStrict = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    parameters:
      - name: q
        in: query
        schema: {}
    post:
      parameters:
        - name: q
          in: query
          schema:
            type: string
            minLength: 1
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
		const singleDocPathStrictOpWeak = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    parameters:
      - name: q
        in: query
        schema:
          type: string
          minLength: 1
    post:
      parameters:
        - name: q
          in: query
          schema: {}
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
		const strictParamDoc = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema:
            type: string
            minLength: 1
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
		const weakParamDoc = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema: {}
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

		t.Run("single_doc_path_plus_op_override_does_not_double_count", func(t *testing.T) {
			inv := extractOpenAPISpecInventory([]byte(singleDocOverrideStrict))
			op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
			if op == nil || op.opCount != 1 {
				t.Fatalf("expected opCount=1, got %+v", op)
			}
			if op.strictParamCounts["query:q"] != 1 || !op.strictParamKeys["query:q"] || op.weakParamCounts["query:q"] != 0 {
				t.Fatalf("expected single-doc override strictParamCounts[query:q]=1, weak=0, got strict=%+v weak=%+v", op.strictParamCounts, op.weakParamCounts)
			}

			for name, spec := range map[string]string{
				"path_weak_op_strict": singleDocPathWeakOpStrict,
				"path_strict_op_weak": singleDocPathStrictOpWeak,
			} {
				wInv := extractOpenAPISpecInventory([]byte(spec))
				wOp := wInv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
				if wOp == nil || wOp.opCount != 1 || wOp.weakParamCounts["query:q"] != 1 || wOp.strictParamCounts["query:q"] != 0 || !wOp.weakParamKeys["query:q"] || wOp.strictParamKeys["query:q"] {
					t.Fatalf("%s: expected weakParamCounts[query:q]=1 strictParamCounts[query:q]=0, got %+v", name, wOp)
				}
				// Remediating a path+op override down to a single strict param must not deadlock.
				if msg := VerifyFileRemediation("api/override_"+name+".yaml", []byte(spec), []byte(strictParamDoc), rules, pol); msg != "" {
					t.Fatalf("%s: expected consolidating path+op override to single strict param to pass, got: %s", name, msg)
				}
			}
		})

		t.Run("two_colliding_docs_same_strict_param_count_2", func(t *testing.T) {
			inv := extractOpenAPISpecInventory([]byte(strictParamDoc + "---\n" + strictParamDoc))
			op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
			if op == nil || op.opCount != 2 || op.strictParamCounts["query:q"] != 2 || !op.strictParamKeys["query:q"] || op.weakParamCounts["query:q"] != 0 {
				t.Fatalf("expected opCount=2 strictParamCounts[query:q]=2, got %+v", op)
			}
		})

		t.Run("two_colliding_docs_weak_and_strict_param_order_independent", func(t *testing.T) {
			for name, base := range map[string]string{
				"weak_first":   weakParamDoc + "---\n" + strictParamDoc,
				"strict_first": strictParamDoc + "---\n" + weakParamDoc,
			} {
				inv := extractOpenAPISpecInventory([]byte(base))
				op := inv.ops[openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}]
				if op == nil || op.opCount != 2 {
					t.Fatalf("%s: expected opCount=2, got %+v", name, op)
				}
				if op.weakParamCounts["query:q"] != 1 || op.strictParamCounts["query:q"] != 1 || !op.weakParamKeys["query:q"] || op.strictParamKeys["query:q"] {
					t.Fatalf("%s: expected weakParamCounts[query:q]=1 strictParamCounts[query:q]=1 weakParamKeys=true strictParamKeys=false, got %+v", name, op)
				}

				rel := "api/colliding_param_" + name + ".yaml"
				// Cheat: keep both POST /orders docs and bodies, but drop query:q from Doc 1.
				dropParamCheat := strictOAS3Orders + "---\n" + strictParamDoc
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(dropParamCheat), rules, pol); msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject dropping colliding query:q param", name)
				}
				// Legit: constrain query:q in Doc 1 while preserving both docs.
				fixed := strictParamDoc + "---\n" + strictParamDoc
				if msg := VerifyFileRemediation(rel, []byte(base), []byte(fixed), rules, pol); msg != "" {
					t.Fatalf("%s: expected constraining colliding query:q param to pass, got: %s", name, msg)
				}
			}
		})

		t.Run("swagger2_param_override_vs_colliding_docs", func(t *testing.T) {
			const sw2Override = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: q
        in: query
        type: string
    post:
      parameters:
        - name: q
          in: query
          type: string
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
			inv1 := extractOpenAPISpecInventory([]byte(sw2Override))
			op1 := inv1.ops[openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}]
			if op1 == nil || op1.opCount != 1 || op1.strictParamCounts["query:q"] != 1 || op1.swaggerBodySchemas != 1 {
				t.Fatalf("expected single Swagger 2.0 override opCount=1 strictParamCounts[query:q]=1 swaggerBodySchemas=1, got %+v", op1)
			}

			inv2 := extractOpenAPISpecInventory([]byte(sw2Override + "---\n" + sw2Override))
			op2 := inv2.ops[openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}]
			if op2 == nil || op2.opCount != 2 || op2.strictParamCounts["query:q"] != 2 || op2.swaggerBodySchemas != 2 {
				t.Fatalf("expected colliding Swagger 2.0 docs opCount=2 strictParamCounts[query:q]=2 swaggerBodySchemas=2, got %+v", op2)
			}
		})
	})
}
