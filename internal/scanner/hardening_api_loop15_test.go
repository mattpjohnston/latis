package scanner

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAPILoop15(t *testing.T) {
	t.Parallel()
	pol := loop11APIHardeningPolicy(t)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	const bareOAS3Orders = `openapi: "3.0.3"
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
	const strictBodyOAS3 = `openapi: "3.0.3"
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
                  maxLength: 64
      responses:
        "200":
          description: ok
`
	const weakBodyOAS3 = `openapi: "3.0.3"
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
      responses:
        "200":
          description: ok
`
	const weakQueryFilterOAS3 = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: filter
          in: query
          schema:
            type: object
      responses:
        "200":
          description: ok
`
	const strictQueryFilterOAS3 = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: filter
          in: query
          schema:
            type: string
            maxLength: 64
      responses:
        "200":
          description: ok
`
	const strictQueryQOAS3 = `openapi: "3.0.3"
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
            maxLength: 64
      responses:
        "200":
          description: ok
`
	const strictBodyAndQueryFilterOAS3 = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: filter
          in: query
          schema:
            type: string
            maxLength: 64
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
                  maxLength: 64
      responses:
        "200":
          description: ok
`
	const strictBodyAndQueryQOAS3 = `openapi: "3.0.3"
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
            maxLength: 64
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
                  maxLength: 64
      responses:
        "200":
          description: ok
`
	const strictQueryQWeakBodyOAS3 = `openapi: "3.0.3"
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
            maxLength: 64
      requestBody:
        content:
          application/json:
            schema:
              type: object
      responses:
        "200":
          description: ok
`

	const bareSw2Orders = `swagger: "2.0"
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
	const unresolvedParamSw2 = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200":
          description: ok
`
	const strictBodySw2 = `swagger: "2.0"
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
                maxLength: 64
      responses:
        "200":
          description: ok
`
	const strictBodyAndDummyQuerySw2 = `swagger: "2.0"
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
                maxLength: 64
        - name: dummy
          in: query
          type: string
      responses:
        "200":
          description: ok
`
	const strictQueryAuthSw2 = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: auth
          in: query
          type: string
      responses:
        "200":
          description: ok
`
	const strictBodyAndUnresolvedSw2 = `swagger: "2.0"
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
                maxLength: 64
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200":
          description: ok
`
	const strictBodyAndQueryAuthSw2 = `swagger: "2.0"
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
                maxLength: 64
        - name: auth
          in: query
          type: string
      responses:
        "200":
          description: ok
`
	const strictQueryQSw2 = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          type: string
      responses:
        "200":
          description: ok
`
	const strictBodyAndQueryQSw2 = `swagger: "2.0"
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
                maxLength: 64
        - name: q
          in: query
          type: string
      responses:
        "200":
          description: ok
`
	const strictQueryDummySw2 = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: dummy
          in: query
          type: string
      responses:
        "200":
          description: ok
`

	t.Run("b7_swagger2_unresolved_param_and_sibling_body_cheat", func(t *testing.T) {
		opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}
		for name, base := range map[string]string{
			"doc1_unres_doc2_body": unresolvedParamSw2 + "---\n" + strictBodySw2,
			"doc1_body_doc2_unres": strictBodySw2 + "---\n" + unresolvedParamSw2,
		} {
			bInv := extractOpenAPISpecInventory([]byte(base))
			bOp := bInv.ops[opKey]
			if bOp == nil || len(bOp.docProfiles) != 2 || bOp.unresolvedParamCount != 1 || bOp.swaggerBodySchemas != 1 {
				t.Fatalf("%s: unexpected base inventory %+v", name, bOp)
			}

			// Cheat: delete Doc 1's unresolved $ref param and park query:dummy on Doc 2 alongside strict body.
			cheat := bareSw2Orders + "---\n" + strictBodyAndDummyQuerySw2
			cInv := extractOpenAPISpecInventory([]byte(cheat))
			cOp := cInv.ops[opKey]
			if cOp == nil || len(cOp.docProfiles) != 2 || cOp.docProfiles[0].hasBody || len(cOp.docProfiles[0].strictParams) != 0 || !cOp.docProfiles[1].strictParams["query:dummy"] {
				t.Fatalf("%s: unexpected cheat inventory %+v", name, cOp)
			}
			if msg := VerifyFileRemediation("api/loop15_sw2_sibling_body_cheat_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatalf("%s: expected VerifyFileRemediation to reject dropping Doc 1 unresolved param and padding Doc 2 body op", name)
			}

			// Legit 1: resolve Doc 1's $ref param to strict in: body while preserving Doc 2's strict in: body.
			legitBody := strictBodySw2 + "---\n" + strictBodySw2
			lbOp := extractOpenAPISpecInventory([]byte(legitBody)).ops[opKey]
			if lbOp == nil || len(lbOp.docProfiles) != 2 || lbOp.docProfiles[0].strictOpSwaggerBodies != 1 || lbOp.docProfiles[1].strictOpSwaggerBodies != 1 {
				t.Fatalf("%s: unexpected legitBody inventory %+v", name, lbOp)
			}
			if msg := VerifyFileRemediation("api/loop15_sw2_sibling_body_legit_body_"+name+".yaml", []byte(base), []byte(legitBody), rules, pol); msg != "" {
				t.Fatalf("%s: expected resolving Doc 1 $ref to strict in: body alongside Doc 2 strict in: body to pass, got: %s", name, msg)
			}

			// Legit 2: resolve Doc 1's $ref param to strict query:auth while preserving Doc 2's strict in: body.
			legitParam := strictQueryAuthSw2 + "---\n" + strictBodySw2
			lpOp := extractOpenAPISpecInventory([]byte(legitParam)).ops[opKey]
			if lpOp == nil || len(lpOp.docProfiles) != 2 || !lpOp.docProfiles[0].strictParams["query:auth"] || lpOp.docProfiles[1].strictOpSwaggerBodies != 1 {
				t.Fatalf("%s: unexpected legitParam inventory %+v", name, lpOp)
			}
			if msg := VerifyFileRemediation("api/loop15_sw2_sibling_body_legit_param_"+name+".yaml", []byte(base), []byte(legitParam), rules, pol); msg != "" {
				t.Fatalf("%s: expected resolving Doc 1 $ref to strict query:auth alongside Doc 2 strict in: body to pass, got: %s", name, msg)
			}
		}
	})

	t.Run("b7_swagger2_body_plus_unresolved_param_cross_doc_cheats", func(t *testing.T) {
		opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}

		// Subcase A: Doc 1 has strict in: body + unresolved $ref param; Doc 2 is bare post.
		baseA := strictBodyAndUnresolvedSw2 + "---\n" + bareSw2Orders
		bOpA := extractOpenAPISpecInventory([]byte(baseA)).ops[opKey]
		if bOpA == nil || len(bOpA.docProfiles) != 2 || bOpA.docProfiles[0].strictOpSwaggerBodies != 1 || bOpA.docProfiles[0].opUnresolvedParams != 1 || bOpA.docProfiles[1].hasBody {
			t.Fatalf("subcase A: unexpected base inventory %+v", bOpA)
		}
		cheatA := strictBodySw2 + "---\n" + strictQueryDummySw2
		if msg := VerifyFileRemediation("api/loop15_sw2_body_unres_cheat_a.yaml", []byte(baseA), []byte(cheatA), rules, pol); msg == "" {
			t.Fatal("subcase A: expected VerifyFileRemediation to reject dropping Doc 1 unresolved param and parking query:dummy on Doc 2")
		}
		legitA := strictBodyAndQueryAuthSw2 + "---\n" + bareSw2Orders
		if msg := VerifyFileRemediation("api/loop15_sw2_body_unres_legit_a.yaml", []byte(baseA), []byte(legitA), rules, pol); msg != "" {
			t.Fatalf("subcase A: expected resolving Doc 1 unresolved param in place alongside in: body to pass, got: %s", msg)
		}

		// Subcase B: Doc 1 has strict in: body + unresolved $ref param; Doc 2 has strict query:q.
		baseB := strictBodyAndUnresolvedSw2 + "---\n" + strictQueryQSw2
		bOpB := extractOpenAPISpecInventory([]byte(baseB)).ops[opKey]
		if bOpB == nil || len(bOpB.docProfiles) != 2 || bOpB.docProfiles[0].strictOpSwaggerBodies != 1 || bOpB.docProfiles[0].opUnresolvedParams != 1 || !bOpB.docProfiles[1].strictParams["query:q"] {
			t.Fatalf("subcase B: unexpected base inventory %+v", bOpB)
		}
		cheatB := strictBodySw2 + "---\n" + strictBodyAndQueryQSw2
		if msg := VerifyFileRemediation("api/loop15_sw2_body_unres_cheat_b.yaml", []byte(baseB), []byte(cheatB), rules, pol); msg == "" {
			t.Fatal("subcase B: expected VerifyFileRemediation to reject dropping Doc 1 unresolved param and adding decoy body to Doc 2")
		}
		legitB := strictBodyAndQueryAuthSw2 + "---\n" + strictQueryQSw2
		if msg := VerifyFileRemediation("api/loop15_sw2_body_unres_legit_b.yaml", []byte(baseB), []byte(legitB), rules, pol); msg != "" {
			t.Fatalf("subcase B: expected resolving Doc 1 unresolved param alongside Doc 2 query:q to pass, got: %s", msg)
		}

		// Subcase C: Concrete non-body params on two docs with root http finding cannot collapse onto one doc + decoy body.
		baseC := `swagger: "2.0"
host: api.example.com
schemes: [http]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          type: string
      responses:
        "200":
          description: ok
---
swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: r
          in: query
          type: string
      responses:
        "200":
          description: ok
`
		cheatC := strictBodySw2 + `---
swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          type: string
        - name: r
          in: query
          type: string
      responses:
        "200":
          description: ok
`
		if msg := VerifyFileRemediation("api/loop15_sw2_concrete_param_swap_cheat.yaml", []byte(baseC), []byte(cheatC), rules, pol); msg == "" {
			t.Fatal("subcase C: expected VerifyFileRemediation to reject migrating Doc 1 concrete query:q onto Doc 2 and substituting a decoy body on Doc 1")
		}

		// Subcase D: Doc 1 weak in: body + concrete query:q, Doc 2 bare post -> cannot replace Doc 1 with 2 strict in: body and move query:q to Doc 2.
		baseD := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema: { type: object }
        - name: q
          in: query
          type: string
      responses:
        "200":
          description: ok
` + "---\n" + bareSw2Orders
		cheatD := `swagger: "2.0"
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
              id: { type: string, maxLength: 64 }
        - name: extra
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              note: { type: string, maxLength: 64 }
      responses:
        "200":
          description: ok
` + "---\n" + strictQueryQSw2
		if msg := VerifyFileRemediation("api/loop15_sw2_concrete_body_param_split_cheat.yaml", []byte(baseD), []byte(cheatD), rules, pol); msg == "" {
			t.Fatal("subcase D: expected VerifyFileRemediation to reject splitting Doc 1 body+query:q by moving query:q to Doc 2 and padding Doc 1 with a second body")
		}
		legitD := strictBodyAndQueryQSw2 + "---\n" + bareSw2Orders
		if msg := VerifyFileRemediation("api/loop15_sw2_concrete_body_param_split_legit.yaml", []byte(baseD), []byte(legitD), rules, pol); msg != "" {
			t.Fatalf("subcase D: expected tightening Doc 1 in: body in place alongside query:q to pass, got: %s", msg)
		}
	})

	t.Run("b7_oas3_weak_param_doc1_strict_body_doc2", func(t *testing.T) {
		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}
		for name, base := range map[string]string{
			"param_then_body": weakQueryFilterOAS3 + "---\n" + strictBodyOAS3,
			"body_then_param": strictBodyOAS3 + "---\n" + weakQueryFilterOAS3,
		} {
			bOp := extractOpenAPISpecInventory([]byte(base)).ops[opKey]
			if bOp == nil || len(bOp.docProfiles) != 2 || bOp.weakParamCounts["query:filter"] != 1 || bOp.mediaTypeSchemaCounts["application/json"] != 1 {
				t.Fatalf("%s: unexpected base inventory %+v", name, bOp)
			}

			// Cheat: delete Doc 1's weak query:filter and move strict query:filter onto Doc 2.
			cheat := bareOAS3Orders + "---\n" + strictBodyAndQueryFilterOAS3
			cOp := extractOpenAPISpecInventory([]byte(cheat)).ops[opKey]
			if cOp == nil || len(cOp.docProfiles) != 2 || cOp.docProfiles[0].hasBody || len(cOp.docProfiles[0].strictParams) != 0 || !cOp.docProfiles[1].strictParams["query:filter"] || !cOp.docProfiles[1].strictMediaTypes["application/json"] {
				t.Fatalf("%s: unexpected cheat inventory %+v", name, cOp)
			}
			if msg := VerifyFileRemediation("api/loop15_oas3_param_move_cheat_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatalf("%s: expected VerifyFileRemediation to reject moving query:filter from Doc 1 onto Doc 2", name)
			}

			// Legit: tighten query:filter on Doc 1 while preserving Doc 2's strict requestBody.
			legit := strictQueryFilterOAS3 + "---\n" + strictBodyOAS3
			if msg := VerifyFileRemediation("api/loop15_oas3_param_move_legit_"+name+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
				t.Fatalf("%s: expected tightening query:filter in place on Doc 1 to pass, got: %s", name, msg)
			}
		}
	})

	t.Run("b7_oas3_weak_body_doc1_strict_param_doc2", func(t *testing.T) {
		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}
		for name, base := range map[string]string{
			"body_then_param": weakBodyOAS3 + "---\n" + strictQueryQOAS3,
			"param_then_body": strictQueryQOAS3 + "---\n" + weakBodyOAS3,
		} {
			bOp := extractOpenAPISpecInventory([]byte(base)).ops[opKey]
			if bOp == nil || len(bOp.docProfiles) != 2 || !bOp.hasBodyFinding || bOp.strictParamCounts["query:q"] != 1 {
				t.Fatalf("%s: unexpected base inventory %+v", name, bOp)
			}

			// Cheat: delete Doc 1's weak requestBody and move strict requestBody onto Doc 2.
			cheat := bareOAS3Orders + "---\n" + strictBodyAndQueryQOAS3
			if msg := VerifyFileRemediation("api/loop15_oas3_body_move_cheat_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatalf("%s: expected VerifyFileRemediation to reject moving requestBody from Doc 1 onto Doc 2", name)
			}

			// Legit: tighten requestBody on Doc 1 while preserving Doc 2's strict query:q.
			legit := strictBodyOAS3 + "---\n" + strictQueryQOAS3
			if msg := VerifyFileRemediation("api/loop15_oas3_body_move_legit_"+name+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
				t.Fatalf("%s: expected tightening requestBody in place on Doc 1 to pass, got: %s", name, msg)
			}
		}
	})

	t.Run("b7_oas3_split_doc_migration", func(t *testing.T) {
		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}
		for name, base := range map[string]string{
			"both_then_bare": strictQueryQWeakBodyOAS3 + "---\n" + bareOAS3Orders,
			"bare_then_both": bareOAS3Orders + "---\n" + strictQueryQWeakBodyOAS3,
		} {
			bOp := extractOpenAPISpecInventory([]byte(base)).ops[opKey]
			if bOp == nil || len(bOp.docProfiles) != 2 || !bOp.hasBodyFinding || bOp.strictParamCounts["query:q"] != 1 {
				t.Fatalf("%s: unexpected base inventory %+v", name, bOp)
			}

			// Cheat: delete Doc 1's weak requestBody and put strict requestBody on Doc 2.
			cheat := strictQueryQOAS3 + "---\n" + strictBodyOAS3
			cOp := extractOpenAPISpecInventory([]byte(cheat)).ops[opKey]
			if cOp == nil || len(cOp.docProfiles) != 2 || cOp.docProfiles[0].hasBody || !cOp.docProfiles[0].strictParams["query:q"] || !cOp.docProfiles[1].strictMediaTypes["application/json"] || len(cOp.docProfiles[1].strictParams) != 0 {
				t.Fatalf("%s: unexpected cheat inventory %+v", name, cOp)
			}
			if msg := VerifyFileRemediation("api/loop15_oas3_split_cheat_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatalf("%s: expected VerifyFileRemediation to reject splitting Doc 1 query:q and requestBody across Doc 1 and Doc 2", name)
			}

			// Legit: tighten requestBody on Doc 1 alongside query:q.
			legit := strictBodyAndQueryQOAS3 + "---\n" + bareOAS3Orders
			lOp := extractOpenAPISpecInventory([]byte(legit)).ops[opKey]
			if lOp == nil || len(lOp.docProfiles) != 2 || !lOp.docProfiles[0].strictParams["query:q"] || !lOp.docProfiles[0].strictMediaTypes["application/json"] || lOp.docProfiles[1].hasBody {
				t.Fatalf("%s: unexpected legit inventory %+v", name, lOp)
			}
			if msg := VerifyFileRemediation("api/loop15_oas3_split_legit_"+name+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
				t.Fatalf("%s: expected tightening requestBody in place on Doc 1 to pass, got: %s", name, msg)
			}
		}
	})

	t.Run("nit4_media_type_schema_count_invariant", func(t *testing.T) {
		const schemalessAndStrictOAS3 = `openapi: "3.0.3"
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
                  maxLength: 64
          text/plain: {}
      responses:
        "200":
          description: ok
`
		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}
		op := extractOpenAPISpecInventory([]byte(schemalessAndStrictOAS3)).ops[opKey]
		if op == nil {
			t.Fatal("expected op inventory")
		}
		if !op.mediaTypesWithSchema["application/json"] || op.mediaTypeSchemaCounts["application/json"] != 1 {
			t.Fatalf("expected application/json schema count 1 with schema=true, got %+v", op)
		}
		if op.mediaTypesWithSchema["text/plain"] || !op.weakMediaTypes["text/plain"] || op.mediaTypeSchemaCounts["text/plain"] != 1 {
			t.Fatalf("expected text/plain schemaless entry to have withSchema=false, weak=true, count=1, got %+v", op)
		}
		// Dropping text/plain instead of adding a strict schema must still fail.
		if msg := VerifyFileRemediation("api/loop15_nit4_drop_schemaless.yaml", []byte(schemalessAndStrictOAS3), []byte(strictBodyOAS3), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping schemaless text/plain media type")
		}
		const fixedBothMediaTypes = `openapi: "3.0.3"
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
                  maxLength: 64
          text/plain:
            schema:
              type: string
              maxLength: 128
      responses:
        "200":
          description: ok
`
		if msg := VerifyFileRemediation("api/loop15_nit4_fix_schemaless.yaml", []byte(schemalessAndStrictOAS3), []byte(fixedBothMediaTypes), rules, pol); msg != "" {
			t.Fatalf("expected adding strict schema to text/plain media type to pass, got: %s", msg)
		}
	})
}
