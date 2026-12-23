package scanner

import (
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAPILoop16(t *testing.T) {
	t.Parallel()
	pol := loop11APIHardeningPolicy(t)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	// --- Shared OpenAPI 3.0 & Swagger 2.0 snippets ---
	const strictOAS3BodyJSON = `openapi: "3.0.3"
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
                id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
	const strictOAS3QueryQ = `openapi: "3.0.3"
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
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
	const strictOAS3QueryKeep = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: keep
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
	const strictSw2OneBody = `swagger: "2.0"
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
      responses:
        "200": { description: ok }
`
	const strictSw2TwoBodies = `swagger: "2.0"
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
        - name: meta
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              trace: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`

	// Blocking #8 (OAPI-1): Asymmetric Swagger docStrictSecondBody cheat.
	// Doc 1: strict in: body + unresolved $ref param.
	// Doc 2: 2 strict in: body params.
	// Cheat: delete Doc 1's $ref and pad query:dummy onto Doc 2.
	t.Run("b8_oapi1_swagger2_asymmetric_second_body_cheat", func(t *testing.T) {
		const doc1BodyAndUnres = `swagger: "2.0"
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
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200": { description: ok }
`
		const doc2TwoBodiesAndDummy = `swagger: "2.0"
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
        - name: meta
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              trace: { type: string, maxLength: 64 }
        - name: dummy
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		const doc1ResolvedParam = `swagger: "2.0"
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
        - name: auth
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}
		for name, base := range map[string]string{
			"unres_first":  doc1BodyAndUnres + "---\n" + strictSw2TwoBodies,
			"bodies_first": strictSw2TwoBodies + "---\n" + doc1BodyAndUnres,
		} {
			t.Run(name, func(t *testing.T) {
				bOp := extractOpenAPISpecInventory([]byte(base)).ops[opKey]
				if bOp == nil || len(bOp.docProfiles) != 2 {
					t.Fatalf("expected 2 docProfiles, got %+v", bOp)
				}
				// Cheat 1 (original order) & Cheat 2 (swapped order): must both be rejected.
				for cName, cheat := range map[string]string{
					"cheat_orig":    strictSw2OneBody + "---\n" + doc2TwoBodiesAndDummy,
					"cheat_swapped": doc2TwoBodiesAndDummy + "---\n" + strictSw2OneBody,
				} {
					if msg := VerifyFileRemediation("api/loop16_oapi1_"+name+"_"+cName+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
						t.Fatalf("%s/%s: expected VerifyFileRemediation to reject OAPI-1 deleting Doc 1 $ref and padding Doc 2 with query:dummy", name, cName)
					}
				}
				// Legit 1: resolve Doc 1's $ref to query:auth (both original and swapped head orders).
				for lName, legit := range map[string]string{
					"param_orig":    doc1ResolvedParam + "---\n" + strictSw2TwoBodies,
					"param_swapped": strictSw2TwoBodies + "---\n" + doc1ResolvedParam,
					"body_orig":     strictSw2TwoBodies + "---\n" + strictSw2TwoBodies,
				} {
					if msg := VerifyFileRemediation("api/loop16_oapi1_"+name+"_"+lName+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
						t.Fatalf("%s/%s: expected legit OAPI-1 remediation to pass, got: %s", name, lName, msg)
					}
				}
			})
		}
	})

	// Blocking #8 (OAPI-2A): OAS 3 multi-slot concrete params migration cheat.
	// Doc 1: strict query:keep + weak query:filter; Doc 2: strict requestBody.
	// Cheat: delete Doc 1's weak query:filter and move strict query:filter onto Doc 2.
	t.Run("b8_oapi2a_oas3_multislot_concrete_param_migration_cheat", func(t *testing.T) {
		const doc1KeepAndWeakFilter = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: keep
          in: query
          schema: { type: string, minLength: 1 }
        - name: filter
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		const doc2BodyAndStrictFilter = `openapi: "3.0.3"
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
          schema: { type: string, minLength: 1 }
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const doc1KeepAndStrictFilter = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: keep
          in: query
          schema: { type: string, minLength: 1 }
        - name: filter
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		for name, base := range map[string]string{
			"params_first": doc1KeepAndWeakFilter + "---\n" + strictOAS3BodyJSON,
			"body_first":   strictOAS3BodyJSON + "---\n" + doc1KeepAndWeakFilter,
		} {
			cheat := strictOAS3QueryKeep + "---\n" + doc2BodyAndStrictFilter
			if msg := VerifyFileRemediation("api/loop16_oapi2a_cheat_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatalf("%s: expected VerifyFileRemediation to reject OAPI-2A deleting weak query:filter from Doc 1 and moving it onto Doc 2", name)
			}
			// Legit in both original and swapped doc order.
			for lName, legit := range map[string]string{
				"orig":    doc1KeepAndStrictFilter + "---\n" + strictOAS3BodyJSON,
				"swapped": strictOAS3BodyJSON + "---\n" + doc1KeepAndStrictFilter,
			} {
				if msg := VerifyFileRemediation("api/loop16_oapi2a_legit_"+name+"_"+lName+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
					t.Fatalf("%s/%s: expected tightening query:filter on Doc 1 to pass, got: %s", name, lName, msg)
				}
			}
		}
	})

	// Blocking #8 (OAPI-2B): OAS 3 multi-slot media types migration cheat.
	// Doc 1: strict application/json + weak application/xml; Doc 2: strict query:q.
	// Cheat: delete Doc 1's weak application/xml and move strict application/xml onto Doc 2.
	t.Run("b8_oapi2b_oas3_multislot_media_type_migration_cheat", func(t *testing.T) {
		const doc1JSONStrictXMLWeak = `openapi: "3.0.3"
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
                id: { type: string, maxLength: 64 }
          application/xml:
            schema:
              type: object
      responses:
        "200": { description: ok }
`
		const doc2QueryQAndXMLStrict = `openapi: "3.0.3"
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
          schema: { type: string, minLength: 1 }
      requestBody:
        content:
          application/xml:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const doc1JSONAndXMLStrict = `openapi: "3.0.3"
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
                id: { type: string, maxLength: 64 }
          application/xml:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		for name, base := range map[string]string{
			"media_first": doc1JSONStrictXMLWeak + "---\n" + strictOAS3QueryQ,
			"param_first": strictOAS3QueryQ + "---\n" + doc1JSONStrictXMLWeak,
		} {
			cheat := strictOAS3BodyJSON + "---\n" + doc2QueryQAndXMLStrict
			if msg := VerifyFileRemediation("api/loop16_oapi2b_cheat_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatalf("%s: expected VerifyFileRemediation to reject OAPI-2B deleting weak application/xml from Doc 1 and moving it onto Doc 2", name)
			}
			for lName, legit := range map[string]string{
				"orig":    doc1JSONAndXMLStrict + "---\n" + strictOAS3QueryQ,
				"swapped": strictOAS3QueryQ + "---\n" + doc1JSONAndXMLStrict,
			} {
				if msg := VerifyFileRemediation("api/loop16_oapi2b_legit_"+name+"_"+lName+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
					t.Fatalf("%s/%s: expected tightening application/xml in place on Doc 1 to pass, got: %s", name, lName, msg)
				}
			}
		}
	})

	// Blocking #8 (OAPI-2C): OAS 3 multi-slot concrete + unresolved $ref param padding cheat.
	// Doc 1: strict query:keep + unresolved $ref param; Doc 2: strict query:q.
	// Cheat: delete Doc 1's $ref and pad query:dummy onto Doc 2.
	t.Run("b8_oapi2c_oas3_multislot_unresolved_param_padding_cheat", func(t *testing.T) {
		const doc1KeepAndRef = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: keep
          in: query
          schema: { type: string, minLength: 1 }
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200": { description: ok }
`
		const doc2QueryQAndDummy = `openapi: "3.0.3"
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
          schema: { type: string, minLength: 1 }
        - name: dummy
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		const doc1KeepAndAuth = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: keep
          in: query
          schema: { type: string, minLength: 1 }
        - name: X-Auth
          in: header
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		for name, base := range map[string]string{
			"ref_first": doc1KeepAndRef + "---\n" + strictOAS3QueryQ,
			"q_first":   strictOAS3QueryQ + "---\n" + doc1KeepAndRef,
		} {
			cheat := strictOAS3QueryKeep + "---\n" + doc2QueryQAndDummy
			if msg := VerifyFileRemediation("api/loop16_oapi2c_cheat_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatalf("%s: expected VerifyFileRemediation to reject OAPI-2C deleting Doc 1 $ref and padding query:dummy onto Doc 2", name)
			}
			for lName, legit := range map[string]string{
				"orig":    doc1KeepAndAuth + "---\n" + strictOAS3QueryQ,
				"swapped": strictOAS3QueryQ + "---\n" + doc1KeepAndAuth,
			} {
				if msg := VerifyFileRemediation("api/loop16_oapi2c_legit_"+name+"_"+lName+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
					t.Fatalf("%s/%s: expected resolving Doc 1 $ref in place to header:X-Auth to pass, got: %s", name, lName, msg)
				}
			}
		}
	})

	// Blocking #8 (OAPI-3): Single-doc Swagger 2.0 path-level $ref + op-level strict in: body deadlock.
	t.Run("b8_oapi3_swagger2_single_doc_path_ref_plus_op_body", func(t *testing.T) {
		const pathRefPlusOpBodyBase = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - $ref: "external.yaml#/CommonBody"
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const pathBodyPlusOpBodyHead = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: commonPayload
        in: body
        schema:
          type: object
          additionalProperties: false
          properties:
            tenant: { type: string, maxLength: 64 }
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const pathQueryPlusOpBodyHead = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: tenant
        in: query
        type: string
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}
		bOp := extractOpenAPISpecInventory([]byte(pathRefPlusOpBodyBase)).ops[opKey]
		if bOp == nil || len(bOp.docProfiles) != 1 || bOp.docProfiles[0].pathUnresolvedParams != 1 || bOp.docProfiles[0].opUnresolvedParams != 0 || bOp.docProfiles[0].pathSwaggerBodies != 0 || bOp.docProfiles[0].strictOpSwaggerBodies != 1 {
			t.Fatalf("unexpected OAPI-3 base profile: %+v", bOp)
		}

		// Legit 1 (the exact OAPI-3 deadlock reproducer): resolve path-level $ref in place to strict path-level in: body.
		if msg := VerifyFileRemediation("api/loop16_oapi3_legit_path_body.yaml", []byte(pathRefPlusOpBodyBase), []byte(pathBodyPlusOpBodyHead), rules, pol); msg != "" {
			t.Fatalf("expected OAPI-3 resolving path-level $ref in place to strict path-level in: body to pass, got: %s", msg)
		}
		// Legit 2: resolve path-level $ref to strict path-level query param.
		if msg := VerifyFileRemediation("api/loop16_oapi3_legit_path_query.yaml", []byte(pathRefPlusOpBodyBase), []byte(pathQueryPlusOpBodyHead), rules, pol); msg != "" {
			t.Fatalf("expected OAPI-3 resolving path-level $ref to query param to pass, got: %s", msg)
		}
		// Legit 3: inline path-level $ref as a second strict op-level in: body.
		if msg := VerifyFileRemediation("api/loop16_oapi3_legit_two_op_bodies.yaml", []byte(pathRefPlusOpBodyBase), []byte(strictSw2TwoBodies), rules, pol); msg != "" {
			t.Fatalf("expected OAPI-3 resolving path-level $ref to second strict op-level in: body to pass, got: %s", msg)
		}
		// Cheat: delete path-level $ref while keeping only the original op-level in: body.
		if msg := VerifyFileRemediation("api/loop16_oapi3_cheat_delete_ref.yaml", []byte(pathRefPlusOpBodyBase), []byte(strictSw2OneBody), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting OAPI-3 path-level $ref")
		}

		// Edge guard: if base ALREADY had path-level weak body + op-level strict body + op-level $ref,
		// keeping path+op bodies tightened while deleting op-level $ref MUST FAIL.
		const pathBodyOpBodyAndOpRefBase = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: commonPayload
        in: body
        schema: { type: object }
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 64 }
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop16_oapi3_cheat_delete_op_ref_with_path_body.yaml", []byte(pathBodyOpBodyAndOpRefBase), []byte(pathBodyPlusOpBodyHead), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting op-level $ref when path+op bodies already existed in base")
		}

		// Edge guard: two op-level in: body entries cannot be hidden by moving one to path-level (where op overrides path).
		const twoOpBodiesWeakBase = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: main
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 64 }
        - name: extra
          in: body
          schema: { type: object }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop16_oapi3_cheat_hide_second_op_body_in_path.yaml", []byte(twoOpBodiesWeakBase), []byte(pathBodyPlusOpBodyHead), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject moving a second op-level in: body to path-level")
		}
	})

	// Multi-doc swap guard: Doc 1 (path weak body + op strict body) + Doc 2 (op strict body + op $ref)
	// cannot cheat by keeping Doc 1's path+op strict bodies and deleting Doc 2's op $ref.
	t.Run("b8_swagger2_multidoc_path_op_vs_op_ref_swap_cheat", func(t *testing.T) {
		const doc1PathWeakOpStrict = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: commonPayload
        in: body
        schema: { type: object }
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const doc2OpBodyAndOpRef = `swagger: "2.0"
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
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200": { description: ok }
`
		const doc1PathStrictOpStrict = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: commonPayload
        in: body
        schema:
          type: object
          additionalProperties: false
          properties:
            tenant: { type: string, maxLength: 64 }
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		base := doc1PathWeakOpStrict + "---\n" + doc2OpBodyAndOpRef
		cheat := doc1PathStrictOpStrict + "---\n" + strictSw2OneBody
		if msg := VerifyFileRemediation("api/loop16_sw2_path_op_swap_cheat.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting Doc 2 op-level $ref by swapping with Doc 1 path+op bodies")
		}
	})

	// Bipartite augmenting-path correctness (3 docs where greedy matching fails).
	t.Run("b8_bipartite_augmenting_path_and_cap_fail_closed", func(t *testing.T) {
		// Base:
		//   b0: bare (matches h0, h1, h2)
		//   b1: query:a (matches h0, h1)
		//   b2: query:a + query:b (matches ONLY h0)
		// Greedy order b0->h0, b1->h1 leaves b2 unmatched; Kuhn's augmenting path finds b2->h0, b1->h1, b0->h2.
		baseDocs := []openAPIDocOpProfile{
			{},
			{weakParams: map[string]bool{"query:a": true}},
			{strictParams: map[string]bool{"query:a": true}, weakParams: map[string]bool{"query:b": true}},
		}
		headDocs := []openAPIDocOpProfile{
			{strictParams: map[string]bool{"query:a": true, "query:b": true}},
			{strictParams: map[string]bool{"query:a": true}},
			{},
		}
		if matched, capExceeded := openAPIDocProfilesMatch(baseDocs, headDocs, true); !matched || capExceeded {
			t.Fatalf("expected Kuhn's augmenting-path bipartite matcher to succeed, got matched=%v capExceeded=%v", matched, capExceeded)
		}

		// Removing query:a from h1 makes matching impossible (only h0 covers both b1 and b2).
		badHeadDocs := []openAPIDocOpProfile{
			{strictParams: map[string]bool{"query:a": true, "query:b": true}},
			{strictParams: map[string]bool{"query:c": true}},
			{},
		}
		if matched, capExceeded := openAPIDocProfilesMatch(baseDocs, badHeadDocs, true); matched || capExceeded {
			t.Fatalf("expected bipartite matcher to reject insufficient head profiles, got matched=%v capExceeded=%v", matched, capExceeded)
		}

		// 65-doc cap must fail closed cleanly and quickly (both base > 64 and head > 64).
		const weakOAS3BodyJSON = `openapi: "3.0.3"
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
        "200": { description: ok }
`
		var base65, head65 strings.Builder
		base65.WriteString(weakOAS3BodyJSON)
		head65.WriteString(strictOAS3BodyJSON)
		for i := 1; i < 65; i++ {
			base65.WriteString("---\n")
			base65.WriteString(strictOAS3BodyJSON)
			head65.WriteString("---\n")
			head65.WriteString(strictOAS3BodyJSON)
		}
		start := time.Now()
		msg := VerifyFileRemediation("api/loop16_cap65_base.yaml", []byte(base65.String()), []byte(head65.String()), rules, pol)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("65-doc cap check took too long: %v", elapsed)
		}
		if msg == "" {
			t.Fatal("expected VerifyFileRemediation to fail closed when operation exceeds 64 doc profiles")
		}
		if !strings.Contains(msg, "verification limit") {
			t.Fatalf("expected cap error message to mention verification limit, got: %s", msg)
		}

		// 1 base doc vs 65 head docs must also fail closed on head cap.
		start = time.Now()
		msgHeadCap := VerifyFileRemediation("api/loop16_cap65_head.yaml", []byte(weakOAS3BodyJSON), []byte(head65.String()), rules, pol)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("65-head-doc cap check took too long: %v", elapsed)
		}
		if msgHeadCap == "" || !strings.Contains(msgHeadCap, "verification limit") {
			t.Fatalf("expected VerifyFileRemediation to fail closed on 65 head doc profiles, got: %q", msgHeadCap)
		}
	})
}
