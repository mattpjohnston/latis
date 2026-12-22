package scanner

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAPILoop14(t *testing.T) {
	t.Parallel()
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

	const strictOAS3OrdersXML = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      requestBody:
        content:
          application/xml:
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

	const strictOAS3OrdersJSONAndXML = `openapi: "3.0.3"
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
          application/xml:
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

	const unresolvedPathOAS3Orders = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    $ref: "external.yaml#/Orders"
`

	const resolvedGetOAS3Orders = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200":
          description: ok
`

	const emptyPathOAS3Orders = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders: {}
`

	const strictOAS3PostAndGetOrders = `openapi: "3.0.3"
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
    get:
      responses:
        "200":
          description: ok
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

	const weakSw2Orders = `swagger: "2.0"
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
            properties:
              id:
                type: string
      responses:
        "200":
          description: ok
`

	const bodylessSw2Orders = `swagger: "2.0"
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

	const twoStrictBodiesSw2Orders = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload1
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id:
                type: string
        - name: payload2
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              note:
                type: string
      responses:
        "200":
          description: ok
`

	t.Run("path_doc_counts_per_doc_dedup_flavor_and_remediation", func(t *testing.T) {
		oa3Key := openAPIUnresolvedPathKey{isOpenAPI3: true, path: "/orders"}
		sw2Key := openAPIUnresolvedPathKey{isOpenAPI3: false, path: "/orders"}

		// Single doc with multiple HTTP methods on /orders counts once in pathDocCounts.
		invMultiMethod := extractOpenAPISpecInventory([]byte(strictOAS3PostAndGetOrders))
		if got := invMultiMethod.pathDocCounts[oa3Key]; got != 1 {
			t.Fatalf("expected single-doc multi-method pathDocCounts[{true, /orders}]=1, got %d", got)
		}

		// Duplicate path keys in one doc count once in pathDocCounts.
		const dupPathSingleDoc = `openapi: "3.0.3"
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
  /orders:
    get:
      responses:
        "200":
          description: ok
`
		invDupPath := extractOpenAPISpecInventory([]byte(dupPathSingleDoc))
		if got := invDupPath.pathDocCounts[oa3Key]; got != 1 {
			t.Fatalf("expected duplicate path keys in single doc pathDocCounts[{true, /orders}]=1, got %d", got)
		}

		// An empty resolved PathItem with zero operations must not spoof a path doc.
		invEmpty := extractOpenAPISpecInventory([]byte(emptyPathOAS3Orders))
		if got := invEmpty.pathDocCounts[oa3Key]; got != 0 {
			t.Fatalf("expected empty PathItem pathDocCounts[{true, /orders}]=0, got %d", got)
		}

		// Cross-flavor docs isolate pathDocCounts by OpenAPI flavor.
		const unresolvedSw2Orders = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    $ref: "external.yaml#/Orders"
`
		invCross := extractOpenAPISpecInventory([]byte(unresolvedSw2Orders + "---\n" + strictOAS3Orders))
		if invCross.pathDocCounts[sw2Key] != 1 || invCross.pathDocCounts[oa3Key] != 1 {
			t.Fatalf("expected cross-flavor pathDocCounts sw2=1 oa3=1, got %+v", invCross.pathDocCounts)
		}

		// Unparseable deep JSON populates both pathDocCounts and unresolvedPaths.
		deep := strings.Repeat(`{"a":`, 140) + `1` + strings.Repeat(`}`, 140)
		oa3DeepInv := extractOpenAPISpecInventory([]byte(`{"openapi":"3.0.3","x-deep":` + deep + `}`))
		oa3UnpKey := openAPIUnresolvedPathKey{isOpenAPI3: true, path: "<unparseable-json>"}
		if oa3DeepInv.pathDocCounts[oa3UnpKey] != 1 || oa3DeepInv.unresolvedPaths[oa3UnpKey] != 1 {
			t.Fatalf("expected OAS3 unparseable JSON pathDocCounts=1 unresolvedPaths=1, got %+v", oa3DeepInv)
		}
		sw2DeepInv := extractOpenAPISpecInventory([]byte(`{"swagger":"2.0","x-deep":` + deep + `}`))
		sw2UnpKey := openAPIUnresolvedPathKey{isOpenAPI3: false, path: "<unparseable-json>"}
		if sw2DeepInv.pathDocCounts[sw2UnpKey] != 1 || sw2DeepInv.unresolvedPaths[sw2UnpKey] != 1 {
			t.Fatalf("expected Swagger 2.0 unparseable JSON pathDocCounts=1 unresolvedPaths=1, got %+v", sw2DeepInv)
		}

		// Loop 9 #7c (unresolvedPaths): Doc 1 strict POST /orders + Doc 2 unresolved /orders.
		base := strictOAS3Orders + "---\n" + unresolvedPathOAS3Orders
		baseInv := extractOpenAPISpecInventory([]byte(base))
		if baseInv.pathDocCounts[oa3Key] != 2 || baseInv.unresolvedPaths[oa3Key] != 1 {
			t.Fatalf("expected base pathDocCounts=2 unresolvedPaths=1, got pathDocCounts=%+v unresolvedPaths=%+v", baseInv.pathDocCounts, baseInv.unresolvedPaths)
		}
		// Cheat 1: delete Doc 2 and pad a no-op GET /orders onto Doc 1.
		if msg := VerifyFileRemediation("api/loop14_unresolved_path_cheat1.yaml", []byte(base), []byte(strictOAS3PostAndGetOrders), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting unresolved path doc and padding sibling doc with GET")
		}
		// Cheat 2: replace Doc 2's $ref with empty /orders: {} and pad GET /orders onto Doc 1.
		emptyCheat := strictOAS3PostAndGetOrders + "---\n" + emptyPathOAS3Orders
		if msg := VerifyFileRemediation("api/loop14_unresolved_path_cheat2.yaml", []byte(base), []byte(emptyCheat), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject replacing unresolved path doc with empty PathItem and padding sibling doc")
		}
		// Legit: keep Doc 1 POST /orders and resolve Doc 2 /orders to GET /orders.
		legit := strictOAS3Orders + "---\n" + resolvedGetOAS3Orders
		if msg := VerifyFileRemediation("api/loop14_unresolved_path_legit.yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
			t.Fatalf("expected resolving Doc 2 /orders alongside Doc 1 POST /orders to pass, got: %s", msg)
		}
	})

	t.Run("body_op_counts_and_oas3_unresolved_body_padding", func(t *testing.T) {
		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}

		// Single doc with mixed strict + weak media types has bodyOpCount=1, strictBodyOpCount=0.
		const mixedMediaDoc = `openapi: "3.0.3"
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
          application/xml:
            schema:
              type: object
      responses:
        "200":
          description: ok
`
		mixedInv := extractOpenAPISpecInventory([]byte(mixedMediaDoc))
		mixedOp := mixedInv.ops[opKey]
		if mixedOp == nil || len(mixedOp.docProfiles) != 1 || !mixedOp.docProfiles[0].hasBody || !mixedOp.docProfiles[0].hasBodyFinding || !mixedOp.hasBodyFinding {
			t.Fatalf("expected mixed-media doc len(docProfiles)=1 hasBody=true hasBodyFinding=true, got %+v", mixedOp)
		}

		// Loop 9 #7: Doc 1 unresolved requestBody + Doc 2 strict application/json.
		for name, base := range map[string]string{
			"unresolved_first": unresolvedBodyOAS3Orders + "---\n" + strictOAS3Orders,
			"strict_first":     strictOAS3Orders + "---\n" + unresolvedBodyOAS3Orders,
		} {
			t.Run(name, func(t *testing.T) {
				bInv := extractOpenAPISpecInventory([]byte(base))
				bOp := bInv.ops[opKey]
				if bOp == nil || bOp.opCount != 2 || len(bOp.docProfiles) != 2 || bOp.unresolvedBodyCount != 1 {
					t.Fatalf("%s: expected opCount=2 len(docProfiles)=2 unresolvedBodyCount=1, got %+v", name, bOp)
				}

				// Cheat: drop Doc 1's requestBody and add dummy strict application/xml to Doc 2.
				cheat := bodylessOAS3Orders + "---\n" + strictOAS3OrdersJSONAndXML
				cInv := extractOpenAPISpecInventory([]byte(cheat))
				cOp := cInv.ops[opKey]
				if cOp == nil || cOp.opCount != 2 || len(cOp.docProfiles) != 2 || cOp.docProfiles[0].hasBody || !cOp.docProfiles[1].hasBody {
					t.Fatalf("%s: expected cheat head doc0.hasBody=false doc1.hasBody=true, got %+v", name, cOp)
				}
				if msg := VerifyFileRemediation("api/loop14_oas3_body_pad_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject dropping Doc 1 unresolved requestBody and padding Doc 2 with application/xml", name)
				}

				// Legit: resolve Doc 1's requestBody to strict application/xml while keeping Doc 2 strict application/json.
				legit := strictOAS3OrdersXML + "---\n" + strictOAS3Orders
				lInv := extractOpenAPISpecInventory([]byte(legit))
				lOp := lInv.ops[opKey]
				if lOp == nil || len(lOp.docProfiles) != 2 || !lOp.docProfiles[0].hasBody || !lOp.docProfiles[1].hasBody || lOp.docProfiles[0].hasBodyFinding || lOp.docProfiles[1].hasBodyFinding {
					t.Fatalf("%s: expected legit head 2 strict body doc profiles, got %+v", name, lOp)
				}
				if msg := VerifyFileRemediation("api/loop14_oas3_body_legit_"+name+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
					t.Fatalf("%s: expected resolving Doc 1 requestBody to strict application/xml to pass, got: %s", name, msg)
				}
			})
		}
	})

	t.Run("param_op_counts_and_swagger2_param_or_body_resolution", func(t *testing.T) {
		const unresolvedParamOAS3 = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200":
          description: ok
`
		const strictQueryParamOAS3 = `openapi: "3.0.3"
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
      responses:
        "200":
          description: ok
`
		const strictTwoQueryParamsOAS3 = `openapi: "3.0.3"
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
        - name: dummy
          in: query
          schema:
            type: string
            minLength: 1
      responses:
        "200":
          description: ok
`
		const strictHeaderParamOAS3 = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      parameters:
        - name: X-Auth
          in: header
          schema:
            type: string
            minLength: 1
      responses:
        "200":
          description: ok
`

		t.Run("oas3_unresolved_param_padding_cheat", func(t *testing.T) {
			opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "post"}
			for name, base := range map[string]string{
				"unresolved_first": unresolvedParamOAS3 + "---\n" + strictQueryParamOAS3,
				"strict_first":     strictQueryParamOAS3 + "---\n" + unresolvedParamOAS3,
			} {
				bInv := extractOpenAPISpecInventory([]byte(base))
				bOp := bInv.ops[opKey]
				if bOp == nil || bOp.opCount != 2 || len(bOp.docProfiles) != 2 || bOp.unresolvedParamCount != 1 {
					t.Fatalf("%s: expected opCount=2 len(docProfiles)=2 unresolvedParamCount=1, got %+v", name, bOp)
				}

				// Cheat: drop Doc 1's parameters and add dummy strict query:dummy to Doc 2.
				cheat := bodylessOAS3Orders + "---\n" + strictTwoQueryParamsOAS3
				cInv := extractOpenAPISpecInventory([]byte(cheat))
				cOp := cInv.ops[opKey]
				if cOp == nil || len(cOp.docProfiles) != 2 || len(cOp.docProfiles[0].strictParams) != 0 || len(cOp.docProfiles[1].strictParams) != 2 {
					t.Fatalf("%s: expected cheat doc0=0 params doc1=2 strict params, got %+v", name, cOp)
				}
				if msg := VerifyFileRemediation("api/loop14_oas3_param_pad_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject dropping Doc 1 unresolved param and padding Doc 2 with query:dummy", name)
				}

				// Legit: resolve Doc 1's $ref param to strict header:X-Auth while preserving Doc 2's query:q.
				legit := strictHeaderParamOAS3 + "---\n" + strictQueryParamOAS3
				lInv := extractOpenAPISpecInventory([]byte(legit))
				lOp := lInv.ops[opKey]
				if lOp == nil || len(lOp.docProfiles) != 2 || !lOp.docProfiles[0].strictParams["header:X-Auth"] || !lOp.docProfiles[1].strictParams["query:q"] {
					t.Fatalf("%s: expected legit doc0 header:X-Auth and doc1 query:q, got %+v", name, lOp)
				}
				if msg := VerifyFileRemediation("api/loop14_oas3_param_legit_"+name+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
					t.Fatalf("%s: expected resolving Doc 1 param alongside Doc 2 query:q to pass, got: %s", name, msg)
				}
			}
		})

		t.Run("swagger2_unresolved_param_padding_and_body_resolution", func(t *testing.T) {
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
			const strictQuerySw2 = `swagger: "2.0"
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
			const strictTwoQuerySw2 = `swagger: "2.0"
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
        - name: dummy
          in: query
          type: string
      responses:
        "200":
          description: ok
`
			const strictHeaderSw2 = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: X-Auth
          in: header
          type: string
      responses:
        "200":
          description: ok
`
			opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}

			// Single-doc Swagger 2.0 unresolved $ref param resolved to strict in: body vs in: header.
			sBaseInv := extractOpenAPISpecInventory([]byte(unresolvedParamSw2))
			sBaseOp := sBaseInv.ops[opKey]
			if sBaseOp == nil || len(sBaseOp.docProfiles) != 1 || sBaseOp.docProfiles[0].opUnresolvedParams != 1 || sBaseOp.unresolvedParamCount != 1 {
				t.Fatalf("expected single-doc unresolved Sw2 opUnresolvedParams=1, got %+v", sBaseOp)
			}
			sBodyInv := extractOpenAPISpecInventory([]byte(strictSw2Orders))
			sBodyOp := sBodyInv.ops[opKey]
			if sBodyOp == nil || len(sBodyOp.docProfiles) != 1 || sBodyOp.docProfiles[0].strictOpSwaggerBodies != 1 || sBodyOp.docProfiles[0].hasBodyFinding {
				t.Fatalf("expected single-doc strict Sw2 body strictOpSwaggerBodies=1, got %+v", sBodyOp)
			}
			if msg := VerifyFileRemediation("api/loop14_sw2_ref_to_body.yaml", []byte(unresolvedParamSw2), []byte(strictSw2Orders), rules, pol); msg != "" {
				t.Fatalf("expected resolving single-doc Swagger 2.0 $ref param to strict in: body to pass, got: %s", msg)
			}

			// Multi-doc Swagger 2.0: Doc 1 unresolved $ref param + Doc 2 strict query:q.
			base := unresolvedParamSw2 + "---\n" + strictQuerySw2
			bInv := extractOpenAPISpecInventory([]byte(base))
			bOp := bInv.ops[opKey]
			if bOp == nil || len(bOp.docProfiles) != 2 || bOp.docProfiles[0].opUnresolvedParams != 1 || !bOp.docProfiles[1].strictParams["query:q"] || bOp.unresolvedParamCount != 1 {
				t.Fatalf("expected multi-doc Sw2 doc0 opUnresolvedParams=1 doc1 query:q, got %+v", bOp)
			}

			// Cheat: drop Doc 1's parameters and pad Doc 2 with query:dummy.
			cheat := bodylessSw2Orders + "---\n" + strictTwoQuerySw2
			cInv := extractOpenAPISpecInventory([]byte(cheat))
			cOp := cInv.ops[opKey]
			if cOp == nil || len(cOp.docProfiles) != 2 || len(cOp.docProfiles[0].strictParams) != 0 || len(cOp.docProfiles[1].strictParams) != 2 {
				t.Fatalf("expected multi-doc Sw2 cheat doc0=0 params doc1=2 params, got %+v", cOp)
			}
			if msg := VerifyFileRemediation("api/loop14_sw2_param_pad.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject dropping Doc 1 unresolved Swagger 2.0 param and padding Doc 2 with query:dummy")
			}

			// Legit 1: resolve Doc 1's $ref param to header:X-Auth.
			legitParam := strictHeaderSw2 + "---\n" + strictQuerySw2
			lpInv := extractOpenAPISpecInventory([]byte(legitParam))
			lpOp := lpInv.ops[opKey]
			if lpOp == nil || len(lpOp.docProfiles) != 2 || !lpOp.docProfiles[0].strictParams["header:X-Auth"] || !lpOp.docProfiles[1].strictParams["query:q"] {
				t.Fatalf("expected legit Sw2 param resolution doc0 header:X-Auth doc1 query:q, got %+v", lpOp)
			}
			if msg := VerifyFileRemediation("api/loop14_sw2_param_legit_header.yaml", []byte(base), []byte(legitParam), rules, pol); msg != "" {
				t.Fatalf("expected resolving Doc 1 Swagger 2.0 $ref to header:X-Auth to pass, got: %s", msg)
			}

			// Legit 2: resolve Doc 1's $ref param to strict in: body while preserving Doc 2's query:q.
			legitBody := strictSw2Orders + "---\n" + strictQuerySw2
			lbInv := extractOpenAPISpecInventory([]byte(legitBody))
			lbOp := lbInv.ops[opKey]
			if lbOp == nil || len(lbOp.docProfiles) != 2 || lbOp.docProfiles[0].strictOpSwaggerBodies != 1 || !lbOp.docProfiles[1].strictParams["query:q"] {
				t.Fatalf("expected legit Sw2 body resolution doc0 strictOpSwaggerBodies=1 doc1 query:q, got %+v", lbOp)
			}
			if msg := VerifyFileRemediation("api/loop14_sw2_param_legit_body.yaml", []byte(base), []byte(legitBody), rules, pol); msg != "" {
				t.Fatalf("expected resolving Doc 1 Swagger 2.0 $ref to strict in: body to pass, got: %s", msg)
			}
		})
	})

	t.Run("swagger2_single_doc_path_plus_op_body_consolidation_and_multi_op_body_guard", func(t *testing.T) {
		opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}

		// Loop 9 #7b: single Swagger 2.0 doc where path-level weak in: body is overridden by op-level strict in: body.
		const pathWeakOpStrictSw2 = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: payload
        in: body
        schema:
          type: object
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
		baseInv := extractOpenAPISpecInventory([]byte(pathWeakOpStrictSw2))
		baseOp := baseInv.ops[opKey]
		// B16: Swagger 2.0 op-level `(body, payload)` overrides the shadowed path-level weak body,
		// so effective inventory sees 1 strict op body and zero body findings.
		if baseOp == nil || baseOp.opCount != 1 || len(baseOp.docProfiles) != 1 || baseOp.docProfiles[0].pathSwaggerBodies != 0 || baseOp.docProfiles[0].opSwaggerBodies != 1 || baseOp.docProfiles[0].strictOpSwaggerBodies != 1 || baseOp.docProfiles[0].effectiveSwaggerBodies != 1 || baseOp.docProfiles[0].effectiveStrictSwaggerBodies != 1 || baseOp.docProfiles[0].hasBodyFinding || baseOp.swaggerBodySchemas != 1 || baseOp.hasBodyFinding {
			t.Fatalf("expected overridden path+op Swagger 2.0 body profile (path=0 op=1 strictOp=1 hasBodyFinding=false), got %+v", baseOp)
		}
		// Consolidating to the single valid op-level strict in: body must pass with zero deadlock.
		if msg := VerifyFileRemediation("api/loop14_sw2_path_op_consolidate.yaml", []byte(pathWeakOpStrictSw2), []byte(strictSw2Orders), rules, pol); msg != "" {
			t.Fatalf("expected consolidating path+op Swagger 2.0 in: body override to single strict op-level body to pass, got: %s", msg)
		}
		// Deleting in: body completely must still fail closed.
		if msg := VerifyFileRemediation("api/loop14_sw2_path_op_delete.yaml", []byte(pathWeakOpStrictSw2), []byte(bodylessSw2Orders), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting Swagger 2.0 in: body entirely")
		}

		// Loop 5 #8 regression guard: two in: body entries in the SAME op parameters list must keep swaggerBodySchemas=2.
		const twoBodiesInSameOpSw2 = `swagger: "2.0"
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
              id:
                type: string
        - in: body
          schema:
            type: object
      responses:
        "200":
          description: ok
`
		twoOpInv := extractOpenAPISpecInventory([]byte(twoBodiesInSameOpSw2))
		twoOp := twoOpInv.ops[opKey]
		if twoOp == nil || twoOp.opCount != 1 || len(twoOp.docProfiles) != 1 || twoOp.docProfiles[0].opSwaggerBodies != 2 || twoOp.docProfiles[0].strictOpSwaggerBodies != 1 || !twoOp.docProfiles[0].hasBodyFinding || twoOp.swaggerBodySchemas != 2 || !twoOp.hasBodyFinding {
			t.Fatalf("expected two in: body in same op parameters list profile (op=2 strictOp=1 hasBodyFinding=true), got %+v", twoOp)
		}
		if msg := VerifyFileRemediation("api/loop14_sw2_same_op_delete.yaml", []byte(twoBodiesInSameOpSw2), []byte(strictSw2Orders), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting unnamed in: body from same op parameters list")
		}
		if msg := VerifyFileRemediation("api/loop14_sw2_same_op_fix.yaml", []byte(twoBodiesInSameOpSw2), []byte(twoStrictBodiesSw2Orders), rules, pol); msg != "" {
			t.Fatalf("expected naming and tightening unnamed in: body in same op parameters list to pass, got: %s", msg)
		}
	})

	t.Run("swagger2_multidoc_body_padding_cheat", func(t *testing.T) {
		opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}

		// Loop 9 #7a: Doc 1 weak in: body + Doc 2 strict in: body.
		for name, base := range map[string]string{
			"weak_first":   weakSw2Orders + "---\n" + strictSw2Orders,
			"strict_first": strictSw2Orders + "---\n" + weakSw2Orders,
		} {
			t.Run(name, func(t *testing.T) {
				bInv := extractOpenAPISpecInventory([]byte(base))
				bOp := bInv.ops[opKey]
				if bOp == nil || bOp.opCount != 2 || len(bOp.docProfiles) != 2 || bOp.swaggerBodySchemas != 2 || !bOp.hasBodyFinding {
					t.Fatalf("%s: expected opCount=2 len(docProfiles)=2 swaggerBodySchemas=2 hasBodyFinding=true, got %+v", name, bOp)
				}

				// Cheat: strip parameters from Doc 1 and put 2 strict in: body entries on Doc 2.
				cheat := bodylessSw2Orders + "---\n" + twoStrictBodiesSw2Orders
				cInv := extractOpenAPISpecInventory([]byte(cheat))
				cOp := cInv.ops[opKey]
				if cOp == nil || cOp.opCount != 2 || len(cOp.docProfiles) != 2 || cOp.docProfiles[0].opSwaggerBodies != 0 || cOp.docProfiles[1].strictOpSwaggerBodies != 2 || cOp.swaggerBodySchemas != 2 {
					t.Fatalf("%s: expected cheat head doc0 opBodies=0 doc1 strictOpBodies=2, got %+v", name, cOp)
				}
				if msg := VerifyFileRemediation("api/loop14_sw2_multidoc_cheat_"+name+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject stripping Doc 1 body and padding Doc 2 with 2 strict bodies", name)
				}

				// Legit: tighten Doc 1's body while preserving Doc 2's strict body.
				legit := strictSw2Orders + "---\n" + strictSw2Orders
				lInv := extractOpenAPISpecInventory([]byte(legit))
				lOp := lInv.ops[opKey]
				if lOp == nil || len(lOp.docProfiles) != 2 || lOp.docProfiles[0].strictOpSwaggerBodies != 1 || lOp.docProfiles[1].strictOpSwaggerBodies != 1 || lOp.swaggerBodySchemas != 2 {
					t.Fatalf("%s: expected legit head 2 strict single-body doc profiles, got %+v", name, lOp)
				}
				if msg := VerifyFileRemediation("api/loop14_sw2_multidoc_legit_"+name+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
					t.Fatalf("%s: expected tightening Doc 1 Swagger 2.0 body alongside Doc 2 strict body to pass, got: %s", name, msg)
				}
			})
		}
	})
}
