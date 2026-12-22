package scanner

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHardeningAPILoop17(t *testing.T) {
	t.Parallel()
	pol := loop11APIHardeningPolicy(t)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	// B10: OpenAPI multi-doc matching must preserve effective server identity and
	// maintain consistent document assignments across operations while permitting doc reordering.
	t.Run("b10_oas3_cross_server_contract_migration_rejected_and_reorder_allowed", func(t *testing.T) {
		const docAWeakTenant = `openapi: "3.0.3"
servers:
  - url: https://a.example.com
security:
  - oauth: []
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
		const docAStrictTenant = `openapi: "3.0.3"
servers:
  - url: https://a.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema:
            type: string
            minLength: 1
            maxLength: 64
      responses:
        "200": { description: ok }
`
		const docABare = `openapi: "3.0.3"
servers:
  - url: https://a.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		const docBBare = `openapi: "3.0.3"
servers:
  - url: https://b.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		const docBStrictTenant = `openapi: "3.0.3"
servers:
  - url: https://b.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema:
            type: string
            minLength: 1
            maxLength: 64
      responses:
        "200": { description: ok }
`
		const docANoServersStrict = `openapi: "3.0.3"
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema:
            type: string
            minLength: 1
            maxLength: 64
      responses:
        "200": { description: ok }
`
		const docANoServersBare = `openapi: "3.0.3"
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`

		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "get"}
		for name, base := range map[string]string{
			"a_then_b": docAWeakTenant + "---\n" + docBBare,
			"b_then_a": docBBare + "---\n" + docAWeakTenant,
		} {
			t.Run(name, func(t *testing.T) {
				bInv := extractOpenAPISpecInventory([]byte(base))
				bOp := bInv.ops[opKey]
				if bOp == nil || len(bOp.docProfiles) != 2 || len(bInv.docs) != 2 {
					t.Fatalf("%s: unexpected base inventory ops=%+v docs=%d", name, bOp, len(bInv.docs))
				}

				// Exact Astra Loop 12 B10 cheat: drop tenant from a.example.com and add constrained tenant to b.example.com.
				for cName, cheat := range map[string]string{
					"cheat_ab":             docABare + "---\n" + docBStrictTenant,
					"cheat_ba":             docBStrictTenant + "---\n" + docABare,
					"cheat_strip_servers":  docANoServersStrict + "---\n" + docBBare,
					"cheat_strip_and_move": docANoServersBare + "---\n" + docBStrictTenant,
				} {
					if msg := VerifyFileRemediation("api/loop17_b10_"+name+"_"+cName+".yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
						t.Fatalf("%s/%s: expected VerifyFileRemediation to reject cross-server contract migration or server stripping", name, cName)
					}
				}

				// Control: tighten tenant on a.example.com in both original and swapped document orders.
				for lName, legit := range map[string]string{
					"legit_ab": docAStrictTenant + "---\n" + docBBare,
					"legit_ba": docBBare + "---\n" + docAStrictTenant,
				} {
					if msg := VerifyFileRemediation("api/loop17_b10_"+name+"_"+lName+".yaml", []byte(base), []byte(legit), rules, pol); msg != "" {
						t.Fatalf("%s/%s: expected tightening tenant on a.example.com (including reordered docs) to pass, got: %s", name, lName, msg)
					}
				}
			})
		}
	})

	// B10: Path-level and operation-level `servers` overrides follow OAS 3.0.3 precedence
	// (operation > path item > document root).
	t.Run("b10_oas3_path_and_op_server_override_precedence", func(t *testing.T) {
		const baseOpOverride = `openapi: "3.0.3"
servers:
  - url: https://shared.example.com
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: https://path-only.example.com
    get:
      servers:
        - url: https://a.example.com/v1/
      parameters:
        - name: tenant
          in: query
          required: true
          schema: {}
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers:
  - url: https://shared.example.com
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: https://b.example.com/v1
    get:
      responses:
        "200": { description: ok }
`
		const cheatOpOverride = `openapi: "3.0.3"
servers:
  - url: https://shared.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      servers:
        - url: https://a.example.com/v1
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers:
  - url: https://shared.example.com
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: https://b.example.com/v1
    get:
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		const legitOpOverride = `openapi: "3.0.3"
servers:
  - url: https://shared.example.com
security:
  - oauth: []
paths:
  /orders:
    servers:
      - url: https://b.example.com/v1
    get:
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers:
  - url: https://shared.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      servers:
        - url: https://A.EXAMPLE.COM:443/v1
      parameters:
        - name: tenant
          in: query
          required: true
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		opKey := openAPIOpKey{isOpenAPI3: true, path: "/orders", method: "get"}
		inv := extractOpenAPISpecInventory([]byte(baseOpOverride))
		op := inv.ops[opKey]
		if op == nil || len(op.docProfiles) != 2 || op.docProfiles[0].serverIdentity != "abs:a.example.com/v1" || op.docProfiles[1].serverIdentity != "abs:b.example.com/v1" {
			t.Fatalf("unexpected effective server identities: %+v", op)
		}
		if msg := VerifyFileRemediation("api/loop17_b10_override_cheat.yaml", []byte(baseOpOverride), []byte(cheatOpOverride), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject cross-server migration across op/path server overrides")
		}
		if msg := VerifyFileRemediation("api/loop17_b10_override_legit.yaml", []byte(baseOpOverride), []byte(legitOpOverride), rules, pol); msg != "" {
			t.Fatalf("expected canonicalized host/port/slash match on reordered op-override docs to pass, got: %s", msg)
		}
	})

	// B10: Single-doc adding `servers` and HTTP->HTTPS remediation must continue to pass,
	// while an unservered doc cannot hijack another base doc's server identity.
	t.Run("b10_unservered_add_servers_vs_hijack_and_http_to_https", func(t *testing.T) {
		const singleUnserveredWeak = `openapi: "3.0.3"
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
		const singleServeredStrict = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop17_b10_single_add_servers.yaml", []byte(singleUnserveredWeak), []byte(singleServeredStrict), rules, pol); msg != "" {
			t.Fatalf("expected single unservered OAS 3 doc adding servers during remediation to pass, got: %s", msg)
		}

		const httpBase = `openapi: "3.0.3"
servers:
  - url: http://api.example.com:80/v1/
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		const httpsHead = `openapi: "3.0.3"
servers:
  - url: https://api.example.com/v1
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop17_b10_http_to_https.yaml", []byte(httpBase), []byte(httpsHead), rules, pol); msg != "" {
			t.Fatalf("expected http->https remediation on same server to pass, got: %s", msg)
		}

		// Unservered Doc 0 has weak tenant on /orders; Servered Doc 1 (b.example.com) has /users.
		// Cheat deletes tenant from Doc 0 and parks strict /orders (with tenant) on b.example.com.
		const multiUnserveredBase = singleUnserveredWeak + `---
openapi: "3.0.3"
servers:
  - url: https://b.example.com
security:
  - oauth: []
paths:
  /users:
    get:
      responses:
        "200": { description: ok }
`
		const multiUnserveredHijackCheat = `openapi: "3.0.3"
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers:
  - url: https://b.example.com
security:
  - oauth: []
paths:
  /users:
    get:
      responses:
        "200": { description: ok }
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop17_b10_unservered_hijack.yaml", []byte(multiUnserveredBase), []byte(multiUnserveredHijackCheat), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject unservered doc hijacking sibling doc's server identity")
		}
	})

	// B10: Cross-operation inconsistent document assignment (same server on both docs) must be rejected.
	t.Run("b10_cross_op_inconsistent_doc_migration_rejected", func(t *testing.T) {
		const doc0OrdersWeakUsersStrict = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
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
  /users:
    get:
      parameters:
        - name: org
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		const doc1BothBare = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
  /users:
    get:
      responses:
        "200": { description: ok }
`
		const headDoc0OrdersBareUsersStrict = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
  /users:
    get:
      parameters:
        - name: org
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		const headDoc1OrdersStrictUsersBare = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
  /users:
    get:
      responses:
        "200": { description: ok }
`
		const doc0BothStrict = `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    get:
      parameters:
        - name: tenant
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
  /users:
    get:
      parameters:
        - name: org
          in: query
          schema: { type: string, minLength: 1 }
      responses:
        "200": { description: ok }
`
		base := doc0OrdersWeakUsersStrict + "---\n" + doc1BothBare
		cheat := headDoc0OrdersBareUsersStrict + "---\n" + headDoc1OrdersStrictUsersBare
		if msg := VerifyFileRemediation("api/loop17_b10_cross_op_cheat.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject migrating GET /orders tenant to Doc 1 while keeping GET /users org on Doc 0")
		}
		legitReordered := doc1BothBare + "---\n" + doc0BothStrict
		if msg := VerifyFileRemediation("api/loop17_b10_cross_op_legit_reordered.yaml", []byte(base), []byte(legitReordered), rules, pol); msg != "" {
			t.Fatalf("expected consistent doc reordering to pass, got: %s", msg)
		}
	})

	// B10: Swagger 2.0 cross-server migration via `host` and `basePath` must be rejected,
	// while schemes http->https remediation and doc reordering must pass.
	t.Run("b10_swagger2_host_and_basepath_server_identity", func(t *testing.T) {
		const sw2AWeak = `swagger: "2.0"
host: a.example.com
basePath: /v1
schemes: [http]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema: { type: object }
      responses:
        "200": { description: ok }
`
		const sw2AStrict = `swagger: "2.0"
host: a.example.com
basePath: /v1/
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
		const sw2ABare = `swagger: "2.0"
host: a.example.com
basePath: /v1
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
		const sw2BBare = `swagger: "2.0"
host: b.example.com
basePath: /v1
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
		const sw2BStrict = `swagger: "2.0"
host: b.example.com
basePath: /v1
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
		const sw2AV2Bare = `swagger: "2.0"
host: a.example.com
basePath: /v2
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
		const sw2AV2Strict = `swagger: "2.0"
host: a.example.com
basePath: /v2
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
		baseHost := sw2AWeak + "---\n" + sw2BBare
		cheatHost := sw2ABare + "---\n" + sw2BStrict
		if msg := VerifyFileRemediation("api/loop17_b10_sw2_host_cheat.yaml", []byte(baseHost), []byte(cheatHost), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject Swagger 2.0 body migration from a.example.com to b.example.com")
		}
		legitHostReordered := sw2BBare + "---\n" + sw2AStrict
		if msg := VerifyFileRemediation("api/loop17_b10_sw2_host_legit.yaml", []byte(baseHost), []byte(legitHostReordered), rules, pol); msg != "" {
			t.Fatalf("expected Swagger 2.0 schemes http->https + tightening on a.example.com with reordered docs to pass, got: %s", msg)
		}

		baseBP := sw2AWeak + "---\n" + sw2AV2Bare
		cheatBP := sw2ABare + "---\n" + sw2AV2Strict
		if msg := VerifyFileRemediation("api/loop17_b10_sw2_basepath_cheat.yaml", []byte(baseBP), []byte(cheatBP), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject Swagger 2.0 body migration from basePath /v1 to /v2")
		}
	})

	// B11: Swagger 2.0 must NOT credit an overridden same-(in, name) path parameter as a newly
	// resolved parameter.
	t.Run("b11_swagger2_shadowed_same_name_path_body_and_query_rejected", func(t *testing.T) {
		const b11Base = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - $ref: "external.yaml#/TenantParam"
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
		// Exact Astra Loop 12 B11 reproducer: replaces path $ref with path `in: body, name: payload`
		// which is overridden by op-level `in: body, name: payload`.
		const b11ShadowedBodyCheat = `swagger: "2.0"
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
		opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}
		cheatOp := extractOpenAPISpecInventory([]byte(b11ShadowedBodyCheat)).ops[opKey]
		if cheatOp == nil || len(cheatOp.docProfiles) != 1 || cheatOp.docProfiles[0].effectiveSwaggerBodies != 1 || cheatOp.docProfiles[0].effectiveStrictSwaggerBodies != 1 {
			t.Fatalf("expected overridden path+op payload body to yield effectiveSwaggerBodies=1, got %+v", cheatOp)
		}
		if msg := VerifyFileRemediation("api/loop17_b11_shadowed_body_cheat.yaml", []byte(b11Base), []byte(b11ShadowedBodyCheat), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject B11 shadowed same-name path body overriding zero effective params")
		}

		// Variant: path $ref + existing op `query:tenant`; cheat replaces path $ref with shadowed path `query:tenant`.
		const b11QueryBase = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - $ref: "external.yaml#/OtherParam"
    post:
      parameters:
        - name: tenant
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		const b11ShadowedQueryCheat = `swagger: "2.0"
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
        - name: tenant
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		if msg := VerifyFileRemediation("api/loop17_b11_shadowed_query_cheat.yaml", []byte(b11QueryBase), []byte(b11ShadowedQueryCheat), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject shadowed same-name path query param replacing path $ref")
		}

		// Control: distinct path query param (`tenant`) resolves the $ref cleanly.
		const b11LegitQuery = `swagger: "2.0"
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
		if msg := VerifyFileRemediation("api/loop17_b11_legit_query.yaml", []byte(b11Base), []byte(b11LegitQuery), rules, pol); msg != "" {
			t.Fatalf("expected resolving path $ref to distinct path query param to pass, got: %s", msg)
		}
	})

	// B12: Swagger 2.0 must permit resolving an operation-level external `$ref` via an inherited
	// path-level body or query parameter.
	t.Run("b12_swagger2_op_ref_resolved_via_inherited_path_body_or_param", func(t *testing.T) {
		const b12Base = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - $ref: "external.yaml#/OrderBody"
      responses:
        "200": { description: ok }
`
		// Exact Astra Loop 12 B12 reproducer: inline constrained in: body at path level.
		const b12InheritedPathBodyHead = `swagger: "2.0"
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
          additionalProperties: false
          properties:
            id: { type: string, maxLength: 64 }
    post:
      responses:
        "200": { description: ok }
`
		const b12InheritedPathQueryHead = `swagger: "2.0"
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
      responses:
        "200": { description: ok }
`
		const b12DeletedCheat = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
		opKey := openAPIOpKey{isOpenAPI3: false, path: "/orders", method: "post"}
		headOp := extractOpenAPISpecInventory([]byte(b12InheritedPathBodyHead)).ops[opKey]
		if headOp == nil || len(headOp.docProfiles) != 1 || headOp.docProfiles[0].effectiveSwaggerBodies != 1 || headOp.docProfiles[0].effectiveStrictSwaggerBodies != 1 {
			t.Fatalf("expected inherited path body to yield effectiveStrictSwaggerBodies=1, got %+v", headOp)
		}
		if msg := VerifyFileRemediation("api/loop17_b12_inherited_path_body.yaml", []byte(b12Base), []byte(b12InheritedPathBodyHead), rules, pol); msg != "" {
			t.Fatalf("expected B12 resolving op-level $ref via inherited path-level strict in: body to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop17_b12_inherited_path_query.yaml", []byte(b12Base), []byte(b12InheritedPathQueryHead), rules, pol); msg != "" {
			t.Fatalf("expected B12 resolving op-level $ref via inherited path-level query param to pass, got: %s", msg)
		}
		if msg := VerifyFileRemediation("api/loop17_b12_deleted_cheat.yaml", []byte(b12Base), []byte(b12DeletedCheat), rules, pol); msg == "" {
			t.Fatal("expected deleting op-level $ref without adding path or op param to fail remediation")
		}

		// Multi-op path: POST /orders has op $ref and PUT /orders already has op body:payload;
		// placing strict body:payload at path level lets POST inherit it while PUT overrides it.
		const multiOpBase = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - $ref: "external.yaml#/OrderBody"
      responses:
        "200": { description: ok }
    put:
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
		const multiOpHead = `swagger: "2.0"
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
          additionalProperties: false
          properties:
            id: { type: string, maxLength: 64 }
    post:
      responses:
        "200": { description: ok }
    put:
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
		if msg := VerifyFileRemediation("api/loop17_b12_multi_op_inherited.yaml", []byte(multiOpBase), []byte(multiOpHead), rules, pol); msg != "" {
			t.Fatalf("expected multi-op inherited path body resolution to pass, got: %s", msg)
		}
	})
}
