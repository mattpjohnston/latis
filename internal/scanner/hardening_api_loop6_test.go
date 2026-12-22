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

func TestHardeningAPILoop6(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("non_mapping_non_boolean_schema_fails_closed", func(t *testing.T) {
		weakSchemas := map[string]string{
			"yaml_null": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: null
      responses:
        "200": { description: ok }
`,
			"yaml_empty_scalar": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
      responses:
        "200": { description: ok }
`,
			"yaml_string": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: "object"
      responses:
        "200": { description: ok }
`,
			"yaml_quoted_false": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: "false"
      responses:
        "200": { description: ok }
`,
			"yaml_int": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: 42
      responses:
        "200": { description: ok }
`,
			"yaml_sequence": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: []
      responses:
        "200": { description: ok }
`,
			"yaml_bool_true": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: true
      responses:
        "200": { description: ok }
`,
			"allof_null_branch": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - type: object
                  properties:
                    id: { type: string }
                  additionalProperties: false
                - null
      responses:
        "200": { description: ok }
`,
			"allof_string_branch": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - type: object
                  properties:
                    id: { type: string }
                  additionalProperties: false
                - "object"
      responses:
        "200": { description: ok }
`,
			"allof_sequence_branch": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - type: object
                  properties:
                    id: { type: string }
                  additionalProperties: false
                - []
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range weakSchemas {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
			if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
				t.Fatalf("case %s: expected LATIS-HARD-003 finding, got none", name)
			}
			if fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected HasStrictAPISchema=false, got %+v", name, fp.Hardening)
			}
			if slices.Contains(fp.Hardening.APISchemaControls, "openapi-body:post:/orders") {
				t.Fatalf("case %s: must not credit openapi-body:post:/orders, got %v", name, fp.Hardening.APISchemaControls)
			}
		}

		// JSON null/string/sequence schema must also fail closed.
		jsonNull := `{"openapi":"3.0.3","servers":[{"url":"https://api.example.com"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":null}}},"responses":{"200":{"description":"ok"}}}}}}`
		var assets []model.Asset
		fpJSON, _ := scanner.ScanFileBytes("api/null_schema.json", []byte(jsonNull), pol, &assets)
		if countRule(fpJSON.Findings, policy.RuleHardeningAPISchema) == 0 || fpJSON.Hardening.HasStrictAPISchema {
			t.Fatalf("expected JSON schema:null to fail closed, got findings=%+v state=%+v", fpJSON.Findings, fpJSON.Hardening)
		}

		// VerifyFileRemediation must reject weakening `schema: {}` to `schema: null`, `"object"`, or `[]`.
		baseEmpty := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: {}
      responses:
        "200": { description: ok }
`
		for _, cheatKey := range []string{"yaml_null", "yaml_string", "yaml_sequence"} {
			if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseEmpty), []byte(weakSchemas[cheatKey]), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
				t.Fatalf("expected VerifyFileRemediation to reject schema:{} -> %s", cheatKey)
			}
		}

		// Explicit boolean schema `false` rejects all instances and must remain allowed.
		strictFalseYAML := `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: false
      responses:
        "200": { description: ok }
`
		fpFalse, _ := scanner.ScanFileBytes("api/false_schema.yaml", []byte(strictFalseYAML), pol, &assets)
		if len(fpFalse.Findings) != 0 || !fpFalse.Hardening.HasStrictAPISchema {
			t.Fatalf("expected explicit boolean schema:false to pass, got findings=%+v state=%+v", fpFalse.Findings, fpFalse.Hardening)
		}

		strictFalseJSON := `{"openapi":"3.1.0","servers":[{"url":"https://api.example.com"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":false}}},"responses":{"200":{"description":"ok"}}}}}}`
		fpFalseJSON, _ := scanner.ScanFileBytes("api/false_schema.json", []byte(strictFalseJSON), pol, &assets)
		if len(fpFalseJSON.Findings) != 0 || !fpFalseJSON.Hardening.HasStrictAPISchema {
			t.Fatalf("expected JSON boolean schema:false to pass, got findings=%+v state=%+v", fpFalseJSON.Findings, fpFalseJSON.Hardening)
		}
	})

	t.Run("openapi3_parameter_content_schemas_and_missing_schema_or_content", func(t *testing.T) {
		weakParams := map[string]string{
			"op_param_content_empty_schema": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          content:
            application/json:
              schema: {}
      responses:
        "200": { description: ok }
`,
			"op_param_content_empty_map": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          content: {}
      responses:
        "200": { description: ok }
`,
			"op_param_content_missing_schema": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          content:
            application/json: {}
      responses:
        "200": { description: ok }
`,
			"op_param_missing_both_schema_and_content": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
      responses:
        "200": { description: ok }
`,
			"path_param_ref_missing_schema_and_content": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  parameters:
    Filter:
      name: filter
      in: query
paths:
  /orders:
    parameters:
      - $ref: "#/components/parameters/Filter"
    get:
      responses:
        "200": { description: ok }
`,
			"path_param_content_open_object": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    parameters:
      - name: filter
        in: query
        content:
          application/json:
            schema:
              type: object
              properties:
                status: { type: string }
    get:
      responses:
        "200": { description: ok }
`,
			"op_params_not_sequence": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters: {}
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range weakParams {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
			if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
				t.Fatalf("case %s: expected LATIS-HARD-003 finding, got none", name)
			}
			if fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected HasStrictAPISchema=false, got %+v", name, fp.Hardening)
			}
		}

		// Positive control: strict schema inside parameter `content`.
		strictContentParam := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          content:
            application/json:
              schema:
                type: object
                additionalProperties: false
                properties:
                  status: { type: string }
      responses:
        "200": { description: ok }
`
		var assets []model.Asset
		fpOK, _ := scanner.ScanFileBytes("api/strict_content_param.yaml", []byte(strictContentParam), pol, &assets)
		if len(fpOK.Findings) != 0 || !fpOK.Hardening.HasStrictAPISchema {
			t.Fatalf("expected strict parameter content schema to pass, got findings=%+v state=%+v", fpOK.Findings, fpOK.Hardening)
		}

		// Remediation checks: deleting `schema` on a parameter, migrating weak `schema` to weak `content`,
		// or deleting `GET /orders` when affected by `content.*.schema` / missing schema must fail.
		baseWeakParam := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          schema: {}
      responses:
        "200": { description: ok }
`
		dummyHealth := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /health:
    get:
      responses:
        "200": { description: ok }
`
		ordersNoParams := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		rules := []model.RuleID{policy.RuleHardeningAPISchema}
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(baseWeakParam), []byte(ordersNoParams), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting `parameters` while keeping GET /orders")
		} else if !strings.Contains(msg, "query:filter") {
			t.Fatalf("expected remediation error mentioning query:filter, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(weakParams["path_param_content_open_object"]), []byte(ordersNoParams), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting path-level `parameters` while keeping GET /orders")
		} else if !strings.Contains(msg, "query:filter") {
			t.Fatalf("expected remediation error mentioning query:filter for path-level param deletion, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(baseWeakParam), []byte(weakParams["op_param_missing_both_schema_and_content"]), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting param.schema while keeping parameter")
		}
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(baseWeakParam), []byte(weakParams["op_param_content_empty_schema"]), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject moving weak param.schema to weak param.content.*.schema")
		}
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(weakParams["op_param_content_empty_schema"]), []byte(dummyHealth), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting GET /orders with weak param.content.*.schema")
		}
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(weakParams["op_param_missing_both_schema_and_content"]), []byte(dummyHealth), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting GET /orders with param lacking schema and content")
		}
		if msg := scanner.VerifyFileRemediation("api/params.yaml", []byte(baseWeakParam), []byte(strictContentParam), rules, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept constraining parameter via strict content schema, got: %s", msg)
		}
	})

	t.Run("openapi31_ref_sibling_keywords_inspected", func(t *testing.T) {
		weakRefSiblings := map[string]string{
			"allof_ref_with_weak_sibling_properties": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    Base:
      type: object
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              unevaluatedProperties: false
              allOf:
                - $ref: "#/components/schemas/Base"
                  properties:
                    evil: {}
      responses:
        "200": { description: ok }
`,
			"direct_ref_with_weak_sibling_properties": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    Base:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Base"
              properties:
                evil: {}
      responses:
        "200": { description: ok }
`,
			"direct_ref_with_sibling_additionalProperties_true": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    Base:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Base"
              additionalProperties: true
      responses:
        "200": { description: ok }
`,
			"direct_ref_with_sibling_patternProperties_weak": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    Base:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Base"
              patternProperties:
                ".*": {}
      responses:
        "200": { description: ok }
`,
			"direct_ref_with_sibling_oneof_empty": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    Base:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Base"
              oneOf:
                - {}
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range weakRefSiblings {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
			if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
				t.Fatalf("case %s: expected LATIS-HARD-003 finding on $ref sibling keywords, got none", name)
			}
			if fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected HasStrictAPISchema=false, got %+v", name, fp.Hardening)
			}
		}

		strictRefSiblings := map[string]string{
			"ref_with_metadata_only_sibling": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    Base:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Base"
              description: "Order payload"
      responses:
        "200": { description: ok }
`,
			"ref_with_strict_sibling_props_and_unevaluatedProperties_false": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    Base:
      type: object
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Base"
              properties:
                extra: { type: string }
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range strictRefSiblings {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
			if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected strict $ref sibling schema to pass, got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
			}
		}
	})

	t.Run("patternProperties_validated_even_when_closed", func(t *testing.T) {
		weakPatternProps := map[string]string{
			"closed_object_empty_pattern_schema": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                id: { type: string }
              patternProperties:
                ".*": {}
              additionalProperties: false
      responses:
        "200": { description: ok }
`,
			"closed_object_bool_true_pattern_schema": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              patternProperties:
                "^x-": true
              additionalProperties: false
      responses:
        "200": { description: ok }
`,
			"closed_object_non_mapping_patternProperties": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              patternProperties: []
              additionalProperties: false
      responses:
        "200": { description: ok }
`,
			"allof_closed_object_weak_patternProperties": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              unevaluatedProperties: false
              allOf:
                - type: object
                  properties:
                    id: { type: string }
                  patternProperties:
                    ".*":
                      type: object
                      properties:
                        nested: { type: string }
      responses:
        "200": { description: ok }
`,
			"patternProperties_without_closed_additionalProperties": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              patternProperties:
                "^x-": { type: string }
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range weakPatternProps {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
			if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
				t.Fatalf("case %s: expected LATIS-HARD-003 finding for weak patternProperties, got none", name)
			}
			if fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected HasStrictAPISchema=false, got %+v", name, fp.Hardening)
			}
		}

		strictPatternProps := `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    Node:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
      patternProperties:
        "^x-[a-z]+$": { type: string }
        "^child_[0-9]+$":
          $ref: "#/components/schemas/Node"
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/Node"
      responses:
        "200": { description: ok }
`
		var assets []model.Asset
		fpOK, _ := scanner.ScanFileBytes("api/strict_pattern_props.yaml", []byte(strictPatternProps), pol, &assets)
		if len(fpOK.Findings) != 0 || !fpOK.Hardening.HasStrictAPISchema {
			t.Fatalf("expected strict patternProperties schema to pass, got findings=%+v state=%+v", fpOK.Findings, fpOK.Hardening)
		}
	})

	t.Run("structural_ambiguities_depth_over_64_and_visited_poisoning", func(t *testing.T) {
		// 1. Depth-65 YAML merge key `<<: *evilProps` under x-deep.d1...d65.Payload.
		var deepB strings.Builder
		deepB.WriteString("openapi: 3.0.3\n")
		deepB.WriteString("servers: [{ url: https://api.example.com }]\n")
		deepB.WriteString("security: [{ oauth: [] }]\n")
		deepB.WriteString("x-evil: &evilProps\n")
		deepB.WriteString("  additionalProperties: true\n")
		deepB.WriteString("x-deep:\n")
		for i := 1; i <= 65; i++ {
			deepB.WriteString(strings.Repeat("  ", i))
			fmt.Fprintf(&deepB, "d%d:\n", i)
		}
		pad := strings.Repeat("  ", 66)
		deepB.WriteString(pad + "Payload:\n")
		deepB.WriteString(pad + "  <<: *evilProps\n")
		deepB.WriteString(pad + "  type: object\n")
		deepB.WriteString(pad + "  additionalProperties: false\n")
		deepB.WriteString(pad + "  properties:\n")
		deepB.WriteString(pad + "    id: { type: string }\n")
		deepB.WriteString("paths:\n  /orders:\n    post:\n      requestBody:\n        content:\n          application/json:\n            schema:\n              $ref: \"#/x-deep")
		for i := 1; i <= 65; i++ {
			fmt.Fprintf(&deepB, "/d%d", i)
		}
		deepB.WriteString("/Payload\"\n      responses:\n        \"200\": { description: ok }\n")

		var assets []model.Asset
		fpDeep, _ := scanner.ScanFileBytes("api/deep65_merge.yaml", []byte(deepB.String()), pol, &assets)
		if countRule(fpDeep.Findings, policy.RuleHardeningAPISchema) == 0 {
			t.Fatalf("expected LATIS-HARD-003 finding on depth-65 nesting/merge key, got none")
		}
		if fpDeep.Hardening.HasStrictAPISchema {
			t.Fatalf("expected HasStrictAPISchema=false on depth-65 document, got %+v", fpDeep.Hardening)
		}

		// 2. `visited[node]` poisoning repro: `&deepWrap` anchored at depth 63 with a depth-65 `<<` child,
		// then referenced at shallow depth (`x-shallow: *deepWrap`). Both depth-limit AND merge-key findings must fire.
		var poisonB strings.Builder
		poisonB.WriteString("openapi: 3.0.3\n")
		poisonB.WriteString("servers: [{ url: https://api.example.com }]\n")
		poisonB.WriteString("security: [{ oauth: [] }]\n")
		poisonB.WriteString("x-evil: &evilProps\n")
		poisonB.WriteString("  additionalProperties: true\n")
		poisonB.WriteString("x-deep:\n")
		for i := 1; i <= 61; i++ {
			poisonB.WriteString(strings.Repeat("  ", i))
			fmt.Fprintf(&poisonB, "d%d:\n", i)
		}
		// d61 is at depth 62; its child `wrap: &deepWrap` is at depth 63, `inner` at 64, `leaf` (with `<<`) at 65.
		wrapPad := strings.Repeat("  ", 62)
		poisonB.WriteString(wrapPad + "wrap: &deepWrap\n")
		poisonB.WriteString(wrapPad + "  inner:\n")
		poisonB.WriteString(wrapPad + "    leaf:\n")
		poisonB.WriteString(wrapPad + "      <<: *evilProps\n")
		poisonB.WriteString("x-shallow:\n")
		poisonB.WriteString("  ref: *deepWrap\n")
		poisonB.WriteString("paths:\n  /orders:\n    get:\n      responses:\n        \"200\": { description: ok }\n")

		fpPoison, _ := scanner.ScanFileBytes("api/visited_poison.yaml", []byte(poisonB.String()), pol, &assets)
		if fpPoison.Hardening.HasStrictAPISchema {
			t.Fatalf("expected HasStrictAPISchema=false on &deepWrap poisoning repro, got %+v", fpPoison.Hardening)
		}
		hasDepthFinding := false
		hasMergeFinding := false
		for _, f := range fpPoison.Findings {
			if f.RuleID != policy.RuleHardeningAPISchema {
				continue
			}
			if strings.Contains(f.Message, "maximum static verification depth") {
				hasDepthFinding = true
			}
			if strings.Contains(f.Message, "merge key '<<'") {
				hasMergeFinding = true
			}
		}
		if !hasDepthFinding || !hasMergeFinding {
			t.Fatalf("expected both max-depth and merge-key findings (no visited poisoning), got findings=%+v", fpPoison.Findings)
		}

		// 3. VerifyFileRemediation must refuse dropping GET /orders on a depth-exceeded document.
		dummyHealth := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /health:
    get:
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/visited_poison.yaml", []byte(poisonB.String()), []byte(dummyHealth), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping GET /orders on depth-exceeded OpenAPI doc")
		}
	})

	t.Run("json_in_yaml_remediation_wrapped_json_and_yaml12_slash", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAPISchema}

		// 1. Pure JSON in .yaml with `\/` escapes: remediation must NOT deadlock on syntax validation.
		vulnJSONInYAML := `{"openapi":"3.0.3","servers":[{"url":"http:\/\/api.example.com\/v1"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{}}}},"responses":{"200":{"description":"ok"}}}}}}`
		fixedJSONInYAML := `{"openapi":"3.0.3","servers":[{"url":"https:\/\/api.example.com\/v1"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}}}},"responses":{"200":{"description":"ok"}}}}}}`

		var assets []model.Asset
		fpVuln, _ := scanner.ScanFileBytes("api/openapi.yaml", []byte(vulnJSONInYAML), pol, &assets)
		if countRule(fpVuln.Findings, policy.RuleHardeningAPISchema) < 2 || fpVuln.Hardening.HasStrictAPISchema {
			t.Fatalf("expected >=2 findings on JSON-in-YAML with \\/, got findings=%+v state=%+v", fpVuln.Findings, fpVuln.Hardening)
		}
		fpFixed, _ := scanner.ScanFileBytes("api/openapi.yaml", []byte(fixedJSONInYAML), pol, &assets)
		if len(fpFixed.Findings) != 0 || !fpFixed.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 0 findings and HasStrictAPISchema=true on fixed JSON-in-YAML, got findings=%+v state=%+v", fpFixed.Findings, fpFixed.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("api/openapi.yaml", []byte(vulnJSONInYAML), []byte(fixedJSONInYAML), rules, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to accept valid JSON-in-YAML remediation with \\/, got: %s", msg)
		}

		// 2. `---`-wrapped and `# comment`-wrapped JSON in .yaml with `\/` escapes.
		wrappedCases := map[string]struct {
			vuln  string
			fixed string
		}{
			"doc_marker_wrapped_json": {
				vuln:  "---\n" + vulnJSONInYAML + "\n",
				fixed: "---\n" + fixedJSONInYAML + "\n",
			},
			"comment_wrapped_json": {
				vuln:  "# auto-generated OpenAPI spec\n" + vulnJSONInYAML + "\n",
				fixed: "# auto-generated OpenAPI spec\n" + fixedJSONInYAML + "\n",
			},
			"yaml12_double_quoted_slash": {
				vuln: `openapi: 3.0.3
servers:
  - url: "http:\/\/api.example.com\/v1"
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
`,
				fixed: `openapi: 3.0.3
servers:
  - url: "https:\/\/api.example.com\/v1"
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
`,
			},
		}

		for name, tc := range wrappedCases {
			fpV, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(tc.vuln), pol, &assets)
			if countRule(fpV.Findings, policy.RuleHardeningAPISchema) < 2 || fpV.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected >=2 findings on vuln spec, got findings=%+v state=%+v", name, fpV.Findings, fpV.Hardening)
			}
			fpF, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(tc.fixed), pol, &assets)
			if len(fpF.Findings) != 0 || !fpF.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected 0 findings on fixed spec, got findings=%+v state=%+v", name, fpF.Findings, fpF.Hardening)
			}
			if msg := scanner.VerifyFileRemediation("api/"+name+".yaml", []byte(tc.vuln), []byte(tc.fixed), rules, pol); msg != "" {
				t.Fatalf("case %s: expected VerifyFileRemediation to pass, got: %s", name, msg)
			}
		}
	})

	t.Run("cyclic_yaml_alias_in_oneOf_anyOf_allOf_fails_closed", func(t *testing.T) {
		cyclicAliases := map[string]string{
			"oneof_self_alias_cycle": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: &loop
              oneOf:
                - *loop
      responses:
        "200": { description: ok }
`,
			"anyof_self_alias_cycle": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: &loop
              anyOf:
                - type: string
                - *loop
      responses:
        "200": { description: ok }
`,
			"allof_self_alias_cycle": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: &loop
              allOf:
                - *loop
      responses:
        "200": { description: ok }
`,
			"mutual_two_node_alias_cycle": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
x-defs:
  a: &a
    oneOf:
      - &b
        anyOf:
          - *a
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: *a
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range cyclicAliases {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
			if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
				t.Fatalf("case %s: expected LATIS-HARD-003 finding on cyclic YAML alias, got none", name)
			}
			if fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected HasStrictAPISchema=false, got %+v", name, fp.Hardening)
			}
			if slices.Contains(fp.Hardening.APISchemaControls, "openapi-body:post:/orders") {
				t.Fatalf("case %s: must not credit openapi-body:post:/orders, got %v", name, fp.Hardening.APISchemaControls)
			}
		}

		// Positive controls: guarded recursive YAML alias through closed object `properties`
		// and non-cyclic DAG alias reuse inside `oneOf` must still pass.
		strictRecursiveAlias := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: &node
              type: object
              additionalProperties: false
              properties:
                label: { type: string }
                child: *node
      responses:
        "200": { description: ok }
`
		var assets []model.Asset
		fpTree, _ := scanner.ScanFileBytes("api/strict_recursive_alias.yaml", []byte(strictRecursiveAlias), pol, &assets)
		if len(fpTree.Findings) != 0 || !fpTree.Hardening.HasStrictAPISchema {
			t.Fatalf("expected guarded recursive YAML alias through closed properties to pass, got findings=%+v state=%+v", fpTree.Findings, fpTree.Hardening)
		}

		strictDAGReuse := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
x-common:
  str: &strSchema
    type: string
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              oneOf:
                - *strSchema
                - *strSchema
      responses:
        "200": { description: ok }
`
		fpDAG, _ := scanner.ScanFileBytes("api/strict_dag_alias.yaml", []byte(strictDAGReuse), pol, &assets)
		if len(fpDAG.Findings) != 0 || !fpDAG.Hardening.HasStrictAPISchema {
			t.Fatalf("expected non-cyclic DAG alias reuse in oneOf to pass, got findings=%+v state=%+v", fpDAG.Findings, fpDAG.Hardening)
		}
	})

	t.Run("invalid_openapi_schema_type_values_rejected", func(t *testing.T) {
		invalidTypes := map[string]string{
			"bogus_scalar":     `type: "anything"`,
			"uppercase_object": `type: "OBJECT"`,
			"empty_string":     `type: ""`,
			"integer_type":     `type: 123`,
			"empty_list":       `type: []`,
			"unquoted_null":    `type: null`,
			"list_with_bogus":  `type: ["string", "anything"]`,
			"list_with_int":    `type: ["string", 42]`,
		}

		for name, typeLine := range invalidTypes {
			spec := fmt.Sprintf(`openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              %s
      responses:
        "200": { description: ok }
`, typeLine)
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/invalid_type_"+name+".yaml", []byte(spec), pol, &assets)
			if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
				t.Fatalf("case %s (%s): expected LATIS-HARD-003 finding, got none", name, typeLine)
			}
			if fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s (%s): expected HasStrictAPISchema=false, got %+v", name, typeLine, fp.Hardening)
			}
		}

		// Also reject invalid `type` inside `allOf`.
		allOfBadType := `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - type: "anything"
      responses:
        "200": { description: ok }
`
		var assets []model.Asset
		fpAllOfBad, _ := scanner.ScanFileBytes("api/allof_invalid_type.yaml", []byte(allOfBadType), pol, &assets)
		if countRule(fpAllOfBad.Findings, policy.RuleHardeningAPISchema) == 0 || fpAllOfBad.Hardening.HasStrictAPISchema {
			t.Fatalf("expected invalid type inside allOf to fail closed, got findings=%+v state=%+v", fpAllOfBad.Findings, fpAllOfBad.Hardening)
		}

		// Valid JSON Schema / OpenAPI primitive types and 3.1 union type arrays must pass.
		validTypes := []string{
			`type: string`,
			`type: number`,
			`type: integer`,
			`type: boolean`,
			`type: "null"`,
			`type: ["string", "null"]`,
			`type: ["integer", "number"]`,
		}
		for idx, typeLine := range validTypes {
			spec := fmt.Sprintf(`openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              %s
      responses:
        "200": { description: ok }
`, typeLine)
			fp, _ := scanner.ScanFileBytes(fmt.Sprintf("api/valid_type_%d.yaml", idx), []byte(spec), pol, &assets)
			if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
				t.Fatalf("valid type %s: expected 0 findings and HasStrictAPISchema=true, got findings=%+v state=%+v", typeLine, fp.Findings, fp.Hardening)
			}
		}
	})
}
