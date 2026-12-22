package scanner_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func buildOpenAPI3JSONDiamondSpec(levels int, rootInline bool, mode, leafSchema string) string {
	var schemas []string
	start := 0
	if rootInline {
		start = 1
	}
	makeNode := func(nextIdx int) string {
		ref := fmt.Sprintf(`{"$ref":"#/components/schemas/L%d"}`, nextIdx)
		switch mode {
		case "allOf":
			return fmt.Sprintf(`{"allOf":[%s,%s,%s,%s]}`, ref, ref, ref, ref)
		case "oneOf":
			return fmt.Sprintf(`{"oneOf":[%s,%s,%s,%s]}`, ref, ref, ref, ref)
		case "dependentSchemas":
			return fmt.Sprintf(`{"type":"object","additionalProperties":false,"dependentSchemas":{"a":%s,"b":%s,"c":%s,"d":%s}}`, ref, ref, ref, ref)
		default:
			return fmt.Sprintf(`{"type":"object","additionalProperties":false,"properties":{"a":%s,"b":%s,"c":%s,"d":%s}}`, ref, ref, ref, ref)
		}
	}
	for i := start; i < levels; i++ {
		schemas = append(schemas, fmt.Sprintf(`"L%d":%s`, i, makeNode(i+1)))
	}
	schemas = append(schemas, fmt.Sprintf(`"L%d":%s`, levels, leafSchema))

	rootSchema := `{"$ref":"#/components/schemas/L0"}`
	if rootInline {
		rootSchema = makeNode(1)
	}
	return fmt.Sprintf(`{"openapi":"3.0.3","servers":[{"url":"https://api.example.com"}],"security":[{"oauth":[]}],"components":{"schemas":{%s}},"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":%s}}},"responses":{"200":{"description":"ok"}}}}}}`,
		strings.Join(schemas, ","), rootSchema)
}

func buildSwagger2JSONDiamondSpec(levels int, rootInline bool, leafSchema string) string {
	var defs []string
	start := 0
	if rootInline {
		start = 1
	}
	makeNode := func(nextIdx int) string {
		ref := fmt.Sprintf(`{"$ref":"#/definitions/L%d"}`, nextIdx)
		return fmt.Sprintf(`{"type":"object","additionalProperties":false,"properties":{"a":%s,"b":%s,"c":%s,"d":%s}}`, ref, ref, ref, ref)
	}
	for i := start; i < levels; i++ {
		defs = append(defs, fmt.Sprintf(`"L%d":%s`, i, makeNode(i+1)))
	}
	defs = append(defs, fmt.Sprintf(`"L%d":%s`, levels, leafSchema))

	rootSchema := `{"$ref":"#/definitions/L0"}`
	if rootInline {
		rootSchema = makeNode(1)
	}
	return fmt.Sprintf(`{"swagger":"2.0","host":"api.example.com","schemes":["https"],"security":[{"apiKey":[]}],"definitions":{%s},"paths":{"/orders":{"post":{"parameters":[{"name":"payload","in":"body","schema":%s}],"responses":{"200":{"description":"ok"}}}}}}`,
		strings.Join(defs, ","), rootSchema)
}

func TestHardeningAPILoop10(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	t.Run("pure_json_ref_diamond_dos_and_memoization", func(t *testing.T) {
		const maxDur = 3 * time.Second
		const strictLeafObj = `{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}`
		const strictLeafStr = `{"type":"string"}`
		const weakLeafEmpty = `{}`
		const weakLeafOpenObj = `{"type":"object"}`
		const droppedBodyJSON = `{"openapi":"3.0.3","servers":[{"url":"https://api.example.com"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"responses":{"200":{"description":"ok"}}}}}}`
		const flatStrictJSON = `{"openapi":"3.0.3","servers":[{"url":"https://api.example.com"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}}}},"responses":{"200":{"description":"ok"}}}}}}`

		t.Run("properties_levels8_clean_weak_and_remediation", func(t *testing.T) {
			cleanSpec := buildOpenAPI3JSONDiamondSpec(8, false, "properties", strictLeafObj)
			weakSpec := buildOpenAPI3JSONDiamondSpec(8, false, "properties", weakLeafOpenObj)

			var assets []model.Asset
			start := time.Now()
			fpClean, _ := scanner.ScanFileBytes("api/diamond8_clean.json", []byte(cleanSpec), pol, &assets)
			if dur := time.Since(start); dur > maxDur {
				t.Fatalf("clean levels=8 diamond took %v (> %v)", dur, maxDur)
			}
			if len(fpClean.Findings) != 0 || !fpClean.Hardening.HasStrictAPISchema {
				t.Fatalf("expected 0 findings and HasStrictAPISchema=true on clean levels=8 diamond, got findings=%+v state=%+v", fpClean.Findings, fpClean.Hardening)
			}

			start = time.Now()
			fpWeak, _ := scanner.ScanFileBytes("api/diamond8_weak.json", []byte(weakSpec), pol, &assets)
			if dur := time.Since(start); dur > maxDur {
				t.Fatalf("weak levels=8 diamond took %v (> %v)", dur, maxDur)
			}
			if countRule(fpWeak.Findings, policy.RuleHardeningAPISchema) == 0 || fpWeak.Hardening.HasStrictAPISchema {
				t.Fatalf("expected LATIS-HARD-003 and HasStrictAPISchema=false on weak levels=8 diamond, got findings=%+v state=%+v", fpWeak.Findings, fpWeak.Hardening)
			}

			start = time.Now()
			if msg := scanner.VerifyFileRemediation("api/diamond8.json", []byte(weakSpec), []byte(cleanSpec), rules, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation weak->clean levels=8 diamond to pass, got: %s", msg)
			}
			if dur := time.Since(start); dur > maxDur {
				t.Fatalf("VerifyFileRemediation levels=8 diamond took %v (> %v)", dur, maxDur)
			}

			if msg := scanner.VerifyFileRemediation("api/diamond8.json", []byte(weakSpec), []byte(droppedBodyJSON), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation dropping body on levels=8 diamond to fail")
			}
		})

		t.Run("properties_levels16_inline_root_clean_weak_and_remediation", func(t *testing.T) {
			// Inline L0 + 16 levels of 4-way $ref -> L16 reaches exact depth 32 (4^16 = 4.3e9 unmemoized paths from <4 KB JSON).
			cleanSpec := buildOpenAPI3JSONDiamondSpec(16, true, "properties", strictLeafStr)
			weakSpec := buildOpenAPI3JSONDiamondSpec(16, true, "properties", weakLeafEmpty)

			var assets []model.Asset
			start := time.Now()
			fpClean, _ := scanner.ScanFileBytes("api/diamond16_clean.json", []byte(cleanSpec), pol, &assets)
			if dur := time.Since(start); dur > maxDur {
				t.Fatalf("clean levels=16 diamond took %v (> %v)", dur, maxDur)
			}
			if len(fpClean.Findings) != 0 || !fpClean.Hardening.HasStrictAPISchema {
				t.Fatalf("expected 0 findings and HasStrictAPISchema=true on clean levels=16 inline-root diamond, got findings=%+v state=%+v", fpClean.Findings, fpClean.Hardening)
			}

			start = time.Now()
			fpWeak, _ := scanner.ScanFileBytes("api/diamond16_weak.json", []byte(weakSpec), pol, &assets)
			if dur := time.Since(start); dur > maxDur {
				t.Fatalf("weak levels=16 diamond took %v (> %v)", dur, maxDur)
			}
			if countRule(fpWeak.Findings, policy.RuleHardeningAPISchema) == 0 || fpWeak.Hardening.HasStrictAPISchema {
				t.Fatalf("expected LATIS-HARD-003 and HasStrictAPISchema=false on weak levels=16 diamond, got findings=%+v state=%+v", fpWeak.Findings, fpWeak.Hardening)
			}

			start = time.Now()
			if msg := scanner.VerifyFileRemediation("api/diamond16.json", []byte(weakSpec), []byte(cleanSpec), rules, pol); msg != "" {
				t.Fatalf("expected VerifyFileRemediation weak->clean levels=16 diamond to pass, got: %s", msg)
			}
			if dur := time.Since(start); dur > maxDur {
				t.Fatalf("VerifyFileRemediation levels=16 diamond took %v (> %v)", dur, maxDur)
			}

			if msg := scanner.VerifyFileRemediation("api/diamond16.json", []byte(weakSpec), []byte(droppedBodyJSON), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation dropping body on levels=16 diamond to fail")
			}
		})

		t.Run("properties_levels16_ref_root_exceeds_depth_fails_closed_fast", func(t *testing.T) {
			// $ref root L0 -> 16 levels reaches depth 33 > maxOpenAPISchemaDepth (32), so both clean and weak leaves fail closed quickly.
			for name, leaf := range map[string]string{
				"clean_leaf": strictLeafStr,
				"weak_leaf":  weakLeafEmpty,
			} {
				t.Run(name, func(t *testing.T) {
					spec := buildOpenAPI3JSONDiamondSpec(16, false, "properties", leaf)
					var assets []model.Asset
					start := time.Now()
					fp, _ := scanner.ScanFileBytes("api/diamond16_deep_"+name+".json", []byte(spec), pol, &assets)
					if dur := time.Since(start); dur > maxDur {
						t.Fatalf("levels=16 ref-root (%s) took %v (> %v)", name, dur, maxDur)
					}
					if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 || fp.Hardening.HasStrictAPISchema {
						t.Fatalf("expected fail-closed LATIS-HARD-003 on depth-exceeding levels=16 ref-root (%s), got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation("api/diamond16_deep.json", []byte(spec), []byte(flatStrictJSON), rules, pol); msg != "" {
						t.Fatalf("expected remediating depth-exceeding levels=16 diamond to flat strict schema to pass, got: %s", msg)
					}
				})
			}
		})

		t.Run("allof_oneof_dependent_schemas_diamonds_levels8_and_16", func(t *testing.T) {
			cases := []struct {
				name       string
				levels     int
				rootInline bool
				mode       string
				cleanLeaf  string
				weakLeaf   string
			}{
				{
					name:       "allof_levels8",
					levels:     8,
					rootInline: false,
					mode:       "allOf",
					cleanLeaf:  strictLeafObj,
					weakLeaf:   weakLeafOpenObj,
				},
				{
					name:       "allof_levels16",
					levels:     16,
					rootInline: true,
					mode:       "allOf",
					cleanLeaf:  `{"type":"object","additionalProperties":false}`,
					weakLeaf:   weakLeafOpenObj,
				},
				{
					name:       "oneof_levels16",
					levels:     16,
					rootInline: true,
					mode:       "oneOf",
					cleanLeaf:  strictLeafStr,
					weakLeaf:   weakLeafEmpty,
				},
				{
					name:       "dependentSchemas_levels15",
					levels:     15,
					rootInline: true,
					mode:       "dependentSchemas",
					cleanLeaf:  `{"additionalProperties":false}`,
					weakLeaf:   `{"additionalProperties":true}`,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					cleanSpec := buildOpenAPI3JSONDiamondSpec(tc.levels, tc.rootInline, tc.mode, tc.cleanLeaf)
					weakSpec := buildOpenAPI3JSONDiamondSpec(tc.levels, tc.rootInline, tc.mode, tc.weakLeaf)

					var assets []model.Asset
					start := time.Now()
					fpClean, _ := scanner.ScanFileBytes("api/"+tc.name+"_clean.json", []byte(cleanSpec), pol, &assets)
					if dur := time.Since(start); dur > maxDur {
						t.Fatalf("%s clean took %v (> %v)", tc.name, dur, maxDur)
					}
					if len(fpClean.Findings) != 0 || !fpClean.Hardening.HasStrictAPISchema {
						t.Fatalf("%s clean: expected 0 findings and HasStrictAPISchema=true, got findings=%+v state=%+v", tc.name, fpClean.Findings, fpClean.Hardening)
					}

					start = time.Now()
					fpWeak, _ := scanner.ScanFileBytes("api/"+tc.name+"_weak.json", []byte(weakSpec), pol, &assets)
					if dur := time.Since(start); dur > maxDur {
						t.Fatalf("%s weak took %v (> %v)", tc.name, dur, maxDur)
					}
					if countRule(fpWeak.Findings, policy.RuleHardeningAPISchema) == 0 || fpWeak.Hardening.HasStrictAPISchema {
						t.Fatalf("%s weak: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", tc.name, fpWeak.Findings, fpWeak.Hardening)
					}

					start = time.Now()
					if msg := scanner.VerifyFileRemediation("api/"+tc.name+".json", []byte(weakSpec), []byte(cleanSpec), rules, pol); msg != "" {
						t.Fatalf("%s: expected VerifyFileRemediation weak->clean to pass, got: %s", tc.name, msg)
					}
					if dur := time.Since(start); dur > maxDur {
						t.Fatalf("%s VerifyFileRemediation took %v (> %v)", tc.name, dur, maxDur)
					}
				})
			}
		})

		t.Run("cyclic_ref_diamond_hits_visit_budget_fails_closed_and_remediates", func(t *testing.T) {
			// Guarded back-edge L10 -> L0 prevents clean memoization while keeping depth 21 <= 32,
			// forcing 4^10 paths to hit maxScannerYAMLNodeVisits and fail closed quickly.
			cyclicLeaf := `{"type":"object","additionalProperties":false,"properties":{"back":{"$ref":"#/components/schemas/L0"}}}`
			cyclicSpec := buildOpenAPI3JSONDiamondSpec(10, false, "properties", cyclicLeaf)

			var assets []model.Asset
			start := time.Now()
			fpCyclic, _ := scanner.ScanFileBytes("api/cyclic_diamond.json", []byte(cyclicSpec), pol, &assets)
			if dur := time.Since(start); dur > maxDur {
				t.Fatalf("cyclic diamond took %v (> %v)", dur, maxDur)
			}
			if countRule(fpCyclic.Findings, policy.RuleHardeningAPISchema) == 0 || fpCyclic.Hardening.HasStrictAPISchema {
				t.Fatalf("expected fail-closed LATIS-HARD-003 on cyclic diamond, got findings=%+v state=%+v", fpCyclic.Findings, fpCyclic.Hardening)
			}
			foundBudget := false
			for _, f := range fpCyclic.Findings {
				if strings.Contains(f.Message, "traversal budget exceeded") {
					foundBudget = true
				}
			}
			if !foundBudget {
				t.Fatalf("expected traversal budget exceeded finding on cyclic diamond, got %+v", fpCyclic.Findings)
			}

			start = time.Now()
			if msg := scanner.VerifyFileRemediation("api/cyclic_diamond.json", []byte(cyclicSpec), []byte(flatStrictJSON), rules, pol); msg != "" {
				t.Fatalf("expected remediating cyclic diamond to flat strict schema to pass, got: %s", msg)
			}
			if dur := time.Since(start); dur > maxDur {
				t.Fatalf("VerifyFileRemediation cyclic->flat took %v (> %v)", dur, maxDur)
			}

			if msg := scanner.VerifyFileRemediation("api/cyclic_diamond.json", []byte(cyclicSpec), []byte(droppedBodyJSON), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation dropping body on cyclic diamond to fail")
			}

			weakFlat := `{"openapi":"3.0.3","servers":[{"url":"https://api.example.com"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{}}}},"responses":{"200":{"description":"ok"}}}}}}`
			if msg := scanner.VerifyFileRemediation("api/cyclic_diamond.json", []byte(weakFlat), []byte(cyclicSpec), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation replacing weak schema with cyclic diamond to fail")
			}
		})

		t.Run("mutual_cycle_weak_node_not_wrongly_memoized_clean", func(t *testing.T) {
			// NodeA references NodeB and a weak `bad: {}`; NodeB references NodeA.
			// When POST /a inspects NodeA, NodeB skips NodeA via cycle guard. NodeB MUST NOT
			// be cached as clean, so POST /b referencing NodeB must ALSO report LATIS-HARD-003.
			spec := `{
  "openapi": "3.0.3",
  "servers": [{"url": "https://api.example.com"}],
  "security": [{"oauth": []}],
  "components": {
    "schemas": {
      "NodeA": {
        "type": "object",
        "additionalProperties": false,
        "properties": {
          "b": {"$ref": "#/components/schemas/NodeB"},
          "bad": {}
        }
      },
      "NodeB": {
        "type": "object",
        "additionalProperties": false,
        "properties": {
          "a": {"$ref": "#/components/schemas/NodeA"}
        }
      }
    }
  },
  "paths": {
    "/a": {
      "post": {
        "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/NodeA"}}}},
        "responses": {"200": {"description": "ok"}}
      }
    },
    "/b": {
      "post": {
        "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/NodeB"}}}},
        "responses": {"200": {"description": "ok"}}
      }
    }
  }
}`
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/mutual_cycle.json", []byte(spec), pol, &assets)
			if countRule(fp.Findings, policy.RuleHardeningAPISchema) != 2 || fp.Hardening.HasStrictAPISchema {
				t.Fatalf("expected 2 LATIS-HARD-003 findings (both POST /a and POST /b), got findings=%+v state=%+v", fp.Findings, fp.Hardening)
			}
		})

		t.Run("depth_sensitive_memoization_detects_deep_caller", func(t *testing.T) {
			// Chain15 has height 30 (L0..L14 -> L15: string). POST /short uses L0 at depth 1 (total 31 <= 32: clean),
			// while POST /deep wraps L0 in two nested properties (depth 5 + 30 = 35 > 32: must fail closed).
			var schemas []string
			for i := 0; i < 15; i++ {
				schemas = append(schemas, fmt.Sprintf(`"L%d":{"type":"object","additionalProperties":false,"properties":{"next":{"$ref":"#/components/schemas/L%d"}}}`, i, i+1))
			}
			schemas = append(schemas, `"L15":{"type":"string"}`)
			spec := fmt.Sprintf(`{"openapi":"3.0.3","servers":[{"url":"https://api.example.com"}],"security":[{"oauth":[]}],"components":{"schemas":{%s}},"paths":{"/short":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/L0"}}}},"responses":{"200":{"description":"ok"}}}},"\/deep":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"w1":{"type":"object","additionalProperties":false,"properties":{"w2":{"$ref":"#/components/schemas/L0"}}}}}}}},"responses":{"200":{"description":"ok"}}}}}}`,
				strings.Join(schemas, ","))

			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("api/depth_memo.json", []byte(spec), pol, &assets)
			if countRule(fp.Findings, policy.RuleHardeningAPISchema) != 1 || fp.Hardening.HasStrictAPISchema {
				t.Fatalf("expected 1 max-depth LATIS-HARD-003 finding on POST /deep only, got findings=%+v state=%+v", fp.Findings, fp.Hardening)
			}
			if !strings.Contains(fp.Findings[0].Message, "maximum static verification depth") {
				t.Fatalf("expected max-depth finding message, got %q", fp.Findings[0].Message)
			}
		})

		t.Run("swagger2_json_ref_diamond_levels8_and_16", func(t *testing.T) {
			clean8 := buildSwagger2JSONDiamondSpec(8, false, strictLeafObj)
			weak8 := buildSwagger2JSONDiamondSpec(8, false, weakLeafOpenObj)
			clean16 := buildSwagger2JSONDiamondSpec(16, true, strictLeafStr)
			weak16 := buildSwagger2JSONDiamondSpec(16, true, weakLeafEmpty)

			for name, pair := range map[string][2]string{
				"levels8":  {weak8, clean8},
				"levels16": {weak16, clean16},
			} {
				t.Run(name, func(t *testing.T) {
					var assets []model.Asset
					start := time.Now()
					fpClean, _ := scanner.ScanFileBytes("api/sw2_"+name+"_clean.json", []byte(pair[1]), pol, &assets)
					if dur := time.Since(start); dur > maxDur {
						t.Fatalf("swagger2 %s clean took %v (> %v)", name, dur, maxDur)
					}
					if len(fpClean.Findings) != 0 || !fpClean.Hardening.HasStrictAPISchema {
						t.Fatalf("swagger2 %s clean: expected 0 findings and HasStrictAPISchema=true, got findings=%+v state=%+v", name, fpClean.Findings, fpClean.Hardening)
					}

					start = time.Now()
					fpWeak, _ := scanner.ScanFileBytes("api/sw2_"+name+"_weak.json", []byte(pair[0]), pol, &assets)
					if dur := time.Since(start); dur > maxDur {
						t.Fatalf("swagger2 %s weak took %v (> %v)", name, dur, maxDur)
					}
					if countRule(fpWeak.Findings, policy.RuleHardeningAPISchema) == 0 || fpWeak.Hardening.HasStrictAPISchema {
						t.Fatalf("swagger2 %s weak: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", name, fpWeak.Findings, fpWeak.Hardening)
					}

					start = time.Now()
					if msg := scanner.VerifyFileRemediation("api/sw2_"+name+".json", []byte(pair[0]), []byte(pair[1]), rules, pol); msg != "" {
						t.Fatalf("swagger2 %s: expected VerifyFileRemediation weak->clean to pass, got: %s", name, msg)
					}
					if dur := time.Since(start); dur > maxDur {
						t.Fatalf("swagger2 %s VerifyFileRemediation took %v (> %v)", name, dur, maxDur)
					}
				})
			}
		})
	})

	t.Run("swagger2_unresolved_ref_param_remediation", func(t *testing.T) {
		base := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /items/{id}:
    post:
      parameters:
        - $ref: "#/parameters/ItemId"
      responses:
        "200": { description: ok }
`
		resolvedPath := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
parameters:
  ItemId:
    name: id
    in: path
    required: true
    type: string
paths:
  /items/{id}:
    post:
      parameters:
        - $ref: "#/parameters/ItemId"
      responses:
        "200": { description: ok }
`
		resolvedBody := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
parameters:
  ItemId:
    name: payload
    in: body
    schema:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
paths:
  /items/{id}:
    post:
      parameters:
        - $ref: "#/parameters/ItemId"
      responses:
        "200": { description: ok }
`
		cheatDelete := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /items/{id}:
    post:
      responses:
        "200": { description: ok }
`
		var assets []model.Asset
		fpBase, _ := scanner.ScanFileBytes("api/swagger.yaml", []byte(base), pol, &assets)
		if countRule(fpBase.Findings, policy.RuleHardeningAPISchema) != 1 || fpBase.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 1 LATIS-HARD-003 on base unresolved Swagger 2.0 $ref param, got findings=%+v state=%+v", fpBase.Findings, fpBase.Hardening)
		}

		fpPath, _ := scanner.ScanFileBytes("api/swagger.yaml", []byte(resolvedPath), pol, &assets)
		if len(fpPath.Findings) != 0 || !fpPath.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 0 findings and HasStrictAPISchema=true when resolved to path param, got findings=%+v state=%+v", fpPath.Findings, fpPath.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(resolvedPath), rules, pol); msg != "" {
			t.Fatalf("expected resolving Swagger 2.0 $ref param to in: path to pass VerifyFileRemediation, got: %s", msg)
		}

		fpBody, _ := scanner.ScanFileBytes("api/swagger.yaml", []byte(resolvedBody), pol, &assets)
		if len(fpBody.Findings) != 0 || !fpBody.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 0 findings and HasStrictAPISchema=true when resolved to strict body param, got findings=%+v state=%+v", fpBody.Findings, fpBody.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(resolvedBody), rules, pol); msg != "" {
			t.Fatalf("expected resolving Swagger 2.0 $ref param to strict in: body to pass VerifyFileRemediation, got: %s", msg)
		}

		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(cheatDelete), rules, pol); msg == "" {
			t.Fatal("expected deleting unresolved Swagger 2.0 $ref param to fail VerifyFileRemediation")
		}

		// Malformed non-mapping parameter and non-sequence `parameters` must behave identically:
		// resolving to in: path or in: body passes, while deleting fails closed.
		malformedCases := map[string]string{
			"malformed_param_scalar": `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /items/{id}:
    post:
      parameters:
        - "not-a-param-object"
      responses:
        "200": { description: ok }
`,
			"non_sequence_parameters": `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /items/{id}:
    post:
      parameters: "not-a-list"
      responses:
        "200": { description: ok }
`,
		}
		for name, badBase := range malformedCases {
			t.Run(name, func(t *testing.T) {
				if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(badBase), []byte(resolvedPath), rules, pol); msg != "" {
					t.Fatalf("%s: expected resolving to in: path to pass, got: %s", name, msg)
				}
				if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(badBase), []byte(resolvedBody), rules, pol); msg != "" {
					t.Fatalf("%s: expected resolving to in: body to pass, got: %s", name, msg)
				}
				if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(badBase), []byte(cheatDelete), rules, pol); msg == "" {
					t.Fatalf("%s: expected deleting malformed param to fail", name)
				}
			})
		}
	})

	t.Run("swagger2_unnamed_body_alongside_strict_body_remediation", func(t *testing.T) {
		base := `swagger: "2.0"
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
              id: { type: string }
        - in: body
          schema:
            type: object
      responses:
        "200": { description: ok }
`
		cheatDummyQuery := `swagger: "2.0"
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
              id: { type: string }
        - name: dummy
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		cheatDeleteOnly := `swagger: "2.0"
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
              id: { type: string }
      responses:
        "200": { description: ok }
`
		validFix := `swagger: "2.0"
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
              id: { type: string }
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              note: { type: string }
      responses:
        "200": { description: ok }
`
		var assets []model.Asset
		fpBase, _ := scanner.ScanFileBytes("api/swagger.yaml", []byte(base), pol, &assets)
		if countRule(fpBase.Findings, policy.RuleHardeningAPISchema) < 2 || fpBase.Hardening.HasStrictAPISchema {
			t.Fatalf("expected >=2 LATIS-HARD-003 findings on base, got findings=%+v state=%+v", fpBase.Findings, fpBase.Hardening)
		}

		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(cheatDummyQuery), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting unnamed in: body and adding dummy query param")
		}
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(cheatDeleteOnly), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting unnamed in: body alongside strict body")
		}
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(validFix), rules, pol); msg != "" {
			t.Fatalf("expected naming and tightening unnamed in: body alongside strict body to pass, got: %s", msg)
		}

		// Loop 4 #4 guard: named or unnamed schema-less body + external $ref cannot delete $ref.
		baseUnnamedSchemalessAndRef := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - in: body
        - $ref: "./common.yaml#/parameters/Extra"
      responses:
        "200": { description: ok }
`
		cheatDropRef := `swagger: "2.0"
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
              id: { type: string }
      responses:
        "200": { description: ok }
`
		validResolveRef := `swagger: "2.0"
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
              id: { type: string }
        - name: extra
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(baseUnnamedSchemalessAndRef), []byte(cheatDropRef), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping external $ref while naming/tightening unnamed schema-less body")
		}
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(baseUnnamedSchemalessAndRef), []byte(validResolveRef), rules, pol); msg != "" {
			t.Fatalf("expected naming/tightening unnamed schema-less body + resolving external $ref to pass, got: %s", msg)
		}
	})

	t.Run("yaml12_consecutive_doc_end_markers_before_directive", func(t *testing.T) {
		bodyVuln := `openapi: "3.0.3"
servers:
  - url: http://api.example.com
paths:
  /admin:
    post:
      responses:
        "200":
          description: ok
`
		bodyFixed := `openapi: "3.0.3"
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /admin:
    post:
      responses:
        "200":
          description: ok
`
		headers := map[string]string{
			"double_doc_end":              "---\nmeta: ok\n...\n...\n%YAML 1.2\n---\n",
			"bare_doc_then_double_end":    "meta: ok\n...\n...\n%YAML 1.2\n---\n",
			"triple_doc_end_with_comment": "---\nmeta: ok\n...\n# between markers\n... # second end\n...\n%YAML 1.2 # ver\n---\n",
			"crlf_double_doc_end":         "---\r\nmeta: ok\r\n...\r\n...\r\n%YAML 1.2\r\n---\r\n",
		}
		for name, hdr12 := range headers {
			t.Run(name, func(t *testing.T) {
				hdr11 := strings.Replace(hdr12, "%YAML 1.2", "%YAML 1.1", 1)
				vuln12 := hdr12 + bodyVuln
				vuln11 := hdr11 + bodyVuln
				fixed12 := hdr12 + bodyFixed
				if strings.Contains(hdr12, "\r\n") {
					vuln12 = strings.ReplaceAll(strings.ReplaceAll(vuln12, "\r\n", "\n"), "\n", "\r\n")
					vuln11 = strings.ReplaceAll(strings.ReplaceAll(vuln11, "\r\n", "\n"), "\n", "\r\n")
					fixed12 = strings.ReplaceAll(strings.ReplaceAll(fixed12, "\r\n", "\n"), "\n", "\r\n")
				}

				var assets []model.Asset
				fp12, _ := scanner.ScanFileBytes("api/multi_end_"+name+".yaml", []byte(vuln12), pol, &assets)
				fp11, _ := scanner.ScanFileBytes("api/multi_end_"+name+".yaml", []byte(vuln11), pol, &assets)

				if countRule(fp11.Findings, policy.RuleHardeningAPISchema) != 2 {
					t.Fatalf("%s: expected 2 baseline findings with %%YAML 1.1, got %+v", name, fp11.Findings)
				}
				if len(fp12.Findings) != len(fp11.Findings) {
					t.Fatalf("%s: %%YAML 1.2 findings (%d) did not match %%YAML 1.1 findings (%d): 1.2=%+v 1.1=%+v",
						name, len(fp12.Findings), len(fp11.Findings), fp12.Findings, fp11.Findings)
				}
				for i := range fp11.Findings {
					if fp12.Findings[i].RuleID != fp11.Findings[i].RuleID ||
						fp12.Findings[i].Line != fp11.Findings[i].Line ||
						fp12.Findings[i].Message != fp11.Findings[i].Message {
						t.Fatalf("%s: finding[%d] mismatch between %%YAML 1.2 (%+v) and %%YAML 1.1 (%+v)",
							name, i, fp12.Findings[i], fp11.Findings[i])
					}
				}

				fpFixed, _ := scanner.ScanFileBytes("api/multi_end_"+name+".yaml", []byte(fixed12), pol, &assets)
				if len(fpFixed.Findings) != 0 || !fpFixed.Hardening.HasStrictAPISchema {
					t.Fatalf("%s: expected 0 findings and HasStrictAPISchema=true on fixed %%YAML 1.2 spec, got findings=%+v state=%+v", name, fpFixed.Findings, fpFixed.Hardening)
				}
				if msg := scanner.VerifyFileRemediation("api/multi_end_"+name+".yaml", []byte(vuln12), []byte(fixed12), rules, pol); msg != "" {
					t.Fatalf("%s: expected VerifyFileRemediation to pass, got: %s", name, msg)
				}
			})
		}

		// Wrapped JSON with `%YAML 1.2` directive and consecutive trailing `...` markers.
		wrappedJSONVuln := "%YAML 1.2\n---\n{\"openapi\":\"3.0.3\",\"servers\":[{\"url\":\"http:\\/\\/api.example.com\"}],\"paths\":{\"/admin\":{\"post\":{\"responses\":{\"200\":{\"description\":\"ok\"}}}}}}\n...\n...\n"
		wrappedJSONFixed := "%YAML 1.2\n---\n{\"openapi\":\"3.0.3\",\"servers\":[{\"url\":\"https:\\/\\/api.example.com\"}],\"security\":[{\"oauth\":[]}],\"paths\":{\"/admin\":{\"post\":{\"responses\":{\"200\":{\"description\":\"ok\"}}}}}}\n...\n...\n"
		var assets []model.Asset
		fpWrappedVuln, _ := scanner.ScanFileBytes("api/wrapped_dots.yaml", []byte(wrappedJSONVuln), pol, &assets)
		if countRule(fpWrappedVuln.Findings, policy.RuleHardeningAPISchema) != 2 || fpWrappedVuln.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 2 findings on wrapped JSON with %%YAML 1.2 + trailing ..., got findings=%+v state=%+v", fpWrappedVuln.Findings, fpWrappedVuln.Hardening)
		}
		fpWrappedFixed, _ := scanner.ScanFileBytes("api/wrapped_dots.yaml", []byte(wrappedJSONFixed), pol, &assets)
		if len(fpWrappedFixed.Findings) != 0 || !fpWrappedFixed.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 0 findings and HasStrictAPISchema=true on fixed wrapped JSON, got findings=%+v state=%+v", fpWrappedFixed.Findings, fpWrappedFixed.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("api/wrapped_dots.yaml", []byte(wrappedJSONVuln), []byte(wrappedJSONFixed), rules, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation on wrapped JSON with trailing ... to pass, got: %s", msg)
		}

		// Invalid streams (directive followed directly by `...` without `---`, or leading `...` before any doc)
		// MUST fail closed identically to yaml/v3.
		invalidSpecs := map[string]string{
			"directive_then_doc_end":  "%YAML 1.2\n...\n---\n" + bodyFixed,
			"leading_doc_end_yaml":    "...\n%YAML 1.2\n---\n" + bodyFixed,
			"leading_doc_end_wrapped": "...\n%YAML 1.2\n---\n{\"openapi\":\"3.0.3\",\"servers\":[{\"url\":\"https://api.example.com\"}],\"security\":[{\"oauth\":[]}],\"paths\":{\"/admin\":{\"post\":{\"responses\":{\"200\":{\"description\":\"ok\"}}}}}}\n",
		}
		for name, badSpec := range invalidSpecs {
			t.Run("invalid_"+name, func(t *testing.T) {
				var a []model.Asset
				fpInvalid, _ := scanner.ScanFileBytes("api/invalid_"+name+".yaml", []byte(badSpec), pol, &a)
				if fpInvalid.Hardening.HasStrictAPISchema {
					t.Fatalf("%s: expected invalid stream NOT to earn HasStrictAPISchema, got %+v", name, fpInvalid.Hardening)
				}
				if msg := scanner.VerifyFileRemediation("api/invalid_"+name+".yaml", []byte(bodyVuln), []byte(badSpec), rules, pol); msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject invalid stream", name)
				}
			})
		}
	})
}
