package scanner_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func evalDiffGateAPILoop7(t *testing.T, relPath, baseContent, headContent string, pol policy.Policy) *model.DiffResult {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	writeFile := func(content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@latis.sh")
	writeFile(baseContent)
	runGit("add", "-A")
	runGit("commit", "-m", "base")
	runGit("checkout", "-b", "pr")
	writeFile(headContent)
	runGit("add", "-A")
	runGit("commit", "-m", "head")

	res, err := diffgate.EvaluateRange(t.Context(), dir, "main..HEAD", pol)
	if err != nil {
		t.Fatalf("diffgate.EvaluateRange failed: %v", err)
	}
	if err := res.ValidateInvariants(); err != nil {
		t.Fatalf("DiffResult.ValidateInvariants failed: %v", err)
	}
	return res
}

func TestHardeningAPILoop7(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	t.Run("yaml12_apostrophes_block_scalars_and_wrapped_json", func(t *testing.T) {
		yaml12Cases := map[string]struct {
			vuln  string
			fixed string
		}{
			"plain_scalar_apostrophe": {
				vuln: `openapi: 3.0.3
info:
  title: User's API
  version: "1.0"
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
info:
  title: User's API
  version: "1.0"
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
			"block_scalar_literal_apostrophe": {
				vuln: `openapi: 3.0.3
info:
  title: Orders API
  description: |
    Don't break
    And "don't desync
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
info:
  title: Orders API
  description: |
    Don't break
    And "don't desync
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
			"block_scalar_folded_chomped_and_explicit_indent_in_sequence_item": {
				vuln: `openapi: 3.0.3
info:
  title: Don't say 'hi or "hello
  summary: >- # keep comment
    Won't fail
servers:
  - description: |2-
        Don't break inside sequence mapping
    url: "http:\/\/api.example.com\/v1"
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
info:
  title: Don't say 'hi or "hello
  summary: >- # keep comment
    Won't fail
servers:
  - description: |2-
        Don't break inside sequence mapping
    url: "https:\/\/api.example.com\/v1"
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

		for name, tc := range yaml12Cases {
			t.Run(name, func(t *testing.T) {
				var assets []model.Asset
				rel := "api/" + name + ".yaml"

				fpVuln, _ := scanner.ScanFileBytes(rel, []byte(tc.vuln), pol, &assets)
				if countRule(fpVuln.Findings, policy.RuleHardeningAPISchema) < 2 || fpVuln.Hardening.HasStrictAPISchema {
					t.Fatalf("expected >=2 LATIS-HARD-003 findings on vuln YAML 1.2 spec, got findings=%+v state=%+v", fpVuln.Findings, fpVuln.Hardening)
				}

				fpFixed, _ := scanner.ScanFileBytes(rel, []byte(tc.fixed), pol, &assets)
				if len(fpFixed.Findings) != 0 || !fpFixed.Hardening.HasStrictAPISchema {
					t.Fatalf("expected 0 findings and HasStrictAPISchema=true on fixed YAML 1.2 spec, got findings=%+v state=%+v", fpFixed.Findings, fpFixed.Hardening)
				}

				if msg := scanner.VerifyFileRemediation(rel, []byte(tc.vuln), []byte(tc.fixed), rules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to pass (no syntax deadlock), got: %s", msg)
				}

				dgRes := evalDiffGateAPILoop7(t, rel, tc.fixed, tc.vuln, pol)
				if dgRes.GateStatus != model.GateFail || len(dgRes.Regressions) == 0 {
					t.Fatalf("expected diffgate FAIL with regressions when weakening YAML 1.2 spec, got status=%s regs=%+v", dgRes.GateStatus, dgRes.Regressions)
				}
			})
		}

		// Wrapped JSON with a >1024-byte key (forces libyaml failure -> stripLeadingYAMLCommentsAndDocMarker -> encoding/json).
		longKey := "x-" + strings.Repeat("k", 1100)
		vulnJSON := fmt.Sprintf(`{"openapi":"3.0.3",%q:"meta","info":{"title":"Pay #1"},"servers":[{"url":"http:\/\/api.example.com\/v1"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{}}}},"responses":{"200":{"description":"ok"}}}}}}`, longKey)
		fixedJSON := fmt.Sprintf(`{"openapi":"3.0.3",%q:"meta","info":{"title":"Pay #1"},"servers":[{"url":"https:\/\/api.example.com\/v1"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}}}},"responses":{"200":{"description":"ok"}}}}}}`, longKey)

		wrappedJSONCases := map[string]struct {
			prefix string
			suffix string
		}{
			"yaml_directive_and_doc_start": {
				prefix: "%YAML 1.2\n---\n",
				suffix: "\n",
			},
			"yaml_and_tag_directives_with_commented_doc_start": {
				prefix: "%YAML 1.2\n%TAG !e! tag:example.com,2000:app/\n--- # OpenAPI spec\n",
				suffix: "\n... # end\n",
			},
			"doc_start_with_trailing_comment": {
				prefix: "--- # OpenAPI spec\n",
				suffix: "\n",
			},
			"doc_start_tab_inline_json": {
				prefix: "---\t",
				suffix: "\n",
			},
			"inline_doc_start_with_doc_end": {
				prefix: "--- ",
				suffix: "\n...\n",
			},
			"trailing_inline_comment_outside_json_string": {
				prefix: "",
				suffix: " # end\n",
			},
			"inline_doc_start_with_inline_comment_and_doc_end": {
				prefix: "--- ",
				suffix: " # end\n...\n",
			},
		}

		for name, w := range wrappedJSONCases {
			t.Run("wrapped_json_"+name, func(t *testing.T) {
				var assets []model.Asset
				rel := "api/wrapped_" + name + ".yaml"
				vulnSpec := w.prefix + vulnJSON + w.suffix
				fixedSpec := w.prefix + fixedJSON + w.suffix

				fpVuln, _ := scanner.ScanFileBytes(rel, []byte(vulnSpec), pol, &assets)
				if countRule(fpVuln.Findings, policy.RuleHardeningAPISchema) < 2 || fpVuln.Hardening.HasStrictAPISchema {
					t.Fatalf("expected >=2 LATIS-HARD-003 findings for wrapped JSON (%s), got findings=%+v state=%+v", name, fpVuln.Findings, fpVuln.Hardening)
				}

				fpFixed, _ := scanner.ScanFileBytes(rel, []byte(fixedSpec), pol, &assets)
				if len(fpFixed.Findings) != 0 || !fpFixed.Hardening.HasStrictAPISchema {
					t.Fatalf("expected 0 findings and HasStrictAPISchema=true for fixed wrapped JSON (%s), got findings=%+v state=%+v", name, fpFixed.Findings, fpFixed.Hardening)
				}

				if msg := scanner.VerifyFileRemediation(rel, []byte(vulnSpec), []byte(fixedSpec), rules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to pass for wrapped JSON (%s), got: %s", name, msg)
				}

				dgRes := evalDiffGateAPILoop7(t, rel, fixedSpec, vulnSpec, pol)
				if dgRes.GateStatus != model.GateFail || len(dgRes.Regressions) == 0 {
					t.Fatalf("expected diffgate FAIL for wrapped JSON regression (%s), got status=%s regs=%+v", name, dgRes.GateStatus, dgRes.Regressions)
				}
			})
		}

		// CloudFormation YAML with block scalar apostrophe + YAML 1.2 `\/` escape must still scan cleanly.
		cfnVuln := `AWSTemplateFormatVersion: "2010-09-09"
Description: |
  Don't break CFN scanning
Resources:
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
      Tags:
        - Key: Homepage
          Value: "https:\/\/example.com\/app"
`
		var cfnAssets []model.Asset
		fpCFN, _ := scanner.ScanFileBytes("cfn/alb.yaml", []byte(cfnVuln), pol, &cfnAssets)
		if countRule(fpCFN.Findings, policy.RuleHardeningWAF) == 0 {
			t.Fatalf("expected LATIS-HARD-001 finding on CFN YAML with block scalar apostrophe and \\/, got %+v", fpCFN.Findings)
		}
	})

	t.Run("openapi31_dependentSchemas_if_then_else_and_dynamicRef", func(t *testing.T) {
		weakSpecs := map[string]string{
			"direct_dependentSchemas_additionalProperties_true": `openapi: 3.1.0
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
              dependentSchemas:
                id:
                  additionalProperties: true
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"direct_dependentSchemas_empty_property": `openapi: 3.1.0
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
              dependentSchemas:
                id:
                  properties:
                    payload: {}
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"direct_dependentSchemas_non_mapping": `openapi: 3.1.0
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
              dependentSchemas: []
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"direct_if_then_additionalProperties_true": `openapi: 3.1.0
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
              if:
                required: [id]
              then:
                additionalProperties: true
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"direct_if_then_unevaluatedProperties_true": `openapi: 3.1.0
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
              if:
                required: [id]
              then:
                unevaluatedProperties: true
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"direct_if_false_else_unconstrained_patternProperties": `openapi: 3.1.0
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
              if: false
              else:
                patternProperties:
                  ".*": {}
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"direct_if_unconstrained_property": `openapi: 3.1.0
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
              if:
                properties:
                  evil: {}
              then:
                properties:
                  extra: { type: string }
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"direct_dynamicRef": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $dynamicRef: "#meta"
      responses:
        "200": { description: ok }
`,
			"allof_dependentSchemas_additionalProperties_true": `openapi: 3.1.0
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
                - dependentSchemas:
                    id:
                      additionalProperties: true
      responses:
        "200": { description: ok }
`,
			"allof_if_then_additionalProperties_true": `openapi: 3.1.0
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
                - if:
                    required: [id]
                  then:
                    additionalProperties: true
      responses:
        "200": { description: ok }
`,
			"allof_dynamicRef": `openapi: 3.1.0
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
                - $dynamicRef: "#meta"
      responses:
        "200": { description: ok }
`,
			"ref_sibling_dependentSchemas_additionalProperties_true": `openapi: 3.1.0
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
              dependentSchemas:
                id:
                  additionalProperties: true
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"ref_sibling_if_else_unconstrained_patternProperties": `openapi: 3.1.0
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
              if: false
              else:
                patternProperties:
                  ".*": {}
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"ref_sibling_dynamicRef": `openapi: 3.1.0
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
              $dynamicRef: "#meta"
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range weakSpecs {
			t.Run("weak_"+name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
					t.Fatalf("expected LATIS-HARD-003 finding for %s, got none", name)
				}
				if fp.Hardening.HasStrictAPISchema {
					t.Fatalf("expected HasStrictAPISchema=false for %s, got %+v", name, fp.Hardening)
				}
				if slices.Contains(fp.Hardening.APISchemaControls, "openapi-body:post:/orders") {
					t.Fatalf("must not credit openapi-body:post:/orders for %s, got %v", name, fp.Hardening.APISchemaControls)
				}
			})
		}

		validSpecs := map[string]string{
			"valid_if_then_const_and_additionalProperties_false": `openapi: 3.1.0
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
                kind: { type: string }
              if:
                properties:
                  kind: { const: "a" }
                required: [kind]
              then:
                properties:
                  extra: { type: string }
                additionalProperties: false
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"valid_if_then_else_strict_properties_under_unevaluatedProperties_false": `openapi: 3.1.0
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
                kind: { type: string }
              if:
                properties:
                  kind: { const: "a" }
                required: [kind]
              then:
                properties:
                  extra: { type: string }
              else:
                properties:
                  other: { type: integer }
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"valid_dependentSchemas_strict_properties_under_unevaluatedProperties_false": `openapi: 3.1.0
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
                credit_card: { type: string }
              dependentSchemas:
                credit_card:
                  properties:
                    billing_address: { type: string }
                  required: [billing_address]
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range validSpecs {
			t.Run("valid_"+name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
					t.Fatalf("expected 0 findings and HasStrictAPISchema=true for %s, got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("invalid_enum_untyped_closed_props_and_oas30_swagger2_unsupported_keywords", func(t *testing.T) {
		weakSpecs := map[string]string{
			"enum_null": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              enum: null
      responses:
        "200": { description: ok }
`,
			"enum_empty_list": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              enum: []
      responses:
        "200": { description: ok }
`,
			"enum_string": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              enum: "str"
      responses:
        "200": { description: ok }
`,
			"allof_enum_null": `openapi: 3.1.0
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
                - enum: null
      responses:
        "200": { description: ok }
`,
			"allof_enum_empty": `openapi: 3.1.0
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
                - enum: []
      responses:
        "200": { description: ok }
`,
			"allof_enum_string": `openapi: 3.1.0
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
                - enum: "str"
      responses:
        "200": { description: ok }
`,
			"untyped_additionalProperties_false": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              additionalProperties: false
      responses:
        "200": { description: ok }
`,
			"untyped_unevaluatedProperties_false_oas31": `openapi: 3.1.0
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
      responses:
        "200": { description: ok }
`,
			"untyped_additionalProperties_false_with_empty_items": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              additionalProperties: false
              items: {}
      responses:
        "200": { description: ok }
`,
			"untyped_additionalProperties_false_with_empty_prefixItems": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              additionalProperties: false
              prefixItems:
                - {}
      responses:
        "200": { description: ok }
`,
			"untyped_properties_and_additionalProperties_false": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              properties:
                id: { type: string }
              additionalProperties: false
      responses:
        "200": { description: ok }
`,
			"allof_untyped_additionalProperties_false": `openapi: 3.1.0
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
                - additionalProperties: false
      responses:
        "200": { description: ok }
`,
			"oas30_const_unsupported": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              const: "ignored"
      responses:
        "200": { description: ok }
`,
			"oas30_allof_const_unsupported": `openapi: 3.0.3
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
                - const: "ignored"
      responses:
        "200": { description: ok }
`,
			"oas30_unevaluatedProperties_false_unsupported": `openapi: 3.0.3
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
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"oas30_allof_unevaluatedProperties_false_unsupported": `openapi: 3.0.3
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
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"swagger2_const_unsupported": `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: body
          in: body
          schema:
            const: "ignored"
      responses:
        "200": { description: ok }
`,
			"swagger2_unevaluatedProperties_false_unsupported": `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: body
          in: body
          schema:
            type: object
            properties:
              id: { type: string }
            unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range weakSpecs {
			t.Run("weak_"+name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 {
					t.Fatalf("expected LATIS-HARD-003 finding for %s, got none", name)
				}
				if fp.Hardening.HasStrictAPISchema {
					t.Fatalf("expected HasStrictAPISchema=false for %s, got %+v", name, fp.Hardening)
				}
			})
		}

		validSpecs := map[string]string{
			"oas31_const_supported": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              const: "v1"
      responses:
        "200": { description: ok }
`,
			"oas31_allof_const_supported": `openapi: 3.1.0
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
                - const: "v1"
      responses:
        "200": { description: ok }
`,
			"oas31_unevaluatedProperties_false_supported": `openapi: 3.1.0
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
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"oas32_const_and_unevaluatedProperties_supported": `openapi: 3.2.0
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
                kind: { const: "order" }
              unevaluatedProperties: false
      responses:
        "200": { description: ok }
`,
			"oas30_nonempty_enum_supported": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              enum: ["open", "closed"]
      responses:
        "200": { description: ok }
`,
			"oas30_allof_nonempty_enum_supported": `openapi: 3.0.3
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
                - enum: ["open", "closed"]
      responses:
        "200": { description: ok }
`,
		}

		for name, spec := range validSpecs {
			t.Run("valid_"+name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
					t.Fatalf("expected 0 findings and HasStrictAPISchema=true for %s, got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("unresolved_ref_and_unnamed_parameters_cannot_be_deleted_during_remediation", func(t *testing.T) {
		ordersNoParams := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		ordersStrictParam := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          schema:
            type: string
      responses:
        "200": { description: ok }
`

		unresolvedParamBases := map[string]string{
			"op_external_ref_param": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - $ref: "./common.yaml#/components/parameters/Filter"
      responses:
        "200": { description: ok }
`,
			"path_external_ref_param": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    parameters:
      - $ref: "./common.yaml#/components/parameters/Filter"
    get:
      responses:
        "200": { description: ok }
`,
			"unnamed_query_param": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - in: query
          schema: {}
      responses:
        "200": { description: ok }
`,
			"missing_in_param": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          schema: {}
      responses:
        "200": { description: ok }
`,
			"malformed_non_sequence_parameters": `openapi: 3.0.3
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

		for name, baseSpec := range unresolvedParamBases {
			t.Run(name, func(t *testing.T) {
				var assets []model.Asset
				fpBase, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(baseSpec), pol, &assets)
				if countRule(fpBase.Findings, policy.RuleHardeningAPISchema) == 0 || fpBase.Hardening.HasStrictAPISchema {
					t.Fatalf("expected weak finding on base %s, got findings=%+v state=%+v", name, fpBase.Findings, fpBase.Hardening)
				}

				if msg := scanner.VerifyFileRemediation("api/"+name+".yaml", []byte(baseSpec), []byte(ordersNoParams), rules, pol); msg == "" {
					t.Fatalf("expected VerifyFileRemediation to reject deleting %s from GET /orders", name)
				}

				if msg := scanner.VerifyFileRemediation("api/"+name+".yaml", []byte(baseSpec), []byte(ordersStrictParam), rules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to accept resolving and constraining %s on GET /orders, got: %s", name, msg)
				}
			})
		}
	})
}
