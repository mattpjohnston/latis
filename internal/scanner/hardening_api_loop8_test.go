package scanner_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func evalDiffGateAPILoop8(t *testing.T, relPath, baseContent, headContent string, pol policy.Policy) *model.DiffResult {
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

func TestHardeningAPILoop8(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	t.Run("yaml12_multiline_plain_scalar_continuations", func(t *testing.T) {
		mkPair := func(infoBlock, serversVuln, serversFixed string) (string, string) {
			vuln := fmt.Sprintf(`openapi: 3.0.3
info:
%s
servers:
%s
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
`, infoBlock, serversVuln)
			fixed := fmt.Sprintf(`openapi: 3.0.3
info:
%s
servers:
%s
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
`, infoBlock, serversFixed)
			return vuln, fixed
		}

		defaultVulnSrv := `  - url: "http:\/\/api.example.com\/v1"`
		defaultFixedSrv := `  - url: "https:\/\/api.example.com\/v1"`

		cases := map[string][2]string{}
		v, f := mkPair("  title: Orders API\n  description: Supports legacy\n    '90s clients", defaultVulnSrv, defaultFixedSrv)
		cases["continuation_starts_with_single_quote"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  description: See section\n    \"Overview", defaultVulnSrv, defaultFixedSrv)
		cases["continuation_starts_with_double_quote"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  description: Example pipe\n    |\n    still plain scalar", defaultVulnSrv, defaultFixedSrv)
		cases["continuation_starts_with_pipe"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  description: Supports legacy\n\n    '90s clients\n    \"Overview\n    |\n    still plain scalar", defaultVulnSrv, defaultFixedSrv)
		cases["continuation_with_blank_line_quotes_and_pipe"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  description:\n    Supports legacy\n    '90s clients\n    \"Overview\n    |\n    still plain scalar", defaultVulnSrv, defaultFixedSrv)
		cases["next_line_plain_scalar_continuation"] = [2]string{v, f}

		v, f = mkPair(
			"  title: Orders API",
			"  - description: Supports legacy\n      '90s clients\n    url: \"http:\\/\\/api.example.com\\/v1\"",
			"  - description: Supports legacy\n      '90s clients\n    url: \"https:\\/\\/api.example.com\\/v1\"",
		)
		cases["sequence_mapping_plain_continuation"] = [2]string{v, f}

		v, f = mkPair(
			"  title: Orders API",
			"  - { description: Supports legacy\n      '90s clients, url: \"http:\\/\\/api.example.com\\/v1\" }",
			"  - { description: Supports legacy\n      '90s clients, url: \"https:\\/\\/api.example.com\\/v1\" }",
		)
		cases["flow_mapping_plain_continuation"] = [2]string{v, f}

		for name, pair := range cases {
			t.Run(name, func(t *testing.T) {
				var assets []model.Asset
				rel := "api/" + name + ".yaml"
				vulnSpec, fixedSpec := pair[0], pair[1]

				fpVuln, _ := scanner.ScanFileBytes(rel, []byte(vulnSpec), pol, &assets)
				if countRule(fpVuln.Findings, policy.RuleHardeningAPISchema) < 2 || fpVuln.Hardening.HasStrictAPISchema {
					t.Fatalf("expected >=2 LATIS-HARD-003 findings on vuln YAML 1.2 spec (%s), got findings=%+v state=%+v", name, fpVuln.Findings, fpVuln.Hardening)
				}

				fpFixed, _ := scanner.ScanFileBytes(rel, []byte(fixedSpec), pol, &assets)
				if len(fpFixed.Findings) != 0 || !fpFixed.Hardening.HasStrictAPISchema {
					t.Fatalf("expected 0 findings and HasStrictAPISchema=true on fixed YAML 1.2 spec (%s), got findings=%+v state=%+v", name, fpFixed.Findings, fpFixed.Hardening)
				}

				if msg := scanner.VerifyFileRemediation(rel, []byte(vulnSpec), []byte(fixedSpec), rules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to pass for %s, got: %s", name, msg)
				}

				dg := evalDiffGateAPILoop8(t, rel, fixedSpec, vulnSpec, pol)
				if dg.GateStatus != model.GateFail || len(dg.Regressions) == 0 {
					t.Fatalf("expected diffgate FAIL with regressions for %s, got status=%s regs=%+v", name, dg.GateStatus, dg.Regressions)
				}
			})
		}

		// Column-0 `---` document marker must exit plain-scalar state cleanly for the next document.
		multiDocVuln := `note: Supports legacy
  '90s clients
---
openapi: 3.0.3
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
`
		var assets []model.Asset
		fpMulti, _ := scanner.ScanFileBytes("api/multidoc_plain.yaml", []byte(multiDocVuln), pol, &assets)
		if countRule(fpMulti.Findings, policy.RuleHardeningAPISchema) < 2 || fpMulti.Hardening.HasStrictAPISchema {
			t.Fatalf("expected >=2 LATIS-HARD-003 findings after col-0 doc marker following multi-line plain scalar, got findings=%+v state=%+v", fpMulti.Findings, fpMulti.Hardening)
		}
	})

	t.Run("oas30_and_swagger2_ref_sibling_keywords_not_credited", func(t *testing.T) {
		strictOA30 := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    StrictPayload:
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
              $ref: "#/components/schemas/StrictPayload"
      responses:
        "200": { description: ok }
`
		strictSw2 := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
definitions:
  StrictPayload:
    type: object
    additionalProperties: false
    properties:
      id: { type: string }
paths:
  /orders:
    post:
      parameters:
        - name: body
          in: body
          schema:
            $ref: "#/definitions/StrictPayload"
      responses:
        "200": { description: ok }
`

		weakCases := map[string]struct {
			base string
			spec string
		}{
			"oas30_direct_ref_additionalProperties_false": {
				base: strictOA30,
				spec: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    OpenPayload:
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
              $ref: "#/components/schemas/OpenPayload"
              additionalProperties: false
      responses:
        "200": { description: ok }
`,
			},
			"oas30_allof_ref_additionalProperties_false": {
				base: strictOA30,
				spec: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    OpenPayload:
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
              allOf:
                - $ref: "#/components/schemas/OpenPayload"
                  additionalProperties: false
      responses:
        "200": { description: ok }
`,
			},
			"swagger2_direct_ref_additionalProperties_false": {
				base: strictSw2,
				spec: `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
definitions:
  OpenPayload:
    type: object
    properties:
      id: { type: string }
paths:
  /orders:
    post:
      parameters:
        - name: body
          in: body
          schema:
            $ref: "#/definitions/OpenPayload"
            additionalProperties: false
      responses:
        "200": { description: ok }
`,
			},
			"swagger2_allof_ref_additionalProperties_false": {
				base: strictSw2,
				spec: `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
definitions:
  OpenPayload:
    type: object
    properties:
      id: { type: string }
paths:
  /orders:
    post:
      parameters:
        - name: body
          in: body
          schema:
            allOf:
              - $ref: "#/definitions/OpenPayload"
                additionalProperties: false
      responses:
        "200": { description: ok }
`,
			},
			"oas30_ref_sibling_type_string_on_empty_doc": {
				base: strictOA30,
				spec: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    AnyDoc: {}
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/AnyDoc"
              type: string
      responses:
        "200": { description: ok }
`,
			},
			"oas30_ref_sibling_items_on_open_array": {
				base: strictOA30,
				spec: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    OpenArr:
      type: array
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/OpenArr"
              items:
                type: string
      responses:
        "200": { description: ok }
`,
			},
			"oas30_ref_sibling_allof_ignored": {
				base: strictOA30,
				spec: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    OpenPayload:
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
              $ref: "#/components/schemas/OpenPayload"
              allOf:
                - additionalProperties: false
      responses:
        "200": { description: ok }
`,
			},
		}

		for name, tc := range weakCases {
			t.Run("weak_"+name, func(t *testing.T) {
				var assets []model.Asset
				rel := "api/" + name + ".yaml"
				fp, _ := scanner.ScanFileBytes(rel, []byte(tc.spec), pol, &assets)
				if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 || fp.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
				dg := evalDiffGateAPILoop8(t, rel, tc.base, tc.spec, pol)
				if dg.GateStatus != model.GateFail || len(dg.Regressions) == 0 {
					t.Fatalf("case %s: expected diffgate FAIL with regressions, got status=%s regs=%+v", name, dg.GateStatus, dg.Regressions)
				}
			})
		}

		validCases := map[string]string{
			"oas31_ref_sibling_additionalProperties_false": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    OpenPayload:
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
              $ref: "#/components/schemas/OpenPayload"
              additionalProperties: false
      responses:
        "200": { description: ok }
`,
			"oas30_allof_separate_additionalProperties_false": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    OpenPayload:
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
              allOf:
                - $ref: "#/components/schemas/OpenPayload"
                - additionalProperties: false
      responses:
        "200": { description: ok }
`,
			"oas30_ref_metadata_sibling_on_strict_target": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  schemas:
    StrictPayload:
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
              $ref: "#/components/schemas/StrictPayload"
              description: "Order payload"
      responses:
        "200": { description: ok }
`,
		}
		for name, spec := range validCases {
			t.Run("valid_"+name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected 0 findings and HasStrictAPISchema=true, got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}
	})

	t.Run("oas31_only_types_and_keywords_rejected_in_oas30_and_swagger2", func(t *testing.T) {
		mkOA3 := func(ver, schemaYAML string) string {
			return fmt.Sprintf(`openapi: %s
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
`, ver, schemaYAML)
		}
		mkOA3Scalar := func(ver, schemaInline string) string {
			return fmt.Sprintf(`openapi: %s
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: %s
      responses:
        "200": { description: ok }
`, ver, schemaInline)
		}
		mkSw2 := func(schemaYAML string) string {
			return fmt.Sprintf(`swagger: "2.0"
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
%s
      responses:
        "200": { description: ok }
`, schemaYAML)
		}
		mkSw2Scalar := func(schemaInline string) string {
			return fmt.Sprintf(`swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: body
          in: body
          schema: %s
      responses:
        "200": { description: ok }
`, schemaInline)
		}

		strictOA30 := mkOA3("3.0.3", "              type: string")
		strictSw2 := mkSw2("            type: string")

		oas31OnlySchemas := map[string]struct {
			oa30 string
			sw2  string
			oa31 string
		}{
			"type_array_nullable": {
				oa30: mkOA3("3.0.3", `              type: [string, "null"]`),
				sw2:  mkSw2(`            type: [string, "null"]`),
				oa31: mkOA3("3.1.0", `              type: [string, "null"]`),
			},
			"type_null": {
				oa30: mkOA3("3.0.3", `              type: "null"`),
				sw2:  mkSw2(`            type: "null"`),
				oa31: mkOA3("3.1.0", `              type: "null"`),
			},
			"prefixItems_with_items_false": {
				oa30: mkOA3("3.0.3", "              type: array\n              prefixItems:\n                - type: string\n              items: false"),
				sw2:  mkSw2("            type: array\n            prefixItems:\n              - type: string\n            items: false"),
				oa31: mkOA3("3.1.0", "              type: array\n              prefixItems:\n                - type: string\n              items: false"),
			},
			"boolean_schema_false": {
				oa30: mkOA3Scalar("3.0.3", "false"),
				sw2:  mkSw2Scalar("false"),
				oa31: mkOA3Scalar("3.1.0", "false"),
			},
			"boolean_items_false": {
				oa30: mkOA3("3.0.3", "              type: array\n              items: false"),
				sw2:  mkSw2("            type: array\n            items: false"),
				oa31: mkOA3("3.1.0", "              type: array\n              items: false"),
			},
			"allof_boolean_false": {
				oa30: mkOA3("3.0.3", "              allOf:\n                - false"),
				sw2:  mkSw2("            allOf:\n              - false"),
				oa31: mkOA3("3.1.0", "              allOf:\n                - false"),
			},
			"allof_type_array": {
				oa30: mkOA3("3.0.3", "              allOf:\n                - type: [string, \"null\"]"),
				sw2:  mkSw2("            allOf:\n              - type: [string, \"null\"]"),
				oa31: mkOA3("3.1.0", "              allOf:\n                - type: [string, \"null\"]"),
			},
			"allof_prefixItems_and_items_false": {
				oa30: mkOA3("3.0.3", "              allOf:\n                - type: array\n                  prefixItems:\n                    - type: string\n                  items: false"),
				sw2:  mkSw2("            allOf:\n              - type: array\n                prefixItems:\n                  - type: string\n                items: false"),
				oa31: mkOA3("3.1.0", "              allOf:\n                - type: array\n                  prefixItems:\n                    - type: string\n                  items: false"),
			},
		}

		for name, tc := range oas31OnlySchemas {
			t.Run(name, func(t *testing.T) {
				var assets []model.Asset

				fp30, _ := scanner.ScanFileBytes("api/oa30_"+name+".yaml", []byte(tc.oa30), pol, &assets)
				if countRule(fp30.Findings, policy.RuleHardeningAPISchema) == 0 || fp30.Hardening.HasStrictAPISchema {
					t.Fatalf("OAS 3.0 %s: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", name, fp30.Findings, fp30.Hardening)
				}
				dg30 := evalDiffGateAPILoop8(t, "api/oa30_"+name+".yaml", strictOA30, tc.oa30, pol)
				if dg30.GateStatus != model.GateFail || len(dg30.Regressions) == 0 {
					t.Fatalf("OAS 3.0 %s: expected diffgate FAIL, got status=%s regs=%+v", name, dg30.GateStatus, dg30.Regressions)
				}

				fpSw2, _ := scanner.ScanFileBytes("api/sw2_"+name+".yaml", []byte(tc.sw2), pol, &assets)
				if countRule(fpSw2.Findings, policy.RuleHardeningAPISchema) == 0 || fpSw2.Hardening.HasStrictAPISchema {
					t.Fatalf("Swagger 2.0 %s: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", name, fpSw2.Findings, fpSw2.Hardening)
				}
				dgSw2 := evalDiffGateAPILoop8(t, "api/sw2_"+name+".yaml", strictSw2, tc.sw2, pol)
				if dgSw2.GateStatus != model.GateFail || len(dgSw2.Regressions) == 0 {
					t.Fatalf("Swagger 2.0 %s: expected diffgate FAIL, got status=%s regs=%+v", name, dgSw2.GateStatus, dgSw2.Regressions)
				}

				fp31, _ := scanner.ScanFileBytes("api/oa31_"+name+".yaml", []byte(tc.oa31), pol, &assets)
				if len(fp31.Findings) != 0 || !fp31.Hardening.HasStrictAPISchema {
					t.Fatalf("OAS 3.1 %s: expected 0 findings and HasStrictAPISchema=true, got findings=%+v state=%+v", name, fp31.Findings, fp31.Hardening)
				}
			})
		}

		// Boolean additionalProperties: false remains valid in both OAS 3.0 and Swagger 2.0.
		var assets []model.Asset
		validObj30 := mkOA3("3.0.3", "              type: object\n              additionalProperties: false\n              properties:\n                id: { type: string }")
		fpObj30, _ := scanner.ScanFileBytes("api/oa30_addprops_false.yaml", []byte(validObj30), pol, &assets)
		if len(fpObj30.Findings) != 0 || !fpObj30.Hardening.HasStrictAPISchema {
			t.Fatalf("expected OAS 3.0 additionalProperties:false to pass, got findings=%+v state=%+v", fpObj30.Findings, fpObj30.Hardening)
		}
		validObjSw2 := mkSw2("            type: object\n            additionalProperties: false\n            properties:\n              id: { type: string }")
		fpObjSw2, _ := scanner.ScanFileBytes("api/sw2_addprops_false.yaml", []byte(validObjSw2), pol, &assets)
		if len(fpObjSw2.Findings) != 0 || !fpObjSw2.Hardening.HasStrictAPISchema {
			t.Fatalf("expected Swagger 2.0 additionalProperties:false to pass, got findings=%+v state=%+v", fpObjSw2.Findings, fpObjSw2.Hardening)
		}
	})

	t.Run("unresolved_param_count_across_path_and_op_oas3_and_swagger2", func(t *testing.T) {
		t.Run("oas3_strict_plus_op_ref_cannot_delete_ref", func(t *testing.T) {
			base := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
        - $ref: "./common.yaml#/components/parameters/Filter"
      responses:
        "200": { description: ok }
`
			cheat := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
      responses:
        "200": { description: ok }
`
			valid := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
        - name: filter
          in: query
          schema: { type: string }
      responses:
        "200": { description: ok }
`
			if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject deleting external $ref param alongside existing strict query:limit")
			}
			if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected valid remediation replacing $ref param with strict query:filter to pass, got: %s", msg)
			}
		})

		t.Run("oas3_two_op_refs_cannot_replace_only_one", func(t *testing.T) {
			base := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - $ref: "./common.yaml#/components/parameters/A"
        - $ref: "./common.yaml#/components/parameters/B"
      responses:
        "200": { description: ok }
`
			cheat := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: a
          in: query
          schema: { type: string }
      responses:
        "200": { description: ok }
`
			valid := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: a
          in: query
          schema: { type: string }
        - name: b
          in: query
          schema: { type: string }
      responses:
        "200": { description: ok }
`
			if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject replacing only 1 of 2 external $ref params")
			}
			if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected replacing both external $ref params with strict params to pass, got: %s", msg)
			}
		})

		t.Run("oas3_path_ref_plus_op_strict_cannot_delete_path_ref", func(t *testing.T) {
			base := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    parameters:
      - $ref: "./common.yaml#/components/parameters/Tenant"
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
      responses:
        "200": { description: ok }
`
			cheat := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
      responses:
        "200": { description: ok }
`
			valid := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    parameters:
      - name: x-tenant
        in: header
        schema: { type: string }
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
      responses:
        "200": { description: ok }
`
			if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject deleting path-level external $ref param alongside op-level strict param")
			}
			if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected resolving path-level external $ref param to pass, got: %s", msg)
			}
		})

		t.Run("swagger2_strict_body_plus_ref_cannot_delete_ref", func(t *testing.T) {
			base := `swagger: "2.0"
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
            additionalProperties: false
            properties:
              id: { type: string }
        - $ref: "./common.yaml#/parameters/Extra"
      responses:
        "200": { description: ok }
`
			cheat := `swagger: "2.0"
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
            additionalProperties: false
            properties:
              id: { type: string }
      responses:
        "200": { description: ok }
`
			validQuery := `swagger: "2.0"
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
            additionalProperties: false
            properties:
              id: { type: string }
        - name: extra
          in: query
          type: string
      responses:
        "200": { description: ok }
`
			validSecondBody := `swagger: "2.0"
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
            additionalProperties: false
            properties:
              id: { type: string }
        - name: extraBody
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              note: { type: string }
      responses:
        "200": { description: ok }
`
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject deleting external $ref param alongside strict Swagger 2.0 body param")
			}
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(validQuery), rules, pol); msg != "" {
				t.Fatalf("expected resolving Swagger 2.0 external $ref param to strict query param to pass, got: %s", msg)
			}
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(validSecondBody), rules, pol); msg != "" {
				t.Fatalf("expected resolving Swagger 2.0 external $ref param to strict body param to pass, got: %s", msg)
			}
		})
	})

	t.Run("server_url_expansion_cap_bypass_closed", func(t *testing.T) {
		var loopbackList strings.Builder
		for i := 1; i <= 64; i++ {
			fmt.Fprintf(&loopbackList, "          - 127.0.0.%d\n", i)
		}
		twoVarBypass := fmt.Sprintf(`openapi: 3.0.3
servers:
  - url: "{scheme}://{host}/v1"
    variables:
      scheme:
        default: https
        enum:
          - https
          - http
      host:
        default: 127.0.0.1
        enum:
%s          - api.example.com
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`, loopbackList.String())

		strictBase := `openapi: 3.0.3
servers:
  - url: "https://api.example.com/v1"
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`
		var assets []model.Asset
		fpBypass, _ := scanner.ScanFileBytes("api/server_cap_bypass.yaml", []byte(twoVarBypass), pol, &assets)
		if countRule(fpBypass.Findings, policy.RuleHardeningAPISchema) == 0 || fpBypass.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 2-variable 64-loopback + api.example.com template to emit LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", fpBypass.Findings, fpBypass.Hardening)
		}
		dg := evalDiffGateAPILoop8(t, "api/server_cap_bypass.yaml", strictBase, twoVarBypass, pol)
		if dg.GateStatus != model.GateFail || len(dg.Regressions) == 0 {
			t.Fatalf("expected diffgate FAIL for 2-variable server cap bypass, got status=%s regs=%+v", dg.GateStatus, dg.Regressions)
		}

		// 3-variable split-scheme template (`http{s}://{sub}.{dom}/v1`) overflowing 64 entries must also fail closed.
		var subList strings.Builder
		for i := 1; i <= 64; i++ {
			fmt.Fprintf(&subList, "          - s%d\n", i)
		}
		threeVarBypass := fmt.Sprintf(`openapi: 3.0.3
servers:
  - url: "http{s}://{sub}.{dom}/v1"
    variables:
      s:
        default: s
        enum:
          - s
          - ""
      sub:
        default: s1
        enum:
%s          - prod
      dom:
        default: localhost
        enum:
          - localhost
          - example.com
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`, subList.String())
		fp3Var, _ := scanner.ScanFileBytes("api/server_3var_bypass.yaml", []byte(threeVarBypass), pol, &assets)
		if countRule(fp3Var.Findings, policy.RuleHardeningAPISchema) == 0 || fp3Var.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 3-variable split-scheme overflow to fail closed, got findings=%+v state=%+v", fp3Var.Findings, fp3Var.Hardening)
		}

		// Legitimate HTTPS-only multi-variable URLs exceeding 64 combinations must NOT false-positive.
		var envs, regions strings.Builder
		for i := 1; i <= 10; i++ {
			fmt.Fprintf(&envs, "          - env%d\n", i)
			fmt.Fprintf(&regions, "          - reg%d\n", i)
		}
		strictHTTPSMany := fmt.Sprintf(`openapi: 3.0.3
servers:
  - url: "https://{env}.{region}.api.example.com/v1"
    variables:
      env:
        default: env1
        enum:
%s      region:
        default: reg1
        enum:
%ssecurity: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`, envs.String(), regions.String())
		fpHTTPSMany, _ := scanner.ScanFileBytes("api/server_https_many.yaml", []byte(strictHTTPSMany), pol, &assets)
		if len(fpHTTPSMany.Findings) != 0 || !fpHTTPSMany.Hardening.HasStrictAPISchema {
			t.Fatalf("expected literal https:// multi-variable template with 100 combos to pass, got findings=%+v state=%+v", fpHTTPSMany.Findings, fpHTTPSMany.Hardening)
		}

		// Single-value scheme locked to `https` with 100 host combos must also pass.
		strictLockedScheme := fmt.Sprintf(`openapi: 3.0.3
servers:
  - url: "{scheme}://{env}.{region}.api.example.com/v1"
    variables:
      scheme:
        default: https
        enum:
          - https
      env:
        default: env1
        enum:
%s      region:
        default: reg1
        enum:
%ssecurity: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`, envs.String(), regions.String())
		fpLockedScheme, _ := scanner.ScanFileBytes("api/server_locked_scheme.yaml", []byte(strictLockedScheme), pol, &assets)
		if len(fpLockedScheme.Findings) != 0 || !fpLockedScheme.Hardening.HasStrictAPISchema {
			t.Fatalf("expected scheme=[https]-only multi-variable template to pass, got findings=%+v state=%+v", fpLockedScheme.Findings, fpLockedScheme.Hardening)
		}

		// Path-only variables exceeding 64 combinations alongside safe loopback/HTTPS transport vars must pass.
		safePathVars := fmt.Sprintf(`openapi: 3.0.3
servers:
  - url: "{scheme}://{host}/{env}/{region}"
    variables:
      scheme:
        default: https
        enum:
          - https
          - http
      host:
        default: 127.0.0.1
        enum:
          - 127.0.0.1
          - localhost
      env:
        default: env1
        enum:
%s      region:
        default: reg1
        enum:
%ssecurity: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`, envs.String(), regions.String())
		fpSafePath, _ := scanner.ScanFileBytes("api/server_safe_path_vars.yaml", []byte(safePathVars), pol, &assets)
		if len(fpSafePath.Findings) != 0 || !fpSafePath.Hardening.HasStrictAPISchema {
			t.Fatalf("expected safe loopback transport vars + 100 path var combos to pass, got findings=%+v state=%+v", fpSafePath.Findings, fpSafePath.Hardening)
		}
	})

	t.Run("recursive_yaml_alias_array_and_unguarded_cycles", func(t *testing.T) {
		validRecursive := map[string]string{
			"recursive_array_items_alias": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /matrix:
    post:
      requestBody:
        content:
          application/json:
            schema: &arr
              type: array
              items: *arr
      responses:
        "200": { description: ok }
`,
			"recursive_oas31_prefixItems_alias": `openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /tuple:
    post:
      requestBody:
        content:
          application/json:
            schema: &tuple
              type: array
              prefixItems:
                - *tuple
              items: false
      responses:
        "200": { description: ok }
`,
			"recursive_allof_array_alias": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /matrix:
    post:
      requestBody:
        content:
          application/json:
            schema: &arrAllOf
              allOf:
                - type: array
                - items: *arrAllOf
      responses:
        "200": { description: ok }
`,
			"recursive_object_and_array_alias": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema: &tree
              type: object
              additionalProperties: false
              properties:
                child: *tree
                children:
                  type: array
                  items: *tree
      responses:
        "200": { description: ok }
`,
		}
		for name, spec := range validRecursive {
			t.Run("valid_"+name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				if len(fp.Findings) != 0 || !fp.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected valid recursive alias schema to pass cleanly, got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}

		invalidCycles := map[string]string{
			"unguarded_oneof_alias_cycle": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /loop:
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
			"unguarded_allof_alias_cycle": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /loop:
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
			"unguarded_mutual_allof_oneof_cycle": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /loop:
    post:
      requestBody:
        content:
          application/json:
            schema: &a
              allOf:
                - &b
                  oneOf:
                    - *a
      responses:
        "200": { description: ok }
`,
			"weak_recursive_object_missing_additionalProperties_false": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /tree:
    post:
      requestBody:
        content:
          application/json:
            schema: &weak
              type: object
              properties:
                child: *weak
      responses:
        "200": { description: ok }
`,
		}
		for name, spec := range invalidCycles {
			t.Run("invalid_"+name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
				if countRule(fp.Findings, policy.RuleHardeningAPISchema) == 0 || fp.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected unguarded/weak cyclic alias schema to fail closed, got findings=%+v state=%+v", name, fp.Findings, fp.Hardening)
				}
			})
		}
	})
}
