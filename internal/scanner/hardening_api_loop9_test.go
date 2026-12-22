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

func evalDiffGateAPILoop9(t *testing.T, relPath, baseContent, headContent string, pol policy.Policy) *model.DiffResult {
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

func TestHardeningAPILoop9(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)
	rules := []model.RuleID{policy.RuleHardeningAPISchema}

	t.Run("yaml12_plain_mapping_keys_with_quotes_and_anchors", func(t *testing.T) {
		mkPair := func(infoBlock, serversVuln, serversFixed string) (string, string) {
			vuln := fmt.Sprintf(`openapi: 3.0.3
info:
%s
servers:
%s
security:
  - oauth: []
paths:
  /orders/{orderId}:
    post:
      parameters:
        - name: orderId
          in: path
          required: true
          schema:
            type: string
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
  /orders/{orderId}:
    post:
      parameters:
        - name: orderId
          in: path
          required: true
          schema:
            type: string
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

		v, f := mkPair("  title: Orders API\n  x-legacy '90s: enabled", defaultVulnSrv, defaultFixedSrv)
		cases["plain_key_space_single_quote"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  x-note \"beta: enabled", defaultVulnSrv, defaultFixedSrv)
		cases["plain_key_space_double_quote"] = [2]string{v, f}

		v, f = mkPair("  x-legacy '90s: enabled\n  title: \"Orders\\/API\"", defaultVulnSrv, defaultFixedSrv)
		cases["plain_key_first_under_parent_followed_by_escaped_sibling"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  x-legacy '90s: |\n    keep \"http:\\/\\/literal\" verbatim\n  x-after: \"Orders\\/API\"", defaultVulnSrv, defaultFixedSrv)
		cases["plain_key_space_single_quote_block_scalar"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  x-note \"beta: >-\n    keep \"http:\\/\\/literal\" verbatim\n  x-after: \"Orders\\/API\"", defaultVulnSrv, defaultFixedSrv)
		cases["plain_key_space_double_quote_block_scalar"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  x-legacy '90s:\n    Supports legacy\n    '90s clients", defaultVulnSrv, defaultFixedSrv)
		cases["plain_key_space_single_quote_multiline_plain_value"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  \"foo:bar\": enabled\n  'baz:qux': enabled", defaultVulnSrv, defaultFixedSrv)
		cases["quoted_keys_with_colons"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  &k1 \"foo: bar\": enabled\n  !!str 'a: b': enabled\n  &k2 !!str x-legacy '90s: enabled", defaultVulnSrv, defaultFixedSrv)
		cases["anchored_and_tagged_keys"] = [2]string{v, f}

		v, f = mkPair("  title: Orders API\n  &k3 !!str \"foo: bar\": |\n    keep literal\n  x-key [v1] '90s: enabled\n  x-key, '90s: enabled", defaultVulnSrv, defaultFixedSrv)
		cases["anchored_tagged_block_and_punctuated_plain_keys"] = [2]string{v, f}

		v, f = mkPair(
			"  title: Orders API",
			"  - x-legacy '90s: enabled\n    url: \"http:\\/\\/api.example.com\\/v1\"",
			"  - x-legacy '90s: enabled\n    url: \"https:\\/\\/api.example.com\\/v1\"",
		)
		cases["sequence_item_plain_key_space_single_quote"] = [2]string{v, f}

		v, f = mkPair(
			"  title: Orders API",
			"  - x-legacy '90s: |\n      literal \"a\\/b\"\n    url: \"http:\\/\\/api.example.com\\/v1\"",
			"  - x-legacy '90s: |\n      literal \"a\\/b\"\n    url: \"https:\\/\\/api.example.com\\/v1\"",
		)
		cases["sequence_item_plain_key_space_quote_block_scalar"] = [2]string{v, f}

		v, f = mkPair(
			"  title: Orders API",
			"  - \"a:b\": enabled\n    url: \"http:\\/\\/api.example.com\\/v1\"",
			"  - \"a:b\": enabled\n    url: \"https:\\/\\/api.example.com\\/v1\"",
		)
		cases["sequence_item_quoted_key_with_colon"] = [2]string{v, f}

		v, f = mkPair(
			"  title: Orders API\n  x-meta:\n    {\"a: b\": \"x}: y\"}: enabled",
			defaultVulnSrv,
			defaultFixedSrv,
		)
		cases["flow_mapping_key_with_colon_and_quoted_brace"] = [2]string{v, f}

		for name, pair := range cases {
			t.Run(name, func(t *testing.T) {
				var assets []model.Asset
				rel := "api/loop9_" + name + ".yaml"
				vulnSpec, fixedSpec := pair[0], pair[1]

				fpVuln, _ := scanner.ScanFileBytes(rel, []byte(vulnSpec), pol, &assets)
				if countRule(fpVuln.Findings, policy.RuleHardeningAPISchema) < 2 || fpVuln.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected >=2 LATIS-HARD-003 findings on vuln YAML 1.2 spec, got findings=%+v state=%+v", name, fpVuln.Findings, fpVuln.Hardening)
				}

				fpFixed, _ := scanner.ScanFileBytes(rel, []byte(fixedSpec), pol, &assets)
				if len(fpFixed.Findings) != 0 || !fpFixed.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected 0 findings and HasStrictAPISchema=true on fixed YAML 1.2 spec, got findings=%+v state=%+v", name, fpFixed.Findings, fpFixed.Hardening)
				}

				if msg := scanner.VerifyFileRemediation(rel, []byte(vulnSpec), []byte(fixedSpec), rules, pol); msg != "" {
					t.Fatalf("case %s: expected VerifyFileRemediation to pass, got: %s", name, msg)
				}

				dg := evalDiffGateAPILoop9(t, rel, fixedSpec, vulnSpec, pol)
				if dg.GateStatus != model.GateFail || len(dg.Regressions) == 0 {
					t.Fatalf("case %s: expected diffgate FAIL with regressions, got status=%s regs=%+v", name, dg.GateStatus, dg.Regressions)
				}
			})
		}
	})

	t.Run("swagger2_schemaless_named_body_param_inventory_count", func(t *testing.T) {
		t.Run("schemaless_named_body_plus_external_ref_cannot_delete_ref", func(t *testing.T) {
			base := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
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
			validWithQuery := `swagger: "2.0"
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
			validWithSecondBody := `swagger: "2.0"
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
			var assets []model.Asset
			fpBase, _ := scanner.ScanFileBytes("api/swagger.yaml", []byte(base), pol, &assets)
			if countRule(fpBase.Findings, policy.RuleHardeningAPISchema) < 2 {
				t.Fatalf("expected >=2 LATIS-HARD-003 findings on base, got %+v", fpBase.Findings)
			}

			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject adding schema to schema-less named body param while deleting $ref param")
			}

			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(validWithQuery), rules, pol); msg != "" {
				t.Fatalf("expected valid remediation adding schema + resolving $ref to query param to pass, got: %s", msg)
			}
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(validWithSecondBody), rules, pol); msg != "" {
				t.Fatalf("expected valid remediation adding schema + resolving $ref to second body param to pass, got: %s", msg)
			}
			dgRegress := evalDiffGateAPILoop9(t, "api/swagger.yaml", validWithQuery, base, pol)
			if dgRegress.GateStatus != model.GateFail || len(dgRegress.Regressions) == 0 {
				t.Fatalf("expected diffgate FAIL when regressing to schema-less body + external $ref, got status=%s regs=%+v", dgRegress.GateStatus, dgRegress.Regressions)
			}
			dgValid := evalDiffGateAPILoop9(t, "api/swagger.yaml", base, validWithQuery, pol)
			if dgValid.GateStatus != model.GatePass {
				t.Fatalf("expected diffgate PASS for legitimate remediation, got status=%s regs=%+v", dgValid.GateStatus, dgValid.Regressions)
			}
		})

		t.Run("schemaless_named_body_alongside_strict_body_cannot_be_deleted", func(t *testing.T) {
			base := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: first
          in: body
        - name: second
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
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
        - name: second
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
      responses:
        "200": { description: ok }
`
			valid := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: first
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              note: { type: string }
        - name: second
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
      responses:
        "200": { description: ok }
`
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject deleting schema-less body param alongside strict body param")
			}
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected adding strict schema to schema-less body param while preserving sibling to pass, got: %s", msg)
			}
		})

		t.Run("single_schemaless_named_body_legitimate_add_schema_passes", func(t *testing.T) {
			base := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
      responses:
        "200": { description: ok }
`
			valid := `swagger: "2.0"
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
			cheat := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject deleting single schema-less body param")
			}
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected adding strict schema to single schema-less body param to pass, got: %s", msg)
			}
		})

		t.Run("schemaless_named_body_plus_unnamed_param_cannot_delete_unnamed", func(t *testing.T) {
			base := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
        - name: extra
          type: string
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
			valid := `swagger: "2.0"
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
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject adding schema to schema-less body param while deleting unnamed param")
			}
			if msg := scanner.VerifyFileRemediation("api/swagger.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected adding schema + fixing unnamed param to pass, got: %s", msg)
			}
		})
	})

	t.Run("unnamed_parameters_scanner_remediation_parity", func(t *testing.T) {
		t.Run("oas3_unnamed_op_and_path_params_fail_closed", func(t *testing.T) {
			oa3UnnamedCases := map[string]struct {
				base  string
				cheat string
				valid string
			}{
				"op_missing_name_with_strict_schema": {
					base: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
        - in: query
          schema: { type: string }
      responses:
        "200": { description: ok }
`,
					cheat: `openapi: 3.0.3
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
`,
					valid: `openapi: 3.0.3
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
`,
				},
				"op_blank_in_with_strict_schema": {
					base: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: "   "
          schema: { type: string }
      responses:
        "200": { description: ok }
`,
					cheat: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`,
					valid: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      parameters:
        - name: filter
          in: query
          schema: { type: string }
      responses:
        "200": { description: ok }
`,
				},
				"path_missing_name_with_strict_schema": {
					base: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    parameters:
      - in: header
        schema: { type: string }
    get:
      parameters:
        - name: limit
          in: query
          schema: { type: integer }
      responses:
        "200": { description: ok }
`,
					cheat: `openapi: 3.0.3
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
`,
					valid: `openapi: 3.0.3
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
`,
				},
				"local_ref_to_unnamed_param_with_strict_schema": {
					base: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  parameters:
    BrokenParam:
      in: query
      schema: { type: string }
paths:
  /orders:
    get:
      parameters:
        - $ref: "#/components/parameters/BrokenParam"
      responses:
        "200": { description: ok }
`,
					cheat: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    get:
      responses:
        "200": { description: ok }
`,
					valid: `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
components:
  parameters:
    BrokenParam:
      name: filter
      in: query
      schema: { type: string }
paths:
  /orders:
    get:
      parameters:
        - $ref: "#/components/parameters/BrokenParam"
      responses:
        "200": { description: ok }
`,
				},
			}

			for name, tc := range oa3UnnamedCases {
				t.Run(name, func(t *testing.T) {
					var assets []model.Asset
					rel := "api/oa3_unnamed_" + name + ".yaml"

					fpBase, _ := scanner.ScanFileBytes(rel, []byte(tc.base), pol, &assets)
					if countRule(fpBase.Findings, policy.RuleHardeningAPISchema) == 0 || fpBase.Hardening.HasStrictAPISchema {
						t.Fatalf("case %s: expected LATIS-HARD-003 and HasStrictAPISchema=false on unnamed OAS3 param, got findings=%+v state=%+v", name, fpBase.Findings, fpBase.Hardening)
					}

					fpValid, _ := scanner.ScanFileBytes(rel, []byte(tc.valid), pol, &assets)
					if len(fpValid.Findings) != 0 || !fpValid.Hardening.HasStrictAPISchema {
						t.Fatalf("case %s: expected 0 findings and HasStrictAPISchema=true on fixed OAS3 param, got findings=%+v state=%+v", name, fpValid.Findings, fpValid.Hardening)
					}

					if msg := scanner.VerifyFileRemediation(rel, []byte(tc.base), []byte(tc.cheat), rules, pol); msg == "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to reject deleting unnamed OAS3 param", name)
					}
					if msg := scanner.VerifyFileRemediation(rel, []byte(tc.base), []byte(tc.valid), rules, pol); msg != "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to accept naming OAS3 param, got: %s", name, msg)
					}

					dg := evalDiffGateAPILoop9(t, rel, tc.valid, tc.base, pol)
					if dg.GateStatus != model.GateFail || len(dg.Regressions) == 0 {
						t.Fatalf("case %s: expected diffgate FAIL when stripping name/in, got status=%s regs=%+v", name, dg.GateStatus, dg.Regressions)
					}
				})
			}
		})

		t.Run("swagger2_unnamed_body_param_with_strict_schema_fails_closed", func(t *testing.T) {
			base := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
      responses:
        "200": { description: ok }
`
			cheatDelete := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
			cheatReplaceWithQuery := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: id
          in: query
          type: string
      responses:
        "200": { description: ok }
`
			valid := `swagger: "2.0"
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
			var assets []model.Asset
			fpBase, _ := scanner.ScanFileBytes("api/swagger_unnamed_body.yaml", []byte(base), pol, &assets)
			if countRule(fpBase.Findings, policy.RuleHardeningAPISchema) == 0 || fpBase.Hardening.HasStrictAPISchema {
				t.Fatalf("expected LATIS-HARD-003 and HasStrictAPISchema=false on unnamed Swagger 2.0 body param, got findings=%+v state=%+v", fpBase.Findings, fpBase.Hardening)
			}
			if msg := scanner.VerifyFileRemediation("api/swagger_unnamed_body.yaml", []byte(base), []byte(cheatDelete), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject deleting unnamed Swagger 2.0 body param")
			}
			if msg := scanner.VerifyFileRemediation("api/swagger_unnamed_body.yaml", []byte(base), []byte(cheatReplaceWithQuery), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject replacing unnamed Swagger 2.0 body param with query param")
			}
			if msg := scanner.VerifyFileRemediation("api/swagger_unnamed_body.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected naming Swagger 2.0 body param to pass remediation, got: %s", msg)
			}
		})

		t.Run("swagger2_unnamed_body_alongside_strict_body_cannot_be_deleted", func(t *testing.T) {
			base := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: existing
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
        - name: "   "
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              note: { type: string }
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
        - name: existing
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
      responses:
        "200": { description: ok }
`
			valid := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: existing
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              id: { type: string }
        - name: extra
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
			fpBase, _ := scanner.ScanFileBytes("api/swagger_blank_body.yaml", []byte(base), pol, &assets)
			if countRule(fpBase.Findings, policy.RuleHardeningAPISchema) == 0 || fpBase.Hardening.HasStrictAPISchema {
				t.Fatalf("expected LATIS-HARD-003 on blank-name Swagger 2.0 body param, got findings=%+v state=%+v", fpBase.Findings, fpBase.Hardening)
			}
			if msg := scanner.VerifyFileRemediation("api/swagger_blank_body.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject deleting blank-name Swagger 2.0 body param")
			}
			if msg := scanner.VerifyFileRemediation("api/swagger_blank_body.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected naming blank-name Swagger 2.0 body param to pass, got: %s", msg)
			}
		})

		t.Run("swagger2_local_ref_to_unnamed_body_fails_closed", func(t *testing.T) {
			base := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
parameters:
  UnnamedBody:
    in: body
    schema:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      parameters:
        - $ref: "#/parameters/UnnamedBody"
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
      responses:
        "200": { description: ok }
`
			valid := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
parameters:
  UnnamedBody:
    name: payload
    in: body
    schema:
      type: object
      additionalProperties: false
      properties:
        id: { type: string }
paths:
  /orders:
    post:
      parameters:
        - $ref: "#/parameters/UnnamedBody"
      responses:
        "200": { description: ok }
`
			var assets []model.Asset
			fpBase, _ := scanner.ScanFileBytes("api/swagger_ref_unnamed_body.yaml", []byte(base), pol, &assets)
			if countRule(fpBase.Findings, policy.RuleHardeningAPISchema) == 0 || fpBase.Hardening.HasStrictAPISchema {
				t.Fatalf("expected LATIS-HARD-003 on local $ref to unnamed Swagger 2.0 body param, got findings=%+v state=%+v", fpBase.Findings, fpBase.Hardening)
			}
			if msg := scanner.VerifyFileRemediation("api/swagger_ref_unnamed_body.yaml", []byte(base), []byte(cheat), rules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to reject deleting local $ref to unnamed Swagger 2.0 body param")
			}
			if msg := scanner.VerifyFileRemediation("api/swagger_ref_unnamed_body.yaml", []byte(base), []byte(valid), rules, pol); msg != "" {
				t.Fatalf("expected naming local $ref Swagger 2.0 body param to pass, got: %s", msg)
			}
		})
	})

	t.Run("yaml12_explicit_directive_header", func(t *testing.T) {
		vulnBody := `openapi: 3.0.3
info:
  title: Orders API
  x-legacy '90s: enabled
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
		fixedBody := `openapi: 3.0.3
info:
  title: Orders API
  x-legacy '90s: enabled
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
`
		validHeaders := map[string]struct {
			header       string
			expectedLine int
		}{
			"plain_yaml12_directive": {
				header:       "%YAML 1.2\n---\n",
				expectedLine: 8, // 2 header lines + line 6 (`- url: ...`)
			},
			"comment_and_tag_with_yaml12": {
				header:       "# OpenAPI YAML 1.2 spec\n\n%YAML   1.2   # version\n%TAG !e! tag:example.com,2000:app/\n--- # start\n",
				expectedLine: 11, // 5 header lines + line 6
			},
			"crlf_yaml12_directive": {
				header:       "%YAML 1.2\r\n---\r\n",
				expectedLine: 8,
			},
			"multi_doc_stream_both_yaml12": {
				header:       "%YAML 1.2\n---\nnote: first doc\n...\n%YAML 1.2\n---\n",
				expectedLine: 12, // 6 header lines + line 6
			},
		}

		for name, tc := range validHeaders {
			t.Run("valid_"+name, func(t *testing.T) {
				var assets []model.Asset
				rel := "api/dir_" + name + ".yaml"
				vulnSpec := tc.header + vulnBody
				fixedSpec := tc.header + fixedBody
				if strings.Contains(tc.header, "\r\n") {
					vulnSpec = strings.ReplaceAll(vulnSpec, "\n", "\r\n")
					vulnSpec = strings.ReplaceAll(vulnSpec, "\r\r\n", "\r\n")
					fixedSpec = strings.ReplaceAll(fixedSpec, "\n", "\r\n")
					fixedSpec = strings.ReplaceAll(fixedSpec, "\r\r\n", "\r\n")
				}

				fpVuln, _ := scanner.ScanFileBytes(rel, []byte(vulnSpec), pol, &assets)
				if countRule(fpVuln.Findings, policy.RuleHardeningAPISchema) < 2 || fpVuln.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected >=2 LATIS-HARD-003 findings, got findings=%+v state=%+v", name, fpVuln.Findings, fpVuln.Hardening)
				}
				foundHTTPOnExpectedLine := false
				for _, f := range fpVuln.Findings {
					if strings.Contains(f.Message, "http://") && f.Line == tc.expectedLine {
						foundHTTPOnExpectedLine = true
					}
				}
				if !foundHTTPOnExpectedLine {
					t.Fatalf("case %s: expected cleartext http:// finding on preserved line %d, got findings=%+v", name, tc.expectedLine, fpVuln.Findings)
				}

				fpFixed, _ := scanner.ScanFileBytes(rel, []byte(fixedSpec), pol, &assets)
				if len(fpFixed.Findings) != 0 || !fpFixed.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected 0 findings and HasStrictAPISchema=true on fixed YAML 1.2 spec, got findings=%+v state=%+v", name, fpFixed.Findings, fpFixed.Hardening)
				}

				if msg := scanner.VerifyFileRemediation(rel, []byte(vulnSpec), []byte(fixedSpec), rules, pol); msg != "" {
					t.Fatalf("case %s: expected VerifyFileRemediation to pass, got: %s", name, msg)
				}

				dg := evalDiffGateAPILoop9(t, rel, fixedSpec, vulnSpec, pol)
				if dg.GateStatus != model.GateFail || len(dg.Regressions) == 0 {
					t.Fatalf("case %s: expected diffgate FAIL on regression, got status=%s regs=%+v", name, dg.GateStatus, dg.Regressions)
				}
			})
		}

		// Plain YAML without \/ escapes starting with `%YAML 1.2\n---` must also succeed.
		plainFixed := "%YAML 1.2\n---\n" + strings.ReplaceAll(fixedBody, `\/`, `/`)
		plainVuln := "%YAML 1.2\n---\n" + strings.ReplaceAll(vulnBody, `\/`, `/`)
		var assets []model.Asset
		fpPlainVuln, _ := scanner.ScanFileBytes("api/plain_yaml12.yaml", []byte(plainVuln), pol, &assets)
		if countRule(fpPlainVuln.Findings, policy.RuleHardeningAPISchema) < 2 {
			t.Fatalf("expected >=2 findings on plain YAML 1.2 spec, got %+v", fpPlainVuln.Findings)
		}
		fpPlainFixed, _ := scanner.ScanFileBytes("api/plain_yaml12.yaml", []byte(plainFixed), pol, &assets)
		if len(fpPlainFixed.Findings) != 0 || !fpPlainFixed.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 0 findings and HasStrictAPISchema=true on plain fixed YAML 1.2 spec, got findings=%+v state=%+v", fpPlainFixed.Findings, fpPlainFixed.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("api/plain_yaml12.yaml", []byte(plainVuln), []byte(plainFixed), rules, pol); msg != "" {
			t.Fatalf("expected plain YAML 1.2 remediation to pass, got: %s", msg)
		}

		// Invalid directives MUST fail closed (never earn positive credit, and fail remediation syntax verification).
		validBaseForInvalidTest := strings.ReplaceAll(vulnBody, `\/`, `/`)
		validJSONBody := `{"openapi":"3.0.3","servers":[{"url":"https://api.example.com/v1"}],"security":[{"oauth":[]}],"paths":{"/orders":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"properties":{"id":{"type":"string"}}}}}},"responses":{"200":{"description":"ok"}}}}}}`
		invalidDirectives := map[string]string{
			"yaml_2_0":                     "%YAML 2.0\n---\n" + strings.ReplaceAll(fixedBody, `\/`, `/`),
			"yaml_1_3":                     "%YAML 1.3\n---\n" + strings.ReplaceAll(fixedBody, `\/`, `/`),
			"yaml_1_2_trailing_garbage":    "%YAML 1.2 trailing-garbage\n---\n" + strings.ReplaceAll(fixedBody, `\/`, `/`),
			"yaml_1_2_comment_no_space":    "%YAML 1.2#nospace\n---\n" + strings.ReplaceAll(fixedBody, `\/`, `/`),
			"yaml_1_2_missing_doc_start":   "%YAML 1.2\n" + strings.ReplaceAll(fixedBody, `\/`, `/`),
			"yaml_1_2_duplicate_directive": "%YAML 1.2\n%YAML 1.2\n---\n" + strings.ReplaceAll(fixedBody, `\/`, `/`),
			"yaml_1_2_leading_space":       " %YAML 1.2\n---\n" + strings.ReplaceAll(fixedBody, `\/`, `/`),
			"wrapped_json_yaml_2_0":        "%YAML 2.0\n---\n" + validJSONBody + "\n",
			"wrapped_json_trailing_junk":   "%YAML 1.2 trailing-garbage\n---\n" + validJSONBody + "\n",
			"wrapped_json_duplicate_yaml":  "%YAML 1.2\n%YAML 1.2\n---\n" + validJSONBody + "\n",
		}
		for name, badSpec := range invalidDirectives {
			t.Run("invalid_"+name, func(t *testing.T) {
				var a []model.Asset
				rel := "api/bad_dir_" + name + ".yaml"
				fp, _ := scanner.ScanFileBytes(rel, []byte(badSpec), pol, &a)
				if fp.Hardening.HasStrictAPISchema {
					t.Fatalf("case %s: expected invalid directive spec NOT to earn HasStrictAPISchema, got state=%+v", name, fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(rel, []byte(validBaseForInvalidTest), []byte(badSpec), rules, pol); msg == "" {
					t.Fatalf("case %s: expected VerifyFileRemediation to reject invalid directive spec", name)
				}
			})
		}
	})
}
