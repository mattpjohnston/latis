package scanner_test

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAPILoop4(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("json_openapi_escaped_slash_and_emoji_surrogate", func(t *testing.T) {
		// RFC 8259 allows `\/` and UTF-16 surrogate pairs `\ud83d\udcb3` which raw libyaml rejects.
		vulnJSON := `{
  "openapi": "3.0.3",
  "info": {
    "title": "Pay \ud83d\udcb3 API",
    "version": "1.0.0"
  },
  "servers": [
    {"url": "http:\/\/api.example.com\/v1"}
  ],
  "paths": {
    "\/orders": {
      "post": {
        "security": [],
        "requestBody": {
          "content": {
            "application\/json": {
              "schema": {
                "type": "object",
                "properties": {"id": {"type": "string"}}
              }
            }
          }
        }
      }
    }
  }
}`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("api/openapi.json", []byte(vulnJSON), pol, &assets)
		hard003 := countRule(fp.Findings, policy.RuleHardeningAPISchema)
		if hard003 < 3 {
			t.Fatalf("expected >=3 LATIS-HARD-003 findings for JSON OpenAPI with \\/ and \\ud83d\\udcb3 (not skipped), got %d: %+v", hard003, fp.Findings)
		}
		if !fp.Hardening.HasWeakAPISchema || fp.Hardening.HasStrictAPISchema || len(fp.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected weak posture without strict credit, got %+v", fp.Hardening)
		}

		// Remediation identity check must also parse JSON with `\/` and surrogate pairs (B1 in extractOpenAPISpecInventory).
		cheatJSON := `{
  "openapi": "3.0.3",
  "info": {"title": "Pay \ud83d\udcb3 API", "version": "1.0.0"},
  "servers": [{"url": "https:\/\/api.example.com\/v1"}],
  "security": [{"oauth": []}],
  "paths": {}
}`
		if msg := scanner.VerifyFileRemediation("api/openapi.json", []byte(vulnJSON), []byte(cheatJSON), []model.RuleID{policy.RuleHardeningAPISchema}, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject dropping operations from JSON OpenAPI with \\/ and surrogate escapes")
		}
	})

	t.Run("duplicate_security_and_servers_keys_fail_closed", func(t *testing.T) {
		dupSecJSON := `{
  "openapi": "3.0.3",
  "servers": [{"url": "https://api.example.com"}],
  "servers": [{"url": "http://api.example.com"}],
  "security": [{"oauth": []}],
  "security": [],
  "paths": {
    "/orders": {
      "post": {
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {"id": {"type": "string"}}
              }
            }
          }
        }
      }
    }
  }
}`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("api/dup.json", []byte(dupSecJSON), pol, &assets)
		if countRule(fp.Findings, policy.RuleHardeningAPISchema) < 4 {
			t.Fatalf("expected duplicate-key + cleartext HTTP + missing auth LATIS-HARD-003 findings, got %+v", fp.Findings)
		}
		if !fp.Hardening.HasWeakAPISchema || fp.Hardening.HasStrictAPISchema || len(fp.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected HasWeakAPISchema=true and HasStrictAPISchema=false, got %+v", fp.Hardening)
		}

		var hasDupSec, hasDupServers, hasHTTP, hasAuth bool
		for _, f := range fp.Findings {
			if f.RuleID != policy.RuleHardeningAPISchema {
				continue
			}
			if strings.Contains(f.Message, `duplicate key "security"`) {
				hasDupSec = true
			}
			if strings.Contains(f.Message, `duplicate key "servers"`) {
				hasDupServers = true
			}
			if strings.Contains(f.Message, "cleartext HTTP") {
				hasHTTP = true
			}
			if strings.Contains(f.Message, "authentication") {
				hasAuth = true
			}
		}
		if !hasDupSec || !hasDupServers || !hasHTTP || !hasAuth {
			t.Fatalf("expected dup security (%v), dup servers (%v), cleartext HTTP (%v), and auth (%v) findings; got %+v",
				hasDupSec, hasDupServers, hasHTTP, hasAuth, fp.Findings)
		}

		// Operation-level duplicate security key (`[{"oauth":[]}]` then `[]`) must also be caught.
		opDupSecYAML := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /payments:
    post:
      security:
        - oauth: []
      security: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
`
		fpOp, _ := scanner.ScanFileBytes("api/op_dup.yaml", []byte(opDupSecYAML), pol, &assets)
		if countRule(fpOp.Findings, policy.RuleHardeningAPISchema) < 2 {
			t.Fatalf("expected both duplicate key and disabled auth findings, got %+v", fpOp.Findings)
		}
		if !fpOp.Hardening.HasWeakAPISchema || fpOp.Hardening.HasStrictAPISchema || len(fpOp.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected HasWeakAPISchema=true and HasStrictAPISchema=false for op duplicate security, got %+v", fpOp.Hardening)
		}
	})

	t.Run("case_variant_http_method_keys_fail_closed", func(t *testing.T) {
		caseVariantYAML := `openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      security: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
    POST:
      security:
        - oauth: []
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("api/case_method.yaml", []byte(caseVariantYAML), pol, &assets)
		if countRule(fp.Findings, policy.RuleHardeningAPISchema) < 2 {
			t.Fatalf("expected non-canonical method + disabled auth findings, got %+v", fp.Findings)
		}
		if !fp.Hardening.HasWeakAPISchema || fp.Hardening.HasStrictAPISchema || len(fp.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected HasWeakAPISchema=true and HasStrictAPISchema=false, got %+v", fp.Hardening)
		}
		var hasNonCanonical, hasAuth bool
		for _, f := range fp.Findings {
			if strings.Contains(f.Message, `non-canonical HTTP method key "POST"`) {
				hasNonCanonical = true
			}
			if strings.Contains(f.Message, "explicitly disables authentication") {
				hasAuth = true
			}
		}
		if !hasNonCanonical || !hasAuth {
			t.Fatalf("expected non-canonical method (%v) and disabled auth (%v) findings; got %+v", hasNonCanonical, hasAuth, fp.Findings)
		}
	})

	t.Run("yaml_merge_keys_in_operation_and_schema_fail_closed", func(t *testing.T) {
		mergeOpYAML := `openapi: 3.0.3
x-public: &public
  security: []
servers:
  - url: https://api.example.com
security:
  - oauth: []
paths:
  /orders:
    post:
      <<: *public
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
`
		var assets []model.Asset
		fpOp, _ := scanner.ScanFileBytes("api/merge_op.yaml", []byte(mergeOpYAML), pol, &assets)
		if countRule(fpOp.Findings, policy.RuleHardeningAPISchema) == 0 {
			t.Fatalf("expected LATIS-HARD-003 for YAML merge key in operation, got %+v", fpOp.Findings)
		}
		if !fpOp.Hardening.HasWeakAPISchema || fpOp.Hardening.HasStrictAPISchema || len(fpOp.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected HasWeakAPISchema=true and HasStrictAPISchema=false for operation merge key, got %+v", fpOp.Hardening)
		}

		mergeSchemaYAML := `openapi: 3.0.3
x-loose: &loose
  additionalProperties: true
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
              <<: *loose
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
`
		fpSch, _ := scanner.ScanFileBytes("api/merge_schema.yaml", []byte(mergeSchemaYAML), pol, &assets)
		if countRule(fpSch.Findings, policy.RuleHardeningAPISchema) == 0 {
			t.Fatalf("expected LATIS-HARD-003 for YAML merge key in schema, got %+v", fpSch.Findings)
		}
		if !fpSch.Hardening.HasWeakAPISchema || fpSch.Hardening.HasStrictAPISchema || len(fpSch.Hardening.APISchemaControls) != 0 {
			t.Fatalf("expected HasWeakAPISchema=true and HasStrictAPISchema=false for schema merge key, got %+v", fpSch.Hardening)
		}
	})

	t.Run("nit9_unquoted_swagger2_empty_requestBody_empty_combinators_and_server_vars", func(t *testing.T) {
		var assets []model.Asset

		// 1. Unquoted numeric `swagger: 2.0` (`!!float`).
		unquotedSwagger := `swagger: 2.0
host: api.example.com
schemes:
  - http
paths:
  /orders:
    post:
      parameters:
        - in: body
          name: body
          schema:
            type: object
            properties:
              id:
                type: string
`
		fpSw, _ := scanner.ScanFileBytes("api/swagger_unquoted.yaml", []byte(unquotedSwagger), pol, &assets)
		if countRule(fpSw.Findings, policy.RuleHardeningAPISchema) != 3 {
			t.Fatalf("expected 3 LATIS-HARD-003 findings for unquoted swagger: 2.0, got %+v", fpSw.Findings)
		}
		if fpSw.Hardening.HasStrictAPISchema {
			t.Fatalf("expected HasStrictAPISchema=false for weak unquoted swagger: 2.0, got %+v", fpSw.Hardening)
		}

		// 2. Empty `requestBody` without `content` and `requestBody` with empty `content: {}`.
		for name, spec := range map[string]string{
			"missing_content": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        description: raw payload
`,
			"empty_content": `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content: {}
`,
		} {
			fpRB, _ := scanner.ScanFileBytes("api/"+name+".yaml", []byte(spec), pol, &assets)
			if countRule(fpRB.Findings, policy.RuleHardeningAPISchema) == 0 || fpRB.Hardening.HasStrictAPISchema {
				t.Fatalf("%s: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", name, fpRB.Findings, fpRB.Hardening)
			}
		}

		// 3. Empty combinators `oneOf: []`, `anyOf: []`, `allOf: []`.
		for _, comb := range []string{"oneOf", "anyOf", "allOf"} {
			spec := `openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              ` + comb + `: []
`
			fpComb, _ := scanner.ScanFileBytes("api/empty_"+comb+".yaml", []byte(spec), pol, &assets)
			if countRule(fpComb.Findings, policy.RuleHardeningAPISchema) == 0 || fpComb.Hardening.HasStrictAPISchema {
				t.Fatalf("empty %s: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", comb, fpComb.Findings, fpComb.Hardening)
			}
		}

		// 4. Server URL template variables resolving to cleartext `http://`.
		for name, varsBlock := range map[string]string{
			"default_http": `      scheme:
        default: http`,
			"enum_allows_http": `      scheme:
        default: https
        enum:
          - http
          - https`,
		} {
			spec := `openapi: 3.0.3
servers:
  - url: "{scheme}://api.example.com/v1"
    variables:
` + varsBlock + `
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
`
			fpSrv, _ := scanner.ScanFileBytes("api/srv_"+name+".yaml", []byte(spec), pol, &assets)
			if countRule(fpSrv.Findings, policy.RuleHardeningAPISchema) != 1 || fpSrv.Hardening.HasStrictAPISchema {
				t.Fatalf("%s: expected 1 cleartext HTTP LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", name, fpSrv.Findings, fpSrv.Hardening)
			}
		}

		// Positive guard: `{scheme}://api.example.com/v1` restricted to `https` only passes with strict controls.
		strictVarSpec := `openapi: 3.0.3
servers:
  - url: "{scheme}://api.example.com/v1"
    variables:
      scheme:
        default: https
        enum:
          - https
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
`
		fpStrict, _ := scanner.ScanFileBytes("api/srv_https_only.yaml", []byte(strictVarSpec), pol, &assets)
		if len(fpStrict.Findings) != 0 || !fpStrict.Hardening.HasStrictAPISchema || len(fpStrict.Hardening.APISchemaControls) == 0 {
			t.Fatalf("expected https-only server variable to pass with APISchemaControls populated, got findings=%+v state=%+v", fpStrict.Findings, fpStrict.Hardening)
		}
	})

	t.Run("b7_per_control_keys_for_openapi_terraform_and_cfn", func(t *testing.T) {
		var assets []model.Asset

		strictTF := `resource "aws_api_gateway_request_validator" "orders" {
  name                        = "orders"
  rest_api_id                 = aws_api_gateway_rest_api.main.id
  validate_request_body       = true
  validate_request_parameters = true
}
`
		fpTF, _ := scanner.ScanFileBytes("infra/api.tf", []byte(strictTF), pol, &assets)
		if !fpTF.Hardening.HasStrictAPISchema || len(fpTF.Hardening.APISchemaControls) != 1 || fpTF.Hardening.APISchemaControls[0] != "tf-apigw-validator:orders" {
			t.Fatalf("expected tf-apigw-validator:orders control key, got %+v", fpTF.Hardening)
		}

		strictCFN := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  StrictValidator:
    Type: AWS::ApiGateway::RequestValidator
    Properties:
      RestApiId: !Ref MainApi
      ValidateRequestBody: true
      ValidateRequestParameters: true
`
		fpCFN, _ := scanner.ScanFileBytes("cfn/api.yaml", []byte(strictCFN), pol, &assets)
		if !fpCFN.Hardening.HasStrictAPISchema || len(fpCFN.Hardening.APISchemaControls) != 1 || fpCFN.Hardening.APISchemaControls[0] != "cfn-apigw-validator:StrictValidator" {
			t.Fatalf("expected cfn-apigw-validator:StrictValidator control key, got %+v", fpCFN.Hardening)
		}
	})
}
