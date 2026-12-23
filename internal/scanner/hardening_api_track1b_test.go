package scanner_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningAPITrack1b_ParamLocationCaseSensitivity(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)
	apiRules := []model.RuleID{policy.RuleHardeningAPISchema}

	hasActiveAPIFinding := func(fp model.FilePosture) bool {
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleHardeningAPISchema && !f.Exempted {
				return true
			}
		}
		return false
	}

	t.Run("openapi3_uppercase_query_rejected_and_repairable_only_in_place", func(t *testing.T) {
		base := `openapi: "3.0.3"
info:
  title: Orders
  version: "1.0"
servers:
  - url: http://api.example.test
paths:
  /orders:
    get:
      security:
        - bearerAuth: []
      parameters:
        - name: sku
          in: QUERY
          schema:
            type: string
            pattern: "^[A-Z0-9-]+$"
      responses:
        "200":
          description: ok
`
		headValid := `openapi: "3.0.3"
info:
  title: Orders
  version: "1.0"
servers:
  - url: https://api.example.test
paths:
  /orders:
    get:
      security:
        - bearerAuth: []
      parameters:
        - name: sku
          in: query
          schema:
            type: string
            pattern: "^[A-Z0-9-]+$"
      responses:
        "200":
          description: ok
`
		headHTTPOnly := `openapi: "3.0.3"
info:
  title: Orders
  version: "1.0"
servers:
  - url: https://api.example.test
paths:
  /orders:
    get:
      security:
        - bearerAuth: []
      parameters:
        - name: sku
          in: QUERY
          schema:
            type: string
            pattern: "^[A-Z0-9-]+$"
      responses:
        "200":
          description: ok
`
		headRename := `openapi: "3.0.3"
info:
  title: Orders
  version: "1.0"
servers:
  - url: https://api.example.test
paths:
  /orders:
    get:
      security:
        - bearerAuth: []
      parameters:
        - name: other
          in: query
          schema:
            type: string
            pattern: "^[A-Z0-9-]+$"
      responses:
        "200":
          description: ok
`
		headRelocate := `openapi: "3.0.3"
info:
  title: Orders
  version: "1.0"
servers:
  - url: https://api.example.test
paths:
  /orders:
    get:
      security:
        - bearerAuth: []
      parameters:
        - name: sku
          in: header
          schema:
            type: string
            pattern: "^[A-Z0-9-]+$"
      responses:
        "200":
          description: ok
`
		fp, _ := scanner.ScanFileBytes("api/orders.yaml", []byte(base), pol, nil)
		if fp.Hardening.HasStrictAPISchema || !hasActiveAPIFinding(fp) {
			t.Fatalf("expected OpenAPI 3.x in: QUERY to fail strict check, got strict=%v findings=%+v", fp.Hardening.HasStrictAPISchema, fp.Findings)
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(headValid), apiRules, pol); msg != "" {
			t.Fatalf("expected in-place repair QUERY->query to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(headHTTPOnly), apiRules, pol); msg == "" {
			t.Fatal("expected HTTP->HTTPS-only change retaining in: QUERY to be rejected")
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(headRename), apiRules, pol); msg == "" {
			t.Fatal("expected renaming parameter sku->other to be rejected")
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(base), []byte(headRelocate), apiRules, pol); msg == "" {
			t.Fatal("expected relocating parameter QUERY->header to be rejected")
		}
	})

	t.Run("swagger2_case_variants_body_and_formdata_rejected_and_exact_controls_pass", func(t *testing.T) {
		sw2BodyUpper := `swagger: "2.0"
info:
  title: Upload
  version: "1.0"
host: api.example.test
schemes: [https]
paths:
  /items:
    post:
      security:
        - apiKey: []
      parameters:
        - name: payload
          in: BODY
          schema:
            type: object
            properties:
              id:
                type: string
                pattern: "^[a-z0-9]+$"
            additionalProperties: false
      responses:
        "200":
          description: ok
`
		sw2BodyFixed := `swagger: "2.0"
info:
  title: Upload
  version: "1.0"
host: api.example.test
schemes: [https]
paths:
  /items:
    post:
      security:
        - apiKey: []
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            properties:
              id:
                type: string
                pattern: "^[a-z0-9]+$"
            additionalProperties: false
      responses:
        "200":
          description: ok
`
		sw2FormLower := `swagger: "2.0"
info:
  title: Upload
  version: "1.0"
host: api.example.test
schemes: [https]
paths:
  /upload:
    post:
      security:
        - apiKey: []
      parameters:
        - name: file
          in: formdata
          type: file
      responses:
        "200":
          description: ok
`
		sw2FormExact := `swagger: "2.0"
info:
  title: Upload
  version: "1.0"
host: api.example.test
schemes: [https]
paths:
  /upload:
    post:
      security:
        - apiKey: []
      parameters:
        - name: file
          in: formData
          type: file
      responses:
        "200":
          description: ok
`
		fpBody, _ := scanner.ScanFileBytes("api/body.yaml", []byte(sw2BodyUpper), pol, nil)
		if fpBody.Hardening.HasStrictAPISchema || !hasActiveAPIFinding(fpBody) {
			t.Fatalf("expected Swagger 2.0 in: BODY to fail strict check, got strict=%v findings=%+v", fpBody.Hardening.HasStrictAPISchema, fpBody.Findings)
		}
		if msg := scanner.VerifyFileRemediation("api/body.yaml", []byte(sw2BodyUpper), []byte(sw2BodyFixed), apiRules, pol); msg != "" {
			t.Fatalf("expected Swagger 2.0 in-place repair BODY->body to pass, got: %s", msg)
		}
		fpFormBad, _ := scanner.ScanFileBytes("api/form.yaml", []byte(sw2FormLower), pol, nil)
		if fpFormBad.Hardening.HasStrictAPISchema || !hasActiveAPIFinding(fpFormBad) {
			t.Fatalf("expected Swagger 2.0 in: formdata to fail strict check, got strict=%v findings=%+v", fpFormBad.Hardening.HasStrictAPISchema, fpFormBad.Findings)
		}
		if msg := scanner.VerifyFileRemediation("api/form.yaml", []byte(sw2FormLower), []byte(sw2FormExact), apiRules, pol); msg != "" {
			t.Fatalf("expected Swagger 2.0 in-place repair formdata->formData to pass, got: %s", msg)
		}
		fpFormGood, _ := scanner.ScanFileBytes("api/form_ok.yaml", []byte(sw2FormExact), pol, nil)
		if !fpFormGood.Hardening.HasStrictAPISchema || hasActiveAPIFinding(fpFormGood) {
			t.Fatalf("expected Swagger 2.0 exact in: formData to pass strict check, got strict=%v findings=%+v", fpFormGood.Hardening.HasStrictAPISchema, fpFormGood.Findings)
		}
	})

	t.Run("openapi3_exact_locations_pass", func(t *testing.T) {
		exact := `openapi: "3.0.3"
info:
  title: Exact
  version: "1.0"
servers:
  - url: https://api.example.test
paths:
  /orders/{id}:
    get:
      security:
        - bearerAuth: []
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
            pattern: "^[0-9]+$"
        - name: filter
          in: query
          schema:
            type: string
            enum: [active, archived]
        - name: X-Trace
          in: header
          schema:
            type: string
            pattern: "^[a-f0-9]+$"
        - name: sid
          in: cookie
          schema:
            type: string
            pattern: "^[a-f0-9]+$"
      responses:
        "200":
          description: ok
`
		fp, _ := scanner.ScanFileBytes("api/exact.yaml", []byte(exact), pol, nil)
		if !fp.Hardening.HasStrictAPISchema || hasActiveAPIFinding(fp) {
			t.Fatalf("expected exact OpenAPI 3.x locations to pass strict check, got strict=%v findings=%+v", fp.Hardening.HasStrictAPISchema, fp.Findings)
		}
	})
}
