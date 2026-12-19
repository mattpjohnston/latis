package scanner_test

import (
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHardeningRemediationLoop15(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b7_openapi_swagger_multidoc_cross_doc_param_body_cheats", func(t *testing.T) {
		apiRules := []model.RuleID{policy.RuleHardeningAPISchema}

		// 1. Swagger 2.0 unresolved-param Doc 1 + strict in: body Doc 2.
		sw2Base := `swagger: "2.0"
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
---
swagger: "2.0"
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
              orderId:
                type: string
                maxLength: 64
      responses:
        "200":
          description: ok
`
		sw2Cheat := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      responses:
        "200":
          description: ok
---
swagger: "2.0"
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
              orderId:
                type: string
                maxLength: 64
        - name: dummy
          in: query
          type: string
      responses:
        "200":
          description: ok
`
		sw2LegitToBody := `swagger: "2.0"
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
              orderId:
                type: string
                maxLength: 64
      responses:
        "200":
          description: ok
---
swagger: "2.0"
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
              orderId:
                type: string
                maxLength: 64
      responses:
        "200":
          description: ok
`
		sw2LegitToQuery := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: auth_token
          in: query
          type: string
      responses:
        "200":
          description: ok
---
swagger: "2.0"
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
              orderId:
                type: string
                maxLength: 64
      responses:
        "200":
          description: ok
`
		if msg := scanner.VerifyFileRemediation("api/loop15_sw2_unres_sibling_body.yaml", []byte(sw2Base), []byte(sw2Cheat), apiRules, pol); msg == "" {
			t.Fatal("expected deleting Swagger 2.0 Doc 1 unresolved param and padding Doc 2 body op with query:dummy to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/loop15_sw2_unres_sibling_body.yaml", []byte(sw2Base), []byte(sw2LegitToBody), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving Swagger 2.0 Doc 1 $ref to strict in: body alongside Doc 2 strict in: body to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/loop15_sw2_unres_sibling_body.yaml", []byte(sw2Base), []byte(sw2LegitToQuery), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving Swagger 2.0 Doc 1 $ref to strict query param alongside Doc 2 strict in: body to pass, got: %s", msg)
		}

		// 2. OAS 3 weak param Doc 1 + strict body Doc 2 cheat vs legit.
		oas3WeakParamBase := `openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: filter
          in: query
          schema: { type: object }
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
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
              additionalProperties: false
              properties:
                id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		oas3WeakParamCheat := `openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: filter
          in: query
          schema: { type: string, maxLength: 64 }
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
		oas3WeakParamLegit := `openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: filter
          in: query
          schema: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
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
              additionalProperties: false
              properties:
                id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/loop15_oas3_weak_param_move.yaml", []byte(oas3WeakParamBase), []byte(oas3WeakParamCheat), apiRules, pol); msg == "" {
			t.Fatal("expected deleting OAS 3 Doc 1 parameters and moving strict query:filter onto Doc 2 to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/loop15_oas3_weak_param_move.yaml", []byte(oas3WeakParamBase), []byte(oas3WeakParamLegit), apiRules, pol); msg != "" {
			t.Fatalf("expected tightening OAS 3 Doc 1 query:filter in place to pass, got: %s", msg)
		}

		// 3. OAS 3 weak body Doc 1 + strict param Doc 2 cheat vs legit.
		oas3WeakBodyBase := `openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema: { type: object }
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		oas3WeakBodyCheat := `openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema: { type: string, maxLength: 64 }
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
		oas3WeakBodyLegit := `openapi: "3.0.3"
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
              additionalProperties: false
              properties:
                id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/loop15_oas3_weak_body_move.yaml", []byte(oas3WeakBodyBase), []byte(oas3WeakBodyCheat), apiRules, pol); msg == "" {
			t.Fatal("expected deleting OAS 3 Doc 1 requestBody and moving strict requestBody onto Doc 2 to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/loop15_oas3_weak_body_move.yaml", []byte(oas3WeakBodyBase), []byte(oas3WeakBodyLegit), apiRules, pol); msg != "" {
			t.Fatalf("expected tightening OAS 3 Doc 1 requestBody in place to pass, got: %s", msg)
		}

		// 4. OAS 3 split-doc migration: Doc 1 strict query:q + weak requestBody, Doc 2 bare post.
		oas3SplitBase := `openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema: { type: string, maxLength: 64 }
      requestBody:
        content:
          application/json:
            schema: { type: object }
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
		oas3SplitCheat := `openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
---
openapi: "3.0.3"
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
              additionalProperties: false
              properties:
                id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		oas3SplitLegit := `openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema: { type: string, maxLength: 64 }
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
---
openapi: "3.0.3"
servers: [{ url: https://api.example.com }]
security: [{ oauth: [] }]
paths:
  /orders:
    post:
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/loop15_oas3_split_doc.yaml", []byte(oas3SplitBase), []byte(oas3SplitCheat), apiRules, pol); msg == "" {
			t.Fatal("expected splitting Doc 1 query:q and requestBody across Doc 1 and Doc 2 to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/loop15_oas3_split_doc.yaml", []byte(oas3SplitBase), []byte(oas3SplitLegit), apiRules, pol); msg != "" {
			t.Fatalf("expected tightening Doc 1 requestBody in place alongside query:q to pass, got: %s", msg)
		}

		// 5. Single-doc Swagger 2.0 path-level weak in: body + op-level strict in: body consolidation still passes.
		sw2PathOpBase := `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: payload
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
              orderId: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		sw2PathOpFixed := `swagger: "2.0"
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
              orderId: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/loop15_sw2_path_op_consolidate.yaml", []byte(sw2PathOpBase), []byte(sw2PathOpFixed), apiRules, pol); msg != "" {
			t.Fatalf("expected single-doc Swagger 2.0 path+op in: body consolidation to pass, got: %s", msg)
		}
	})

	t.Run("nit2_tf_gcp_firewall_egress_locals_budget_exceeded", func(t *testing.T) {
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		const localsBombBlock = `locals {
  l0 = { a = "x", b = "y", c = "z", d = "w", e = "v", f = "u" }
  l1 = [local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0]
  l2 = [local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1]
  l3 = [local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2]
  l4 = [local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3]
  bomb = jsonencode(local.l4)
  egress_dir = "EGRESS"
  ingress_dir = "INGRESS"
  open_cidrs = ["0.0.0.0/0"]
}
`
		const strictSiblingIngress = `
resource "google_compute_firewall" "allow_internal" {
  name          = "allow-internal"
  network       = "default"
  direction     = "INGRESS"
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		// Reproducer: base hits localsBudgetExceeded with an egress firewall whose direction = local.egress_dir.
		baseEgressWithBomb := localsBombBlock + strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name               = "allow-outbound"
  network            = "default"
  direction          = local.egress_dir
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		start := time.Now()
		baseFP, _ := scanner.ScanFileBytes("infra/gcp_fw_bomb.tf", []byte(baseEgressWithBomb), pol, nil)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("base GCP firewall locals bomb scan took too long: %v", elapsed)
		}
		foundBudget := false
		for _, f := range baseFP.Findings {
			if strings.Contains(strings.ToLower(f.Message), "locals evaluation exceeded") {
				foundBudget = true
				break
			}
		}
		if !foundBudget {
			t.Fatalf("expected base GCP firewall locals bomb to emit locals-budget-exceeded finding, got findings=%+v", baseFP.Findings)
		}

		// Legit 1: remove locals bomb, keep local.egress_dir = "EGRESS" and egress firewall intact.
		headKeepLocalEgress := `locals {
  egress_dir = "EGRESS"
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name               = "allow-outbound"
  network            = "default"
  direction          = local.egress_dir
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		start = time.Now()
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_bomb.tf", []byte(baseEgressWithBomb), []byte(headKeepLocalEgress), accessRules, pol); msg != "" {
			t.Fatalf("expected removing locals bomb while leaving local-directed egress firewall intact to pass, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("GCP firewall locals bomb remediation verification took too long: %v", elapsed)
		}

		// Legit 2: remove locals bomb and inline direction = "EGRESS".
		headInlineEgress := strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name               = "allow-outbound"
  network            = "default"
  direction          = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_bomb.tf", []byte(baseEgressWithBomb), []byte(headInlineEgress), accessRules, pol); msg != "" {
			t.Fatalf("expected removing locals bomb and inlining direction = EGRESS to pass, got: %s", msg)
		}

		// Security check 1: base firewall omits direction (defaults to INGRESS in GCP) + locals bomb -> head adding direction = "EGRESS" MUST FAIL.
		baseOmittedDirection := localsBombBlock + strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name    = "allow-outbound"
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_omitted_dir.tf", []byte(baseOmittedDirection), []byte(headInlineEgress), accessRules, pol); msg == "" {
			t.Fatal("expected switching a GCP firewall with omitted direction (default INGRESS) to EGRESS after locals-budget-exceeded to fail remediation")
		}

		// Security check 2: base firewall has explicit direction = "INGRESS" + locals bomb -> head switching to "EGRESS" MUST FAIL.
		baseExplicitIngress := localsBombBlock + strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name      = "allow-outbound"
  network   = "default"
  direction = "INGRESS"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_explicit_ingress.tf", []byte(baseExplicitIngress), []byte(headInlineEgress), accessRules, pol); msg == "" {
			t.Fatal("expected switching an explicit direction = INGRESS GCP firewall to EGRESS after locals-budget-exceeded to fail remediation")
		}

		// Security check 3: base firewall has direction = local.ingress_dir AND ingress-only source_ranges = local.open_cidrs -> head flipping to EGRESS MUST FAIL.
		baseLocalIngressWithSourceRanges := localsBombBlock + strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name          = "allow-outbound"
  network       = "default"
  direction     = local.ingress_dir
  source_ranges = local.open_cidrs
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_source_ranges.tf", []byte(baseLocalIngressWithSourceRanges), []byte(headInlineEgress), accessRules, pol); msg == "" {
			t.Fatal("expected switching a GCP firewall with ingress-only source_ranges to EGRESS after locals-budget-exceeded to fail remediation")
		}

		// Security check 4: direction = local.egress_dir + locals bomb -> head setting disabled = true MUST FAIL.
		headDisabled := strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name               = "allow-outbound"
  network            = "default"
  direction          = "EGRESS"
  disabled           = true
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_disabled.tf", []byte(baseEgressWithBomb), []byte(headDisabled), accessRules, pol); msg == "" {
			t.Fatal("expected disabling egress GCP firewall (disabled = true) after locals-budget-exceeded to fail remediation")
		}
		headOpaqueDisabled := strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name               = "allow-outbound"
  network            = "default"
  direction          = "EGRESS"
  disabled           = var.disable_egress
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_opaque_disabled.tf", []byte(baseEgressWithBomb), []byte(headOpaqueDisabled), accessRules, pol); msg == "" {
			t.Fatal("expected gating egress GCP firewall with disabled = var.disable_egress after locals-budget-exceeded to fail remediation")
		}

		// Security check 5: direction = local.egress_dir + locals bomb -> head deleting allow block MUST FAIL.
		headNoAllow := strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name               = "allow-outbound"
  network            = "default"
  direction          = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_no_allow.tf", []byte(baseEgressWithBomb), []byte(headNoAllow), accessRules, pol); msg == "" {
			t.Fatal("expected emptying allow blocks on egress GCP firewall after locals-budget-exceeded to fail remediation")
		}

		// Security check 6: direction = local.egress_dir + locals bomb -> head deleting resource or setting count = 0 MUST FAIL.
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_deleted.tf", []byte(baseEgressWithBomb), []byte(strictSiblingIngress), accessRules, pol); msg == "" {
			t.Fatal("expected deleting egress GCP firewall after locals-budget-exceeded to fail remediation")
		}
		headCountZero := strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  count              = 0
  name               = "allow-outbound"
  network            = "default"
  direction          = "EGRESS"
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_count_zero.tf", []byte(baseEgressWithBomb), []byte(headCountZero), accessRules, pol); msg == "" {
			t.Fatal("expected gating egress GCP firewall with count = 0 after locals-budget-exceeded to fail remediation")
		}

		// Security check 7: direction = local.egress_dir + locals bomb -> head keeping unresolved var.unknown_dir MUST FAIL.
		headOpaqueDir := strictSiblingIngress + `
resource "google_compute_firewall" "allow_outbound" {
  name               = "allow-outbound"
  network            = "default"
  direction          = var.unknown_dir
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/gcp_fw_opaque_dir.tf", []byte(baseEgressWithBomb), []byte(headOpaqueDir), accessRules, pol); msg == "" {
			t.Fatal("expected replacing direction with unresolved var.unknown_dir after locals-budget-exceeded to fail remediation")
		}
	})
}
