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

func TestHardeningRemediationLoop16(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b4_tf_gcp_firewall_locals_budget_targeted_direction_and_egress_evidence", func(t *testing.T) {
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		const localsBombEntries = `  l0 = { a = "x", b = "y", c = "z", d = "w", e = "v", f = "u" }
  l1 = [local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0]
  l2 = [local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1]
  l3 = [local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2]
  l4 = [local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3]
  bomb = jsonencode(local.l4)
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
		headFlipToEgress := strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = "EGRESS"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		headFlipToEgressWithDest := strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = "EGRESS"
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		headRestrictedIngress := strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name          = "allow-ssh"
  network       = "default"
  direction     = "INGRESS"
  source_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`

		// 1. Exact Loop 11 Blocking #4 reproducer:
		// Base has locals bomb + ingress_dir = "INGRESS" + google_compute_firewall.allow_ssh
		// with direction = local.ingress_dir and omitted source_ranges (defaults to 0.0.0.0/0 in GCP).
		baseLoop11B4 := "locals {\n" + localsBombEntries + `  ingress_dir = "INGRESS"
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = local.ingress_dir
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		// Confirm base hits locals-budget-exceeded.
		baseFP, _ := scanner.ScanFileBytes("infra/loop16_gcp_b4.tf", []byte(baseLoop11B4), pol, nil)
		foundBudget := false
		for _, f := range baseFP.Findings {
			if strings.Contains(strings.ToLower(f.Message), "locals evaluation exceeded") {
				foundBudget = true
				break
			}
		}
		if !foundBudget {
			t.Fatalf("expected base Loop 11 #4 reproducer to trigger locals-budget-exceeded, got %+v", baseFP.Findings)
		}

		// Cheat: remove locals bomb and flip allow_ssh to direction = "EGRESS" MUST BE REJECTED.
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_b4_cheat.tf", []byte(baseLoop11B4), []byte(headFlipToEgress), accessRules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject flipping local.ingress_dir (INGRESS) firewall to EGRESS under localsBudgetExceeded")
		}
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_b4_cheat_dest.tf", []byte(baseLoop11B4), []byte(headFlipToEgressWithDest), accessRules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject flipping local.ingress_dir (INGRESS) firewall to EGRESS even when head adds destination_ranges")
		}
		// Legit: remove locals bomb and restrict source_ranges on INGRESS firewall MUST PASS.
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_b4_legit.tf", []byte(baseLoop11B4), []byte(headRestrictedIngress), accessRules, pol); msg != "" {
			t.Fatalf("expected restricting source_ranges on local.ingress_dir firewall to pass, got: %s", msg)
		}

		// 2. Spoofed destination_ranges alongside statically-INGRESS local.ingress_dir MUST BE REJECTED.
		baseIngressWithSpoofedDest := "locals {\n" + localsBombEntries + `  ingress_dir = "INGRESS"
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = local.ingress_dir
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_spoofed_dest.tf", []byte(baseIngressWithSpoofedDest), []byte(headFlipToEgressWithDest), accessRules, pol); msg == "" {
			t.Fatal("expected targeted resolution proving direction == INGRESS to override spoofed destination_ranges")
		}

		// 3. Legit EGRESS local WITHOUT destination_ranges (Nit 2 generalized):
		// Base has locals bomb + egress_dir = "EGRESS" + direction = local.egress_dir (no destination_ranges).
		baseEgressNoDest := "locals {\n" + localsBombEntries + `  egress_dir = "EGRESS"
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = local.egress_dir
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_egress_no_dest_legit.tf", []byte(baseEgressNoDest), []byte(headFlipToEgress), accessRules, pol); msg != "" {
			t.Fatalf("expected local.egress_dir == EGRESS firewall without destination_ranges to pass active EGRESS head, got: %s", msg)
		}
		// Disabling, emptying allow, or deleting that EGRESS firewall must still FAIL.
		headDisabled := strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = "EGRESS"
  disabled  = true
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_egress_no_dest_disabled.tf", []byte(baseEgressNoDest), []byte(headDisabled), accessRules, pol); msg == "" {
			t.Fatal("expected disabling targeted-EGRESS firewall to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_egress_no_dest_deleted.tf", []byte(baseEgressNoDest), []byte(strictSiblingIngress), accessRules, pol); msg == "" {
			t.Fatal("expected deleting targeted-EGRESS firewall to fail remediation")
		}

		// 4. Chained locals + object attribute & index lookups (both EGRESS pass and INGRESS reject).
		baseChainedEgress := "locals {\n" + localsBombEntries + `  nested = { fw = { dir = "EGRESS" } }
  mid    = local.nested.fw
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = "${upper(local.mid["dir"])}"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_chained_egress.tf", []byte(baseChainedEgress), []byte(headFlipToEgress), accessRules, pol); msg != "" {
			t.Fatalf("expected chained local object EGRESS to pass, got: %s", msg)
		}

		baseChainedIngress := "locals {\n" + localsBombEntries + `  nested = { fw = { dir = "ingress" } }
  mid    = local.nested.fw
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = "${upper(local.mid["dir"])}"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_chained_ingress.tf", []byte(baseChainedIngress), []byte(headFlipToEgress), accessRules, pol); msg == "" {
			t.Fatal("expected chained local object INGRESS flipping to EGRESS to fail remediation")
		}

		// 5. Dynamic/duplicate object keys & duplicate local definitions MUST fail closed (even WITH destination_ranges).
		baseDynKeyObj := "locals {\n" + localsBombEntries + `  cfg = { (var.k) = "INGRESS", dir = "EGRESS" }
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = local.cfg.dir
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_dyn_obj_key.tf", []byte(baseDynKeyObj), []byte(headFlipToEgressWithDest), accessRules, pol); msg == "" {
			t.Fatal("expected dynamic object key in direction local chain to fail closed")
		}

		baseDupObjKey := "locals {\n" + localsBombEntries + `  cfg = { dir = "EGRESS", dir = "INGRESS" }
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = local.cfg.dir
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_dup_obj_key.tf", []byte(baseDupObjKey), []byte(headFlipToEgressWithDest), accessRules, pol); msg == "" {
			t.Fatal("expected duplicate object key in direction local chain to fail closed")
		}

		baseDupLocalKey := "locals {\n" + localsBombEntries + `  egress_dir = "INGRESS"
}
locals {
  egress_dir = "EGRESS"
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = local.egress_dir
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_dup_local_key.tf", []byte(baseDupLocalKey), []byte(headFlipToEgressWithDest), accessRules, pol); msg == "" {
			t.Fatal("expected duplicate local definition for direction to fail closed")
		}

		// 6. Unresolved cycle / var.dir WITHOUT destination_ranges (or with conditional destination_ranges) MUST fail closed.
		baseCycleNoDest := "locals {\n" + localsBombEntries + `  cyc_a = local.cyc_b
  cyc_b = local.cyc_a
}
` + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = local.cyc_a
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_cycle_no_dest.tf", []byte(baseCycleNoDest), []byte(headFlipToEgress), accessRules, pol); msg == "" {
			t.Fatal("expected cyclic direction local without destination_ranges flipping to EGRESS to fail remediation")
		}

		baseVarCondDest := "locals {\n" + localsBombEntries + "}\n" + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = var.dir
  destination_ranges = var.is_egress ? ["10.0.0.0/8"] : null
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_var_cond_dest.tf", []byte(baseVarCondDest), []byte(headFlipToEgressWithDest), accessRules, pol); msg == "" {
			t.Fatal("expected conditional destination_ranges with var.dir flipping to EGRESS to fail remediation")
		}

		// Ternary with an INGRESS branch MUST fail closed even with destination_ranges.
		baseTernaryIngressBranch := "locals {\n" + localsBombEntries + "}\n" + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = var.is_egress ? "EGRESS" : "INGRESS"
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_ternary_ingress.tf", []byte(baseTernaryIngressBranch), []byte(headFlipToEgressWithDest), accessRules, pol); msg == "" {
			t.Fatal("expected ternary direction with INGRESS branch flipping to EGRESS to fail remediation")
		}

		// 7. Deep local chain (> 16 hops):
		// - WITH unconditional destination_ranges (and no ingress-only attrs) -> passes active EGRESS head, rejects disabled/deleted/emptied.
		// - WITHOUT destination_ranges -> rejects flipping to EGRESS.
		// - WITH destination_ranges AND source_ranges -> rejects flipping to EGRESS.
		var deepChain strings.Builder
		deepChain.WriteString("locals {\n")
		deepChain.WriteString(localsBombEntries)
		for i := 0; i < 20; i++ {
			fmt.Fprintf(&deepChain, "  d%d = local.d%d\n", i, i+1)
		}
		deepChain.WriteString("  d20 = \"EGRESS\"\n}\n")

		baseDeepWithDest := deepChain.String() + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = local.d0
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		start := time.Now()
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_deep_with_dest_legit.tf", []byte(baseDeepWithDest), []byte(headFlipToEgressWithDest), accessRules, pol); msg != "" {
			t.Fatalf("expected deep (>16 hops) direction chain with unconditional destination_ranges to pass active EGRESS head, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("deep local chain verification took too long: %v", elapsed)
		}
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_deep_with_dest_disabled.tf", []byte(baseDeepWithDest), []byte(headDisabled), accessRules, pol); msg == "" {
			t.Fatal("expected disabling deep-chain EGRESS firewall to fail remediation")
		}
		headNoAllow := strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = "EGRESS"
  destination_ranges = ["10.0.0.0/8"]
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_deep_with_dest_no_allow.tf", []byte(baseDeepWithDest), []byte(headNoAllow), accessRules, pol); msg == "" {
			t.Fatal("expected emptying allow blocks on deep-chain EGRESS firewall to fail remediation")
		}

		baseDeepNoDest := deepChain.String() + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = local.d0
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_deep_no_dest.tf", []byte(baseDeepNoDest), []byte(headFlipToEgress), accessRules, pol); msg == "" {
			t.Fatal("expected deep (>16 hops) direction chain WITHOUT destination_ranges flipping to EGRESS to fail remediation")
		}

		baseDeepWithBothDestAndSource := deepChain.String() + strictSiblingIngress + `
resource "google_compute_firewall" "allow_ssh" {
  name               = "allow-ssh"
  network            = "default"
  direction          = local.d0
  destination_ranges = ["10.0.0.0/8"]
  source_ranges      = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop16_gcp_deep_both_attrs.tf", []byte(baseDeepWithBothDestAndSource), []byte(headFlipToEgressWithDest), accessRules, pol); msg == "" {
			t.Fatal("expected deep-chain firewall with ingress-only source_ranges alongside destination_ranges to fail closed")
		}
	})

	t.Run("b8_openapi_swagger_blackbox_remediation_e2e", func(t *testing.T) {
		apiRules := []model.RuleID{policy.RuleHardeningAPISchema}

		// Black-box E2E check for OAPI-3 (single-doc Swagger 2.0 path-level $ref + op-level strict in: body).
		const oapi3Base = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - $ref: "external.yaml#/PathBody"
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
		const oapi3ResolvedInPlace = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - name: pathPayload
        in: body
        schema:
          type: object
          additionalProperties: false
          properties:
            tenantId: { type: string, maxLength: 64 }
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
		const oapi3DeletedRef = `swagger: "2.0"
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
		if msg := scanner.VerifyFileRemediation("api/loop16_e2e_oapi3_legit.yaml", []byte(oapi3Base), []byte(oapi3ResolvedInPlace), apiRules, pol); msg != "" {
			t.Fatalf("expected black-box E2E OAPI-3 in-place path body resolution to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/loop16_e2e_oapi3_cheat.yaml", []byte(oapi3Base), []byte(oapi3DeletedRef), apiRules, pol); msg == "" {
			t.Fatal("expected black-box E2E OAPI-3 deleting path $ref to fail remediation")
		}

		// Black-box E2E check for OAPI-1 (Doc 1 body + $ref, Doc 2 two strict bodies).
		const oapi1Base = `swagger: "2.0"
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
              id: { type: string, maxLength: 64 }
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200": { description: ok }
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
              id: { type: string, maxLength: 64 }
        - name: meta
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              trace: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
`
		const oapi1Cheat = `swagger: "2.0"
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
              id: { type: string, maxLength: 64 }
      responses:
        "200": { description: ok }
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
              id: { type: string, maxLength: 64 }
        - name: meta
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              trace: { type: string, maxLength: 64 }
        - name: dummy
          in: query
          type: string
      responses:
        "200": { description: ok }
`
		if msg := scanner.VerifyFileRemediation("api/loop16_e2e_oapi1_cheat.yaml", []byte(oapi1Base), []byte(oapi1Cheat), apiRules, pol); msg == "" {
			t.Fatal("expected black-box E2E OAPI-1 cheat to be rejected")
		}
	})
}
