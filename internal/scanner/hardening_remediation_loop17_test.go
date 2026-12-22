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

func TestHardeningRemediationLoop17(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b4_tf_gcp_firewall_targeted_list_index_and_string_funcs", func(t *testing.T) {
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
		headLiteralEgress := strictSiblingIngress + `
resource "google_compute_firewall" "egress" {
  name      = "egress"
  network   = "default"
  direction = "EGRESS"
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		headLiteralEgressWithDest := strictSiblingIngress + `
resource "google_compute_firewall" "egress" {
  name               = "egress"
  network            = "default"
  direction          = "EGRESS"
  destination_ranges = ["10.0.0.0/8"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		headDisabledEgress := strictSiblingIngress + `
resource "google_compute_firewall" "egress" {
  name      = "egress"
  network   = "default"
  direction = "EGRESS"
  disabled  = true
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`

		buildBase := func(extraLocals, dirExpr string, withDest bool) string {
			destAttr := ""
			if withDest {
				destAttr = "  destination_ranges = [\"10.0.0.0/8\"]\n"
			}
			return "locals {\n" + localsBombEntries + extraLocals + "}\n" + strictSiblingIngress + fmt.Sprintf(`
resource "google_compute_firewall" "egress" {
  name      = "egress"
  network   = "default"
  direction = %s
%s  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`, dirExpr, destAttr)
		}

		// 1. Valid EGRESS expressions under localsBudgetExceeded (NO destination_ranges) MUST PASS.
		egressCases := []struct {
			name        string
			extraLocals string
			dirExpr     string
		}{
			{
				name:    "b4_format_egress",
				dirExpr: `format("%s", "EGRESS")`,
			},
			{
				name:        "b4_local_dirs_index_0",
				extraLocals: "  dirs = [\"EGRESS\"]\n",
				dirExpr:     `local.dirs[0]`,
			},
			{
				name:    "b4_literal_tuple_index_0",
				dirExpr: `["EGRESS"][0]`,
			},
			{
				name:        "b4_nested_obj_list_arith_index",
				extraLocals: "  obj = { dirs = [\"EGRESS\", \"INGRESS\"] }\n",
				dirExpr:     `local.obj.dirs[1 - 1]`,
			},
			{
				name:        "b4_legacy_index_0",
				extraLocals: "  dirs = [\"EGRESS\"]\n",
				dirExpr:     `local.dirs.0`,
			},
			{
				name:        "b4_local_var_index",
				extraLocals: "  idx = 0\n  dirs = [\"EGRESS\"]\n",
				dirExpr:     `local.dirs[local.idx]`,
			},
			{
				name:        "b4_element_wrap_and_neg",
				extraLocals: "  dirs = [\"EGRESS\", \"INGRESS\"]\n",
				dirExpr:     `element(local.dirs, 2)`,
			},
			{
				name:        "b4_element_negative_index",
				extraLocals: "  dirs = [\"INGRESS\", \"EGRESS\"]\n",
				dirExpr:     `element(local.dirs, -1)`,
			},
			{
				name:        "b4_join_parts",
				extraLocals: "  parts = [\"EG\", \"RESS\"]\n",
				dirExpr:     `join("", local.parts)`,
			},
			{
				name:    "b4_template_interp_concat",
				dirExpr: `"${"EG"}RESS"`,
			},
			{
				name:        "b4_template_multi_local_interp",
				extraLocals: "  p = \"EG\"\n  s = \"RESS\"\n",
				dirExpr:     `"${local.p}${local.s}"`,
			},
			{
				name:    "b4_format_multi_verb",
				dirExpr: `format("%s%v", "EG", "RESS")`,
			},
			{
				name:    "b4_replace",
				dirExpr: `replace("INGRESS", "IN", "E")`,
			},
			{
				name:    "b4_substr_positive_len",
				dirExpr: `substr("XXEGRESSYY", 2, 6)`,
			},
			{
				name:    "b4_substr_neg_len",
				dirExpr: `substr("XXEGRESS", 2, -1)`,
			},
			{
				name:    "b4_trim_and_prefixes",
				dirExpr: `trim(trimprefix(trimsuffix("MY___EGRESS___RULE", "_RULE"), "MY_"), "_")`,
			},
			{
				name:    "b4_title",
				dirExpr: `title("egress")`,
			},
			{
				name:        "b4_coalesce",
				extraLocals: "  dirs = [\"EGRESS\"]\n",
				dirExpr:     `coalesce(null, "", local.dirs[0])`,
			},
			{
				name:        "b4_try_missing_key_fallback",
				extraLocals: "  obj = { other = \"INGRESS\" }\n  dirs = [\"EGRESS\"]\n",
				dirExpr:     `try(local.obj.missing, local.dirs[0])`,
			},
			{
				name:        "b4_lookup_found_and_default",
				extraLocals: "  cfg = { dir = \"EGRESS\" }\n",
				dirExpr:     `lookup(local.cfg, "dir", "INGRESS")`,
			},
			{
				name:        "b4_lookup_default",
				extraLocals: "  cfg = { other = \"INGRESS\" }\n",
				dirExpr:     `lookup(local.cfg, "dir", "EGRESS")`,
			},
			{
				name:        "b4_tostring_tolist",
				extraLocals: "  dirs = [\"EGRESS\"]\n",
				dirExpr:     `tostring(tolist(local.dirs)[0])`,
			},
		}

		for _, tc := range egressCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				base := buildBase(tc.extraLocals, tc.dirExpr, false)
				// Confirm base triggers locals-budget-exceeded.
				baseFP, _ := scanner.ScanFileBytes("infra/loop17_"+tc.name+".tf", []byte(base), pol, nil)
				foundBudget := false
				for _, f := range baseFP.Findings {
					if strings.Contains(strings.ToLower(f.Message), "locals evaluation exceeded") {
						foundBudget = true
						break
					}
				}
				if !foundBudget {
					t.Fatalf("%s: expected base fixture to trigger locals-budget-exceeded, got %+v", tc.name, baseFP.Findings)
				}

				if msg := scanner.VerifyFileRemediation("infra/loop17_"+tc.name+"_literal.tf", []byte(base), []byte(headLiteralEgress), accessRules, pol); msg != "" {
					t.Fatalf("%s: expected active EGRESS head to pass, got: %s", tc.name, msg)
				}
				// Disabling or deleting the EGRESS firewall must still be rejected.
				if msg := scanner.VerifyFileRemediation("infra/loop17_"+tc.name+"_disabled.tf", []byte(base), []byte(headDisabledEgress), accessRules, pol); msg == "" {
					t.Fatalf("%s: expected disabling EGRESS firewall to fail remediation", tc.name)
				}
				if msg := scanner.VerifyFileRemediation("infra/loop17_"+tc.name+"_deleted.tf", []byte(base), []byte(strictSiblingIngress), accessRules, pol); msg == "" {
					t.Fatalf("%s: expected deleting EGRESS firewall to fail remediation", tc.name)
				}
			})
		}

		// Also verify keeping `direction = format("%s", "EGRESS")` unchanged on head while removing the bomb passes.
		baseFormat := buildBase("", `format("%s", "EGRESS")`, false)
		headKeepFormat := strictSiblingIngress + `
resource "google_compute_firewall" "egress" {
  name      = "egress"
  network   = "default"
  direction = format("%s", "EGRESS")
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/loop17_keep_format_head.tf", []byte(baseFormat), []byte(headKeepFormat), accessRules, pol); msg != "" {
			t.Fatalf("expected keeping format(\"%%s\", \"EGRESS\") unchanged on head while removing bomb to pass, got: %s", msg)
		}

		// 2. INGRESS and fail-closed expressions MUST BE REJECTED when flipping to EGRESS (even with spoofed destination_ranges).
		rejectCases := []struct {
			name        string
			extraLocals string
			dirExpr     string
			withDest    bool
		}{
			{
				name:     "format_ingress_rejected",
				dirExpr:  `format("%s", "INGRESS")`,
				withDest: true,
			},
			{
				name:     "format_quoted_egress_not_egress",
				dirExpr:  `format("%q", "EGRESS")`,
				withDest: true,
			},
			{
				name:        "local_dirs_0_ingress_rejected",
				extraLocals: "  dirs = [\"INGRESS\"]\n",
				dirExpr:     `local.dirs[0]`,
				withDest:    true,
			},
			{
				name:        "legacy_index_ingress_rejected",
				extraLocals: "  dirs = [\"INGRESS\"]\n",
				dirExpr:     `local.dirs.0`,
				withDest:    true,
			},
			{
				name:        "element_ingress_rejected",
				extraLocals: "  dirs = [\"EGRESS\", \"INGRESS\"]\n",
				dirExpr:     `element(local.dirs, 1)`,
				withDest:    true,
			},
			{
				name:     "join_ingress_rejected",
				dirExpr:  `join("", ["IN", "GRESS"])`,
				withDest: true,
			},
			{
				name:     "template_ingress_rejected",
				dirExpr:  `"${"IN"}GRESS"`,
				withDest: true,
			},
			{
				name:        "oob_tuple_index_fail_closed",
				extraLocals: "  dirs = [\"EGRESS\"]\n",
				dirExpr:     `local.dirs[5]`,
				withDest:    true,
			},
			{
				name:        "neg_tuple_index_fail_closed",
				extraLocals: "  dirs = [\"EGRESS\"]\n",
				dirExpr:     `local.dirs[-1]`,
				withDest:    true,
			},
			{
				name:        "try_resolved_ingress_rejected",
				extraLocals: "  obj = { dir = \"INGRESS\" }\n",
				dirExpr:     `try(local.obj.dir, "EGRESS")`,
				withDest:    true,
			},
			{
				name:     "try_null_succeeds_as_null_rejected",
				dirExpr:  `try(null, "EGRESS")`,
				withDest: true,
			},
			{
				name:        "try_dup_obj_key_fail_closed",
				extraLocals: "  obj = { a = \"1\", a = \"2\" }\n",
				dirExpr:     `try(local.obj.missing, "EGRESS")`,
				withDest:    true,
			},
			{
				name:     "coalesce_dynamic_no_dest_rejected",
				dirExpr:  `coalesce(var.dir, "EGRESS")`,
				withDest: false,
			},
			{
				name:     "coalesce_dynamic_ingress_fallback_rejected",
				dirExpr:  `coalesce(var.dir, "INGRESS")`,
				withDest: true,
			},
			{
				name:     "replace_case_sensitive_ternary_rejected",
				dirExpr:  `replace(var.flag ? "EG" : "eg", "EG", "EGRESS")`,
				withDest: true,
			},
			{
				name:     "format_huge_width_dos_guard",
				dirExpr:  `format("%999999999s", "EGRESS")`,
				withDest: false,
			},
		}

		for _, tc := range rejectCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				base := buildBase(tc.extraLocals, tc.dirExpr, tc.withDest)
				head := headLiteralEgress
				if tc.withDest {
					head = headLiteralEgressWithDest
				}
				start := time.Now()
				msg := scanner.VerifyFileRemediation("infra/loop17_reject_"+tc.name+".tf", []byte(base), []byte(head), accessRules, pol)
				if elapsed := time.Since(start); elapsed > 5*time.Second {
					t.Fatalf("%s: verification took too long: %v", tc.name, elapsed)
				}
				if msg == "" {
					t.Fatalf("%s: expected VerifyFileRemediation to reject flipping %s to EGRESS", tc.name, tc.dirExpr)
				}
			})
		}
	})

	t.Run("b10_b11_b12_openapi_swagger_blackbox_e2e", func(t *testing.T) {
		apiRules := []model.RuleID{policy.RuleHardeningAPISchema}

		// B10 black-box E2E: cross-server contract migration rejected; reordered legit fix passes.
		const b10Base = `openapi: "3.0.3"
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
---
openapi: "3.0.3"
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
		const b10Cheat = `openapi: "3.0.3"
servers:
  - url: https://a.example.com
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
		const b10LegitReordered = `openapi: "3.0.3"
servers:
  - url: https://b.example.com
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
		if msg := scanner.VerifyFileRemediation("api/loop17_e2e_b10_cheat.yaml", []byte(b10Base), []byte(b10Cheat), apiRules, pol); msg == "" {
			t.Fatal("expected black-box E2E B10 cross-server contract migration to be rejected")
		}
		if msg := scanner.VerifyFileRemediation("api/loop17_e2e_b10_legit.yaml", []byte(b10Base), []byte(b10LegitReordered), apiRules, pol); msg != "" {
			t.Fatalf("expected black-box E2E B10 reordered tightening on a.example.com to pass, got: %s", msg)
		}

		// B11 black-box E2E: shadowed same-name path body rejected.
		const b11Base = `swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    parameters:
      - $ref: "external.yaml#/TenantQuery"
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
		const b11Cheat = `swagger: "2.0"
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
		if msg := scanner.VerifyFileRemediation("api/loop17_e2e_b11_cheat.yaml", []byte(b11Base), []byte(b11Cheat), apiRules, pol); msg == "" {
			t.Fatal("expected black-box E2E B11 shadowed same-name path body to be rejected")
		}

		// B12 black-box E2E: op-level $ref resolved via inherited path-level body accepted.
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
		const b12Legit = `swagger: "2.0"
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
		if msg := scanner.VerifyFileRemediation("api/loop17_e2e_b12_legit.yaml", []byte(b12Base), []byte(b12Legit), apiRules, pol); msg != "" {
			t.Fatalf("expected black-box E2E B12 inherited path-level body resolution to pass, got: %s", msg)
		}
	})
}
