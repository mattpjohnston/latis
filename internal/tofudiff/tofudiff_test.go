package tofudiff_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/testutil"
	"github.com/mattpjohnston/latis/internal/tofudiff"
)

func mustPlanJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal plan fixture: %v", err)
	}
	return b
}

func makeSinglePlan(rc ...map[string]any) map[string]any {
	return map[string]any{
		"format_version":    "1.2",
		"terraform_version": "1.13.13",
		"resource_changes":  rc,
	}
}

func makeResourceChange(addr, resType string, actions []string, before, after, afterUnknown map[string]any) map[string]any {
	if afterUnknown == nil {
		afterUnknown = map[string]any{}
	}
	return map[string]any{
		"address": addr,
		"mode":    "managed",
		"type":    resType,
		"name":    "target",
		"change": map[string]any{
			"actions":       actions,
			"before":        before,
			"after":         after,
			"after_unknown": afterUnknown,
		},
	}
}

func makeState(resources ...map[string]any) map[string]any {
	return map[string]any{
		"format_version":    "1.0",
		"terraform_version": "1.13.13",
		"values": map[string]any{
			"root_module": map[string]any{
				"resources": resources,
			},
		},
	}
}

func TestCompareTofuNetworkIngressContainment(t *testing.T) {
	t.Parallel()

	t.Run("aws_sg_narrowing_proven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_security_group.web", "aws_security_group", []string{"update"},
			map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"0.0.0.0/0"}}}},
			map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}}},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{LatisVersion: "test"})
		testutil.CheckRepair(t, res, "")
		if res.Outcome != model.OutcomeProven || !res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected proven/complete, got %+v", res)
		}
		if res.Obligation.Evidence.Kind != model.EvidenceReplayableObligation || res.Obligation.Method != model.MethodSymbolicContainment {
			t.Fatalf("unexpected obligation metadata: %+v", res.Obligation)
		}
	})

	t.Run("aws_sg_multi_prefix_union_covers_supernet", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_security_group.union", "aws_security_group", []string{"update"},
			map[string]any{"ingress": []any{
				map[string]any{"protocol": "tcp", "from_port": 80, "to_port": 100, "cidr_blocks": []any{"10.0.0.0/24", "10.0.1.0/24"}},
				map[string]any{"protocol": "tcp", "from_port": 101, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/23"}},
			}},
			map[string]any{"ingress": []any{
				map[string]any{"protocol": "tcp", "from_port": 80, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/23"}},
			}},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected union coverage proven, got %+v", res)
		}
	})

	t.Run("aws_sg_cidr_and_port_widening_disproven_with_reproducible_witness", func(t *testing.T) {
		t.Parallel()
		baseRules := []tofudiff.IngressRule{
			{Protocol: "tcp", FromPort: 443, ToPort: 443, Prefix: netip.MustParsePrefix("10.0.0.0/8")},
		}
		headRules := []tofudiff.IngressRule{
			{Protocol: "tcp", FromPort: 443, ToPort: 443, Prefix: netip.MustParsePrefix("0.0.0.0/0")},
		}
		plan := makeSinglePlan(makeResourceChange(
			"aws_security_group.web", "aws_security_group", []string{"update"},
			map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}}},
			map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"0.0.0.0/0"}}}},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("expected disproven/counterexample_found, got %+v", res)
		}
		ce := res.Counterexample
		if ce == nil || !ce.ReproducibleInEvaluator {
			t.Fatalf("expected reproducible counterexample, got %+v", ce)
		}
		if ce.Input["resource"] != "aws_security_group.web" || ce.Input["protocol"] != "tcp" || ce.Input["port"] != 443 {
			t.Fatalf("unexpected counterexample input: %+v", ce.Input)
		}
		witnessCIDR, ok := ce.Input["cidr"].(string)
		if !ok {
			t.Fatalf("missing cidr in counterexample: %+v", ce.Input)
		}
		wp := netip.MustParsePrefix(witnessCIDR)
		if tofudiff.AllowsIngress(baseRules, "tcp", 443, wp.Addr()) {
			t.Fatalf("witness %s port 443 should NOT be allowed by base", wp)
		}
		if !tofudiff.AllowsIngress(headRules, "tcp", 443, wp.Addr()) {
			t.Fatalf("witness %s port 443 MUST be allowed by head", wp)
		}
	})

	t.Run("aws_vpc_sg_ingress_rule_protocol_all_widening", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_vpc_security_group_ingress_rule.all", "aws_vpc_security_group_ingress_rule", []string{"update"},
			map[string]any{"ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "10.0.0.0/8"},
			map[string]any{"ip_protocol": "-1", "from_port": 0, "to_port": 0, "cidr_ipv4": "10.0.0.0/8"},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || res.Counterexample.Input["protocol"] != "all" {
			t.Fatalf("expected disproven all-protocol widening, got %+v", res)
		}
	})

	t.Run("google_compute_firewall_widened_ports_disproven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"google_compute_firewall.allow_app", "google_compute_firewall", []string{"update"},
			map[string]any{"direction": "INGRESS", "source_ranges": []any{"10.0.0.0/8"}, "allow": []any{map[string]any{"protocol": "tcp", "ports": []any{"8080"}}}},
			map[string]any{"direction": "INGRESS", "source_ranges": []any{"10.0.0.0/8"}, "allow": []any{map[string]any{"protocol": "tcp", "ports": []any{"8080-8090"}}}},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || res.Counterexample.Input["port"] != 8081 {
			t.Fatalf("expected disproven port 8081 witness, got %+v", res)
		}
	})

	t.Run("azurerm_nsg_deny_removed_disproven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"azurerm_network_security_rule.deny_ssh", "azurerm_network_security_rule", []string{"delete"},
			map[string]any{"direction": "Inbound", "access": "Deny", "protocol": "Tcp", "source_address_prefix": "*", "destination_port_range": "22"},
			nil,
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven {
			t.Fatalf("expected deleting Azure Deny rule to be disproven, got %+v", res)
		}
	})
}

func TestCompareTofuIAMPolicies(t *testing.T) {
	t.Parallel()

	t.Run("allow_narrowed_proven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_iam_policy.app", "aws_iam_policy", []string{"update"},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::app/*"}]}`},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::app/config.json"}]}`},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected narrowed IAM Allow to be proven, got %+v", res)
		}
	})

	t.Run("allow_widened_disproven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_iam_role_policy.app", "aws_iam_role_policy", []string{"update"},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::app/*"}]}`},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("expected widened IAM Allow to be disproven, got %+v", res)
		}
	})

	t.Run("dropped_condition_disproven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_s3_bucket_policy.logs", "aws_s3_bucket_policy", []string{"update"},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::logs/*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}]}`},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::logs/*"}]}`},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || !strings.Contains(res.Summary, "Condition") {
			t.Fatalf("expected dropped Condition to be disproven, got %+v", res)
		}
	})

	t.Run("removed_deny_disproven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_kms_key_policy.main", "aws_kms_key_policy", []string{"update"},
			map[string]any{"policy": `{"Statement":[{"Effect":"Deny","Principal":"*","Action":"kms:ScheduleKeyDeletion","Resource":"*"}]}`},
			map[string]any{"policy": `{"Statement":[]}`},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || !strings.Contains(res.Summary, "Deny") {
			t.Fatalf("expected removed Deny to be disproven, got %+v", res)
		}
	})

	t.Run("notaction_and_complex_condition_unknown", func(t *testing.T) {
		t.Parallel()
		planNotAction := makeSinglePlan(makeResourceChange(
			"aws_iam_user_policy.u", "aws_iam_user_policy", []string{"update"},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}`},
			nil,
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, planNotAction), tofudiff.Options{})
		if r1.Outcome != model.OutcomeUnknown || r1.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected NotAction to yield unknown/unsupported_semantics, got %+v", r1)
		}

		planCond := makeSinglePlan(makeResourceChange(
			"aws_iam_group_policy.g", "aws_iam_group_policy", []string{"update"},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-111"}}}]}`},
			map[string]any{"policy": `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-222"}}}]}`},
			nil,
		))
		r2 := tofudiff.ComparePlanBytes(mustPlanJSON(t, planCond), tofudiff.Options{})
		if r2.Outcome != model.OutcomeUnknown || r2.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected changed Condition value to yield unknown/unsupported_semantics, got %+v", r2)
		}
	})

	t.Run("deny_condition_replacement_unknown", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_iam_policy.deny_replace", "aws_iam_policy", []string{"update"},
			map[string]any{"policy": `{"Statement":[{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}`},
			map[string]any{"policy": `{"Statement":[{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalTag/env":"prod"}}}]}`},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected Deny condition replacement to yield unknown/unsupported_semantics, got %+v", res)
		}
	})
}

func TestCompareTofuPublicAccessEncryptionAndTLS(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		rc         map[string]any
		wantOut    model.CheckOutcome
		wantReason model.ReasonCode
	}{
		{
			name: "s3_public_access_block_weakened",
			rc: makeResourceChange(
				"aws_s3_bucket_public_access_block.data", "aws_s3_bucket_public_access_block", []string{"update"},
				map[string]any{"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true},
				map[string]any{"block_public_acls": true, "block_public_policy": false, "ignore_public_acls": true, "restrict_public_buckets": true},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "s3_public_acl_disproven",
			rc: makeResourceChange(
				"aws_s3_bucket_acl.assets", "aws_s3_bucket_acl", []string{"update"},
				map[string]any{"acl": "private"},
				map[string]any{"acl": "public-read"},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "db_publicly_accessible_disproven",
			rc: makeResourceChange(
				"aws_db_instance.main", "aws_db_instance", []string{"update"},
				map[string]any{"publicly_accessible": false, "storage_encrypted": true},
				map[string]any{"publicly_accessible": true, "storage_encrypted": true},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "rds_cluster_encryption_disabled_disproven",
			rc: makeResourceChange(
				"aws_rds_cluster.main", "aws_rds_cluster", []string{"update"},
				map[string]any{"publicly_accessible": false, "storage_encrypted": true},
				map[string]any{"publicly_accessible": false, "storage_encrypted": false},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "alb_tls_downgraded_disproven",
			rc: makeResourceChange(
				"aws_lb_listener.https", "aws_lb_listener", []string{"update"},
				map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06"},
				map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS-1-1-2017-01"},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "alb_tls_upgraded_pq_same_protocols_proven",
			rc: makeResourceChange(
				"aws_lb_listener.https", "aws_lb_listener", []string{"update"},
				map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06"},
				map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"},
				nil,
			),
			wantOut:    model.OutcomeProven,
			wantReason: model.ReasonNone,
		},
		{
			name: "alb_tls13_only_to_tls12_pq_disproven",
			rc: makeResourceChange(
				"aws_lb_listener.https", "aws_lb_listener", []string{"update"},
				map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS13-1-3-2021-06"},
				map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "alb_tls_incomparable_ext_unknown",
			rc: makeResourceChange(
				"aws_lb_listener.https", "aws_lb_listener", []string{"update"},
				map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06"},
				map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06"},
				nil,
			),
			wantOut:    model.OutcomeUnknown,
			wantReason: model.ReasonUnsupportedSemantics,
		},
		{
			name: "s3_acl_list_grantee_allusers_disproven",
			rc: makeResourceChange(
				"aws_s3_bucket_acl.list", "aws_s3_bucket_acl", []string{"update"},
				map[string]any{"acl": "private"},
				map[string]any{"access_control_policy": []any{map[string]any{
					"grant": []any{map[string]any{
						"permission": "READ",
						"grantee": []any{map[string]any{
							"uri": "http://acs.amazonaws.com/groups/global/AllUsers",
						}},
					}},
				}}},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "cloudfront_tls_downgraded_disproven",
			rc: makeResourceChange(
				"aws_cloudfront_distribution.cdn", "aws_cloudfront_distribution", []string{"update"},
				map[string]any{"viewer_certificate": []any{map[string]any{"minimum_protocol_version": "TLSv1.2_2021"}}},
				map[string]any{"viewer_certificate": []any{map[string]any{"minimum_protocol_version": "TLSv1.1_2016"}}},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "apigw_v2_tls_downgraded_disproven",
			rc: makeResourceChange(
				"aws_apigatewayv2_domain_name.api", "aws_apigatewayv2_domain_name", []string{"update"},
				map[string]any{"domain_name_configuration": []any{map[string]any{"security_policy": "TLS_1_2"}}},
				map[string]any{"domain_name_configuration": []any{map[string]any{"security_policy": "TLS_1_0"}}},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
		{
			name: "apigw_v1_unknown_tls_policy_unknown",
			rc: makeResourceChange(
				"aws_api_gateway_domain_name.api", "aws_api_gateway_domain_name", []string{"update"},
				map[string]any{"security_policy": "TLS_1_2"},
				map[string]any{"security_policy": "TLS_FUTURE_2099"},
				nil,
			),
			wantOut:    model.OutcomeUnknown,
			wantReason: model.ReasonUnsupportedSemantics,
		},
		{
			name: "azure_storage_tls_downgraded_disproven",
			rc: makeResourceChange(
				"azurerm_storage_account.sa", "azurerm_storage_account", []string{"update"},
				map[string]any{"min_tls_version": "TLS1_2"},
				map[string]any{"min_tls_version": "TLS1_0"},
				nil,
			),
			wantOut:    model.OutcomeDisproven,
			wantReason: model.ReasonCounterexampleFound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := tofudiff.ComparePlanBytes(mustPlanJSON(t, makeSinglePlan(tc.rc)), tofudiff.Options{})
			if res.Outcome != tc.wantOut || res.ReasonCode != tc.wantReason {
				t.Fatalf("%s: got (%s, %s), want (%s, %s) summary=%q", tc.name, res.Outcome, res.ReasonCode, tc.wantOut, tc.wantReason, res.Summary)
			}
		})
	}
}

func TestCompareTofuAfterUnknownFailClosed(t *testing.T) {
	t.Parallel()

	plan := makeSinglePlan(makeResourceChange(
		"aws_security_group.dyn", "aws_security_group", []string{"update"},
		map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}}},
		map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443}}},
		map[string]any{"ingress": []any{map[string]any{"cidr_blocks": true}}},
	))
	res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
	if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected unknown/incomplete_inputs for after_unknown security attr, got %+v", res)
	}
	if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "after_unknown:aws_security_group.dyn.ingress") {
		t.Fatalf("expected incomplete coverage and after_unknown entry, got %+v", res.Unsupported)
	}

	// Non-security after_unknown attributes (e.g. id, output) must not block proven outcome.
	benign := makeSinglePlan(makeResourceChange(
		"terraform_data.ok", "terraform_data", []string{"create"},
		nil,
		map[string]any{"input": "hello"},
		map[string]any{"id": true, "output": true},
	))
	benignRes := tofudiff.ComparePlanBytes(mustPlanJSON(t, benign), tofudiff.Options{})
	if benignRes.Outcome != model.OutcomeProven || !benignRes.Obligation.Coverage.CompleteForScope {
		t.Fatalf("expected terraform_data create with unknown id/output to be proven, got %+v", benignRes)
	}
}

func TestCompareTofuUnmodeledSecurityResourceUnknown(t *testing.T) {
	t.Parallel()

	plan := makeSinglePlan(makeResourceChange(
		"aws_wafv2_web_acl.edge", "aws_wafv2_web_acl", []string{"update"},
		map[string]any{"name": "edge", "default_action": "block"},
		map[string]any{"name": "edge", "default_action": "allow"},
		nil,
	))
	res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
	if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
		t.Fatalf("expected unknown/unsupported_semantics, got %+v", res)
	}
	if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "unmodeled_security_resource:aws_wafv2_web_acl") {
		t.Fatalf("expected incomplete coverage and unmodeled resource entry, got %+v", res)
	}
}

func TestCompareTofuUnmodeledResourcesFailClosed(t *testing.T) {
	t.Parallel()

	unmodeledCases := []struct {
		name    string
		rc      map[string]any
		wantKey string
	}{
		{
			name: "aws_redshift_cluster_public_and_unencrypted",
			rc: makeResourceChange(
				"aws_redshift_cluster.analytics", "aws_redshift_cluster", []string{"update"},
				map[string]any{"publicly_accessible": false, "encrypted": true},
				map[string]any{"publicly_accessible": true, "encrypted": false},
				nil,
			),
			wantKey: "unmodeled_security_resource:aws_redshift_cluster",
		},
		{
			name: "aws_sqs_queue_policy_change",
			rc: makeResourceChange(
				"aws_sqs_queue.jobs", "aws_sqs_queue", []string{"update"},
				map[string]any{"name": "jobs", "policy": ""},
				map[string]any{"name": "jobs", "policy": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sqs:*","Resource":"*"}]}`},
				nil,
			),
			wantKey: "unmodeled_security_resource:aws_sqs_queue",
		},
		{
			name: "aws_sns_topic_kms_removed",
			rc: makeResourceChange(
				"aws_sns_topic.alerts", "aws_sns_topic", []string{"update"},
				map[string]any{"name": "alerts", "kms_master_key_id": "alias/aws/sns"},
				map[string]any{"name": "alerts", "kms_master_key_id": ""},
				nil,
			),
			wantKey: "unmodeled_security_resource:aws_sns_topic",
		},
	}

	for _, tc := range unmodeledCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := tofudiff.ComparePlanBytes(mustPlanJSON(t, makeSinglePlan(tc.rc)), tofudiff.Options{})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
				t.Fatalf("%s: expected unknown/unsupported_semantics, got (%s, %s) summary=%q", tc.name, res.Outcome, res.ReasonCode, res.Summary)
			}
			if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, tc.wantKey) {
				t.Fatalf("%s: expected incomplete coverage containing %q, got complete=%t unsupported=%+v", tc.name, tc.wantKey, res.Obligation.Coverage.CompleteForScope, res.Unsupported)
			}
		})
	}

	t.Run("unchanged_unmodeled_resource_does_not_taint_proven_change", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(
			makeResourceChange(
				"aws_sqs_queue.unchanged", "aws_sqs_queue", []string{"no-op"},
				map[string]any{"name": "jobs"},
				map[string]any{"name": "jobs"},
				nil,
			),
			makeResourceChange(
				"aws_security_group.web", "aws_security_group", []string{"update"},
				map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"0.0.0.0/0"}}}},
				map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}}},
				nil,
			),
		)
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeProven || !res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected proven/complete when unmodeled resource is unchanged, got %+v", res)
		}
	})

	t.Run("known_benign_utility_resources_remain_proven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(
			makeResourceChange("terraform_data.d", "terraform_data", []string{"create"}, nil, map[string]any{"input": "a"}, map[string]any{"id": true}),
			makeResourceChange("null_resource.n", "null_resource", []string{"create"}, nil, map[string]any{"triggers": map[string]any{"k": "v"}}, nil),
			makeResourceChange("random_id.r", "random_id", []string{"create"}, nil, map[string]any{"byte_length": 8}, map[string]any{"hex": true}),
			makeResourceChange("time_sleep.s", "time_sleep", []string{"create"}, nil, map[string]any{"create_duration": "1s"}, nil),
			makeResourceChange("local_file.f", "local_file", []string{"create"}, nil, map[string]any{"filename": "out.txt"}, nil),
		)
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeProven || !res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected benign utility resources to stay proven/complete, got %+v", res)
		}
	})
}

func TestCompareTofuTwoPlansAndGitRange(t *testing.T) {
	t.Parallel()

	baseState := makeState(map[string]any{
		"address": "aws_db_instance.app",
		"mode":    "managed",
		"type":    "aws_db_instance",
		"name":    "app",
		"values":  map[string]any{"publicly_accessible": false, "storage_encrypted": true},
	})
	headState := makeState(map[string]any{
		"address": "aws_db_instance.app",
		"mode":    "managed",
		"type":    "aws_db_instance",
		"name":    "app",
		"values":  map[string]any{"publicly_accessible": true, "storage_encrypted": true},
	})

	res := tofudiff.CompareTwoPlanBytes(mustPlanJSON(t, baseState), mustPlanJSON(t, headState), tofudiff.Options{})
	if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound {
		t.Fatalf("expected two-plan disproven, got %+v", res)
	}

	repo := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "Latis Test")
	mustGit("config", "user.email", "test@example.invalid")
	planPath := filepath.Join(repo, "infra", "state.json")
	if err := os.MkdirAll(filepath.Dir(planPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(planPath, mustPlanJSON(t, baseState), 0o644); err != nil {
		t.Fatalf("write base state: %v", err)
	}
	mustGit("add", ".")
	mustGit("commit", "-m", "base")
	mustGit("checkout", "-b", "regress")
	if err := os.WriteFile(planPath, mustPlanJSON(t, headState), 0o644); err != nil {
		t.Fatalf("write head state: %v", err)
	}
	mustGit("add", ".")
	mustGit("commit", "-m", "regress")

	gitRes := tofudiff.EvaluateGitRange(t.Context(), tofudiff.RangeOptions{
		RepoRoot: repo,
		RelPath:  "infra/state.json",
		BaseSHA:  "main",
		HeadSHA:  "regress",
	})
	testutil.CheckRepair(t, gitRes, "reachable_violation", "proof tofu-diff", "--plan infra/state.json", "--repo", "--head")
	if gitRes.Outcome != model.OutcomeDisproven || gitRes.File != "infra/state.json" {
		t.Fatalf("expected git range disproven, got %+v", gitRes)
	}
}

func TestCompareTofuBinaryPlanGuardsAndOfflineRealTofu(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	fakePlan := filepath.Join(tmp, "team plan;$(id).tfplan")
	// Minimal ZIP header magic simulating a binary .tfplan.
	if err := os.WriteFile(fakePlan, []byte("PK\x03\x04dummy"), 0o600); err != nil {
		t.Fatalf("write fake tfplan: %v", err)
	}

	noExecRes := tofudiff.ComparePlanFile(fakePlan, tofudiff.Options{NoExec: true})
	testutil.CheckRepair(t, noExecRes, "solver_unknown", "--no-exec", "--plan '"+fakePlan+"'")
	if noExecRes.Outcome != model.OutcomeUnknown || noExecRes.ReasonCode != model.ReasonExecDisabled {
		t.Fatalf("expected unknown/exec_disabled under NoExec, got %+v", noExecRes)
	}

	missingRes := tofudiff.ComparePlanFile(fakePlan, tofudiff.Options{
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
	})
	if missingRes.Outcome != model.OutcomeUnknown || missingRes.ReasonCode != model.ReasonCheckerUnavailable {
		t.Fatalf("expected unknown/checker_unavailable when tofu missing, got %+v", missingRes)
	}

	injectedRes := tofudiff.ComparePlanFile(fakePlan, tofudiff.Options{
		LookPath: func(string) (string, error) { return "/fake/tofu", nil },
		ExecCmd: func(_ context.Context, binary, _ string, args ...string) ([]byte, error) {
			if binary != "/fake/tofu" || len(args) != 3 || args[0] != "show" || args[1] != "-json" {
				t.Fatalf("unexpected exec invocation: %s %v", binary, args)
			}
			if args[2] == fakePlan {
				t.Fatalf("expected private snapshot temp path instead of original %q to avoid TOCTOU", fakePlan)
			}
			return mustPlanJSON(t, makeSinglePlan(makeResourceChange(
				"terraform_data.injected", "terraform_data", []string{"create"},
				nil, map[string]any{"input": "ok"}, map[string]any{"id": true},
			))), nil
		},
	})
	if injectedRes.Outcome != model.OutcomeProven || !injectedRes.UsedExec || injectedRes.Obligation.Method != model.MethodWorkingDirCommand {
		t.Fatalf("expected injected binary plan proven with UsedExec=true, got %+v", injectedRes)
	}

	tofuBin, err := exec.LookPath("tofu")
	if err != nil {
		t.Skip("tofu binary not installed")
	}

	tfDir := filepath.Join(t.TempDir(), "offline-tf")
	if mkErr := os.MkdirAll(tfDir, 0o755); mkErr != nil {
		t.Fatalf("mkdir tfDir: %v", mkErr)
	}
	mainTF := `locals {
  greeting = "latis-offline"
}

resource "terraform_data" "example" {
  input = local.greeting
}
`
	if wErr := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte(mainTF), 0o600); wErr != nil {
		t.Fatalf("write main.tf: %v", wErr)
	}
	runTofu := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), tofuBin, append([]string{"-chdir=" + tfDir}, args...)...)
		if out, rErr := cmd.CombinedOutput(); rErr != nil {
			t.Fatalf("tofu %v failed: %v\n%s", args, rErr, out)
		}
	}
	runTofu("init", "-backend=false", "-no-color")
	runTofu("plan", "-out=offline.tfplan", "-no-color")

	realRes := tofudiff.ComparePlanFile(filepath.Join(tfDir, "offline.tfplan"), tofudiff.Options{
		Context:      t.Context(),
		LatisVersion: "test",
	})
	if realRes.Outcome != model.OutcomeProven || !realRes.UsedExec || realRes.ResourcesChecked != 1 {
		t.Fatalf("expected real offline tofu plan proven, got %+v", realRes)
	}
	text := tofudiff.RenderText(realRes)
	if !strings.Contains(text, "OpenTofu plan diff: PROVEN") {
		t.Fatalf("unexpected RenderText output:\n%s", text)
	}
}

func TestCompareTofuR1Regressions(t *testing.T) {
	t.Parallel()

	t.Run("icmp_type_wildcard_widening_disproven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_security_group.icmp", "aws_security_group", []string{"update"},
			map[string]any{"ingress": []any{map[string]any{"protocol": "icmp", "from_port": 8, "to_port": -1, "cidr_blocks": []any{"10.0.0.0/8"}}}},
			map[string]any{"ingress": []any{map[string]any{"protocol": "icmp", "from_port": -1, "to_port": -1, "cidr_blocks": []any{"10.0.0.0/8"}}}},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil {
			t.Fatalf("expected ICMP 8/-1 -> -1/-1 widening disproven, got %+v", res)
		}
		baseRules := []tofudiff.IngressRule{{Protocol: "icmp", IsICMP: true, ICMPType: 8, ICMPCode: -1, Prefix: netip.MustParsePrefix("10.0.0.0/8")}}
		headRules := []tofudiff.IngressRule{{Protocol: "icmp", IsICMP: true, ICMPType: -1, ICMPCode: -1, Prefix: netip.MustParsePrefix("10.0.0.0/8")}}
		wt := res.Counterexample.Input["icmp_type"].(int)
		wc := res.Counterexample.Input["icmp_code"].(int)
		wp := netip.MustParsePrefix(res.Counterexample.Input["cidr"].(string))
		if tofudiff.AllowsICMP(baseRules, "icmp", wt, wc, wp.Addr()) || !tofudiff.AllowsICMP(headRules, "icmp", wt, wc, wp.Addr()) {
			t.Fatalf("ICMP witness type=%d code=%d cidr=%s not reproducible", wt, wc, wp)
		}
	})

	t.Run("protocol_all_ignores_ports", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_security_group.all", "aws_security_group", []string{"update"},
			map[string]any{"ingress": []any{map[string]any{"protocol": "-1", "from_port": 80, "to_port": 80, "cidr_blocks": []any{"10.0.0.0/8"}}}},
			map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}}},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected protocol -1 to cover port 443 regardless of from/to_port, got %+v", res)
		}
	})

	t.Run("invalid_and_incomplete_plan_documents_fail_closed", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			raw    string
			reason model.ReasonCode
		}{
			{"errored_true", `{"format_version":"1.2","errored":true,"resource_changes":[]}`, model.ReasonIncompleteInputs},
			{"unsupported_major_version", `{"format_version":"2.0","resource_changes":[]}`, model.ReasonUnsupportedSemantics},
			{"version_only", `{"format_version":"1.2","terraform_version":"1.13.13"}`, model.ReasonIncompleteInputs},
			{"single_state_snapshot", `{"format_version":"1.0","values":{"root_module":{"resources":[]}}}`, model.ReasonIncompleteInputs},
		} {
			res := tofudiff.ComparePlanBytes([]byte(tc.raw), tofudiff.Options{})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != tc.reason || res.Obligation.Coverage.CompleteForScope {
				t.Fatalf("%s: got (%s, %s, complete=%t), want (unknown, %s, false)", tc.name, res.Outcome, res.ReasonCode, res.Obligation.Coverage.CompleteForScope, tc.reason)
			}
		}
	})

	t.Run("unknown_attributes_do_not_fabricate_counterexamples", func(t *testing.T) {
		t.Parallel()
		pab := makeSinglePlan(makeResourceChange(
			"aws_s3_bucket_public_access_block.b", "aws_s3_bucket_public_access_block", []string{"update"},
			map[string]any{"block_public_policy": true},
			map[string]any{},
			map[string]any{"block_public_policy": true},
		))
		iam := makeSinglePlan(makeResourceChange(
			"aws_iam_policy.p", "aws_iam_policy", []string{"update"},
			map[string]any{"policy": `{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`},
			map[string]any{},
			map[string]any{"policy": true},
		))
		for _, p := range []map[string]any{pab, iam} {
			res := tofudiff.ComparePlanBytes(mustPlanJSON(t, p), tofudiff.Options{})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || res.Counterexample != nil {
				t.Fatalf("expected unknown/incomplete_inputs with nil counterexample, got %+v", res)
			}
		}
	})

	t.Run("unmodeled_aws_instance_and_firewall_selectors_unknown", func(t *testing.T) {
		t.Parallel()
		inst := makeSinglePlan(makeResourceChange(
			"aws_instance.app", "aws_instance", []string{"update"},
			map[string]any{"instance_type": "t3.micro"},
			map[string]any{"instance_type": "t3.small"},
			nil,
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, inst), tofudiff.Options{})
		if r1.Outcome != model.OutcomeUnknown || r1.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected aws_instance change to yield unknown/unsupported_semantics, got %+v", r1)
		}

		fw := makeSinglePlan(makeResourceChange(
			"google_compute_firewall.fw", "google_compute_firewall", []string{"update"},
			map[string]any{"direction": "INGRESS", "target_tags": []any{"internal"}, "source_ranges": []any{"10.0.0.0/8"}, "allow": []any{map[string]any{"protocol": "tcp", "ports": []any{"443"}}}},
			map[string]any{"direction": "INGRESS", "target_tags": []any{"public"}, "source_ranges": []any{"10.0.0.0/8"}, "allow": []any{map[string]any{"protocol": "tcp", "ports": []any{"443"}}}},
			nil,
		))
		r2 := tofudiff.ComparePlanBytes(mustPlanJSON(t, fw), tofudiff.Options{})
		if r2.Outcome != model.OutcomeUnknown || r2.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected target_tags selector change to yield unknown/unsupported_semantics, got %+v", r2)
		}
	})

	t.Run("deposed_delete_preserves_current_instance", func(t *testing.T) {
		t.Parallel()
		base := makeState(map[string]any{
			"address": "aws_iam_policy.p",
			"mode":    "managed",
			"type":    "aws_iam_policy",
			"name":    "p",
			"values":  map[string]any{"policy": `{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`},
		})
		head := map[string]any{
			"format_version": "1.2",
			"planned_values": map[string]any{
				"root_module": map[string]any{
					"resources": []any{map[string]any{
						"address": "aws_iam_policy.p",
						"mode":    "managed",
						"type":    "aws_iam_policy",
						"name":    "p",
						"values":  map[string]any{"policy": `{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`},
					}},
				},
			},
			"resource_changes": []any{map[string]any{
				"address": "aws_iam_policy.p",
				"mode":    "managed",
				"type":    "aws_iam_policy",
				"name":    "p",
				"deposed": "deadbeef",
				"change": map[string]any{
					"actions": []any{"delete"},
					"before":  map[string]any{"policy": `{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`},
					"after":   nil,
				},
			}},
		}
		res := tofudiff.CompareTwoPlanBytes(mustPlanJSON(t, base), mustPlanJSON(t, head), tofudiff.Options{})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected deposed delete not to erase current object, got %+v", res)
		}
	})
}

func TestCompareTofuR2Regressions(t *testing.T) {
	t.Parallel()

	t.Run("azure_wildcard_protocol_still_checks_ports", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"azurerm_network_security_rule.star", "azurerm_network_security_rule", []string{"update"},
			map[string]any{"direction": "Inbound", "access": "Allow", "protocol": "*", "source_address_prefix": "10.0.0.0/8", "destination_port_range": "443"},
			map[string]any{"direction": "Inbound", "access": "Allow", "protocol": "*", "source_address_prefix": "10.0.0.0/8", "destination_port_range": "8443"},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || res.Counterexample == nil || res.Counterexample.Input["port"] != 8443 {
			t.Fatalf("expected Azure * protocol port 443->8443 disproven with port 8443, got %+v", res)
		}
	})

	t.Run("empty_resource_change_and_complete_false_rejected", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			raw  string
		}{
			{"empty_rc", `{"format_version":"1.2","resource_changes":[{}]}`},
			{"missing_change", `{"format_version":"1.2","resource_changes":[{"address":"terraform_data.x","type":"terraform_data"}]}`},
			{"complete_false", `{"format_version":"1.2","complete":false,"resource_changes":[]}`},
		} {
			res := tofudiff.ComparePlanBytes([]byte(tc.raw), tofudiff.Options{})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || res.Obligation.Coverage.CompleteForScope {
				t.Fatalf("%s: expected unknown/incomplete_inputs/incomplete, got %+v", tc.name, res)
			}
		}
	})

	t.Run("aws_lb_and_azure_asg_fail_closed_unknown", func(t *testing.T) {
		t.Parallel()
		lb := makeSinglePlan(makeResourceChange(
			"aws_lb.edge", "aws_lb", []string{"update"},
			map[string]any{"internal": true},
			map[string]any{"internal": false},
			nil,
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, lb), tofudiff.Options{})
		if r1.Outcome != model.OutcomeUnknown || r1.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected aws_lb internal flip to yield unknown/unsupported_semantics, got %+v", r1)
		}

		asg := makeSinglePlan(makeResourceChange(
			"azurerm_network_security_rule.asg", "azurerm_network_security_rule", []string{"update"},
			map[string]any{"direction": "Inbound", "access": "Allow", "protocol": "Tcp", "destination_application_security_group_ids": []any{"/asg/app"}, "destination_port_range": "443"},
			map[string]any{"direction": "Inbound", "access": "Allow", "protocol": "Tcp", "destination_application_security_group_ids": []any{"/asg/app"}, "destination_port_range": "80-443"},
			nil,
		))
		r2 := tofudiff.ComparePlanBytes(mustPlanJSON(t, asg), tofudiff.Options{})
		if r2.Outcome != model.OutcomeUnknown || r2.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected Azure ASG-scoped rule widening to yield unknown/unsupported_semantics, got %+v", r2)
		}
	})

	t.Run("elb_fs_2018_06_re_enables_legacy_tls_disproven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_lb_listener.https", "aws_lb_listener", []string{"update"},
			map[string]any{"ssl_policy": "ELBSecurityPolicy-TLS-1-2-2017-01"},
			map[string]any{"ssl_policy": "ELBSecurityPolicy-FS-2018-06"},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("expected TLS-1-2-2017-01 -> FS-2018-06 disproven, got %+v", res)
		}
	})

	t.Run("s3_acl_per_side_unknown_handling", func(t *testing.T) {
		t.Parallel()
		// Base is known public (acl=public-read); head acl is unknown while ACP has AllUsers -> must NOT claim private -> AllUsers.
		basePub := makeSinglePlan(makeResourceChange(
			"aws_s3_bucket_acl.b1", "aws_s3_bucket_acl", []string{"update"},
			map[string]any{"acl": "public-read"},
			map[string]any{"access_control_policy": []any{map[string]any{"grant": []any{map[string]any{"permission": "READ", "grantee": []any{map[string]any{"uri": "http://acs.amazonaws.com/groups/global/AllUsers"}}}}}}},
			map[string]any{"acl": true},
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, basePub), tofudiff.Options{})
		if r1.Outcome != model.OutcomeUnknown || r1.Counterexample != nil {
			t.Fatalf("expected known public base ACL with unknown head ACL to yield unknown/nil CE, got %+v", r1)
		}

		// Base is known private; head acl becomes public-read while head ACP is unknown -> MUST still be disproven.
		headPub := makeSinglePlan(makeResourceChange(
			"aws_s3_bucket_acl.b2", "aws_s3_bucket_acl", []string{"update"},
			map[string]any{"acl": "private"},
			map[string]any{"acl": "public-read"},
			map[string]any{"access_control_policy": true},
		))
		r2 := tofudiff.ComparePlanBytes(mustPlanJSON(t, headPub), tofudiff.Options{})
		if r2.Outcome != model.OutcomeDisproven || r2.Counterexample == nil {
			t.Fatalf("expected known private -> public-read with unknown head ACP to be disproven, got %+v", r2)
		}
	})
}

func TestCompareTofuGreptilePR51Regressions(t *testing.T) {
	t.Parallel()

	t.Run("obligation_carries_caller_supplied_rendered_plan_assumption", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"terraform_data.ok", "terraform_data", []string{"create"},
			nil, map[string]any{"input": "ok"}, map[string]any{"id": true},
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if !slices.Contains(res.Obligation.Assumptions, "caller_supplied_rendered_plan") {
			t.Fatalf("expected caller_supplied_rendered_plan assumption, got %+v", res.Obligation.Assumptions)
		}
	})

	t.Run("changed_policy_and_pab_targets_fail_closed_unknown", func(t *testing.T) {
		t.Parallel()
		iamTarget := makeSinglePlan(makeResourceChange(
			"aws_iam_role_policy.p", "aws_iam_role_policy", []string{"update"},
			map[string]any{"role": "app-role", "policy": `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`},
			map[string]any{"role": "admin-role", "policy": `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`},
			nil,
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, iamTarget), tofudiff.Options{})
		if r1.Outcome != model.OutcomeUnknown || r1.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected IAM role target change unknown/unsupported_semantics, got %+v", r1)
		}

		pabTarget := makeSinglePlan(makeResourceChange(
			"aws_s3_bucket_public_access_block.b", "aws_s3_bucket_public_access_block", []string{"update"},
			map[string]any{"bucket": "bucket-a", "block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true},
			map[string]any{"bucket": "bucket-b", "block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true},
			nil,
		))
		r2 := tofudiff.ComparePlanBytes(mustPlanJSON(t, pabTarget), tofudiff.Options{})
		if r2.Outcome != model.OutcomeUnknown || r2.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected PAB bucket target change unknown/unsupported_semantics, got %+v", r2)
		}
	})

	t.Run("s3_acl_and_grant_permission_lattice_disproven", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name   string
			before map[string]any
			after  map[string]any
		}{
			{
				name:   "public_read_to_public_read_write",
				before: map[string]any{"acl": "public-read"},
				after:  map[string]any{"acl": "public-read-write"},
			},
			{
				name: "authenticated_users_to_all_users",
				before: map[string]any{"access_control_policy": []any{map[string]any{"grant": []any{map[string]any{
					"permission": "READ",
					"grantee":    []any{map[string]any{"uri": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"}},
				}}}}},
				after: map[string]any{"access_control_policy": []any{map[string]any{"grant": []any{map[string]any{
					"permission": "READ",
					"grantee":    []any{map[string]any{"uri": "http://acs.amazonaws.com/groups/global/AllUsers"}},
				}}}}},
			},
			{
				name: "read_to_full_control",
				before: map[string]any{"access_control_policy": []any{map[string]any{"grant": []any{map[string]any{
					"permission": "READ",
					"grantee":    []any{map[string]any{"uri": "http://acs.amazonaws.com/groups/global/AllUsers"}},
				}}}}},
				after: map[string]any{"access_control_policy": []any{map[string]any{"grant": []any{map[string]any{
					"permission": "FULL_CONTROL",
					"grantee":    []any{map[string]any{"uri": "http://acs.amazonaws.com/groups/global/AllUsers"}},
				}}}}},
			},
		}
		for _, tc := range cases {
			plan := makeSinglePlan(makeResourceChange(
				"aws_s3_bucket_acl."+tc.name, "aws_s3_bucket_acl", []string{"update"},
				tc.before, tc.after, nil,
			))
			res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
			if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound || res.Counterexample == nil {
				t.Fatalf("%s: expected disproven/counterexample_found, got %+v", tc.name, res)
			}
		}
	})

	t.Run("cloudfront_viewer_protocol_policy_downgrade_disproven", func(t *testing.T) {
		t.Parallel()
		plan := makeSinglePlan(makeResourceChange(
			"aws_cloudfront_distribution.cdn", "aws_cloudfront_distribution", []string{"update"},
			map[string]any{
				"viewer_certificate":     []any{map[string]any{"minimum_protocol_version": "TLSv1.2_2021"}},
				"default_cache_behavior": []any{map[string]any{"viewer_protocol_policy": "redirect-to-https"}},
				"ordered_cache_behavior": []any{map[string]any{"path_pattern": "/api/*", "viewer_protocol_policy": "https-only"}},
			},
			map[string]any{
				"viewer_certificate":     []any{map[string]any{"minimum_protocol_version": "TLSv1.2_2021"}},
				"default_cache_behavior": []any{map[string]any{"viewer_protocol_policy": "allow-all"}},
				"ordered_cache_behavior": []any{map[string]any{"path_pattern": "/api/*", "viewer_protocol_policy": "https-only"}},
			},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("expected CloudFront viewer_protocol_policy downgrade disproven, got %+v", res)
		}
	})

	t.Run("binary_tfplan_bytes_respect_options_workdir", func(t *testing.T) {
		t.Parallel()
		wantDir := t.TempDir()
		var gotDir, gotPath string
		res := tofudiff.ComparePlanBytes([]byte("PK\x03\x04dummy"), tofudiff.Options{
			WorkDir:  wantDir,
			LookPath: func(string) (string, error) { return "/fake/tofu", nil },
			ExecCmd: func(_ context.Context, _ string, dir string, args ...string) ([]byte, error) {
				gotDir = dir
				gotPath = args[2]
				return mustPlanJSON(t, makeSinglePlan(makeResourceChange(
					"terraform_data.ok", "terraform_data", []string{"create"},
					nil, map[string]any{"input": "ok"}, map[string]any{"id": true},
				))), nil
			},
		})
		if res.Outcome != model.OutcomeProven || gotDir != wantDir || filepath.Dir(gotPath) == wantDir {
			t.Fatalf("expected proven with ExecCmd dir=%q and private temp file, got outcome=%s dir=%q path=%q", wantDir, res.Outcome, gotDir, gotPath)
		}
	})

	t.Run("forged_noop_action_labels_still_evaluated", func(t *testing.T) {
		t.Parallel()
		sg := makeSinglePlan(makeResourceChange(
			"aws_security_group.forged", "aws_security_group", []string{"no-op"},
			map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}}},
			map[string]any{"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"0.0.0.0/0"}}}},
			nil,
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, sg), tofudiff.Options{})
		if r1.Outcome != model.OutcomeDisproven {
			t.Fatalf("expected forged no-op SG widening disproven, got %+v", r1)
		}

		inst := makeSinglePlan(makeResourceChange(
			"aws_instance.forged", "aws_instance", []string{"read"},
			map[string]any{"instance_type": "t3.micro"},
			map[string]any{"instance_type": "t3.large"},
			nil,
		))
		r2 := tofudiff.ComparePlanBytes(mustPlanJSON(t, inst), tofudiff.Options{})
		if r2.Outcome != model.OutcomeUnknown || r2.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected forged read aws_instance change unknown/unsupported_semantics, got %+v", r2)
		}
	})

	t.Run("egress_rules_fail_closed_only_when_changed", func(t *testing.T) {
		t.Parallel()
		changed := makeSinglePlan(makeResourceChange(
			"aws_security_group.eg", "aws_security_group", []string{"update"},
			map[string]any{"egress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}}},
			map[string]any{"egress": []any{map[string]any{"protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": []any{"0.0.0.0/0"}}}},
			nil,
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, changed), tofudiff.Options{})
		if r1.Outcome != model.OutcomeUnknown || r1.ReasonCode != model.ReasonUnsupportedSemantics || !slices.Contains(r1.Unsupported, "egress_rules_unmodeled:aws_security_group.eg") {
			t.Fatalf("expected changed SG egress unknown/unsupported_semantics, got %+v", r1)
		}

		unchanged := makeSinglePlan(makeResourceChange(
			"aws_security_group.eg_same", "aws_security_group", []string{"update"},
			map[string]any{
				"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"0.0.0.0/0"}}},
				"egress":  []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}},
			},
			map[string]any{
				"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}},
				"egress":  []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": []any{"10.0.0.0/8"}}},
			},
			nil,
		))
		r2 := tofudiff.ComparePlanBytes(mustPlanJSON(t, unchanged), tofudiff.Options{})
		if r2.Outcome != model.OutcomeProven {
			t.Fatalf("expected unchanged SG egress with narrowed ingress proven, got %+v", r2)
		}
	})

	t.Run("iam_policy_version_change_or_unknown_fails_closed", func(t *testing.T) {
		t.Parallel()
		changedVer := makeSinglePlan(makeResourceChange(
			"aws_iam_policy.ver", "aws_iam_policy", []string{"update"},
			map[string]any{"policy": `{"Version":"2008-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`},
			map[string]any{"policy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`},
			nil,
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, changedVer), tofudiff.Options{})
		if r1.Outcome != model.OutcomeUnknown || r1.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected IAM Version change unknown/unsupported_semantics, got %+v", r1)
		}
	})

	t.Run("ingress_rule_budget_cap_exceeded", func(t *testing.T) {
		t.Parallel()
		blocks := make([]any, 0, tofudiff.MaxIngressRulesPerResource+1)
		for i := range tofudiff.MaxIngressRulesPerResource + 1 {
			blocks = append(blocks, map[string]any{
				"protocol":    "tcp",
				"from_port":   443,
				"to_port":     443,
				"cidr_blocks": []any{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24).String()},
			})
		}
		plan := makeSinglePlan(makeResourceChange(
			"aws_security_group.huge", "aws_security_group", []string{"create"},
			nil,
			map[string]any{"ingress": blocks},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted || res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected unknown/solver_budget_exhausted on >%d ingress rules, got %+v", tofudiff.MaxIngressRulesPerResource, res)
		}
	})

	t.Run("incomplete_state_resource_in_two_plan_mode_rejected", func(t *testing.T) {
		t.Parallel()
		badState := map[string]any{
			"format_version": "1.0",
			"values": map[string]any{
				"root_module": map[string]any{
					"resources": []any{map[string]any{"mode": "managed", "address": "aws_security_group.bad"}},
				},
			},
		}
		goodState := makeState(map[string]any{
			"address": "aws_security_group.ok",
			"mode":    "managed",
			"type":    "aws_security_group",
			"name":    "ok",
			"values":  map[string]any{"ingress": []any{}},
		})
		res := tofudiff.CompareTwoPlanBytes(mustPlanJSON(t, badState), mustPlanJSON(t, goodState), tofudiff.Options{})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs || res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected incomplete state resource rejected as unknown/incomplete_inputs, got %+v", res)
		}
	})
}

func TestCompareTofuR4Regressions(t *testing.T) {
	t.Parallel()

	t.Run("evaluate_git_range_fails_closed_on_changed_tf_and_sets_workdir", func(t *testing.T) {
		t.Parallel()
		repo := t.TempDir()
		mustGit := func(args ...string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		mustGit("init", "-b", "main")
		mustGit("config", "user.name", "Latis Test")
		mustGit("config", "user.email", "test@example.invalid")
		infraDir := filepath.Join(repo, "infra")
		if err := os.MkdirAll(infraDir, 0o755); err != nil {
			t.Fatalf("mkdir infra: %v", err)
		}
		planFile := filepath.Join(infraDir, "plan.tfplan")
		if err := os.WriteFile(planFile, []byte("PK\x03\x04base"), 0o600); err != nil {
			t.Fatalf("write base tfplan: %v", err)
		}
		mustGit("add", ".")
		mustGit("commit", "-m", "base binary plan")

		mustGit("checkout", "-b", "bin-update")
		if err := os.WriteFile(planFile, []byte("PK\x03\x04head"), 0o600); err != nil {
			t.Fatalf("write head tfplan: %v", err)
		}
		mustGit("add", ".")
		mustGit("commit", "-m", "head binary plan")

		var gotWorkDirs []string
		binRes := tofudiff.EvaluateGitRange(t.Context(), tofudiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "infra/plan.tfplan",
			BaseSHA:  "main",
			HeadSHA:  "bin-update",
			LookPath: func(string) (string, error) { return "/fake/tofu", nil },
			ExecCmd: func(_ context.Context, _ string, dir string, args ...string) ([]byte, error) {
				gotWorkDirs = append(gotWorkDirs, dir)
				return mustPlanJSON(t, makeState(map[string]any{
					"address": "terraform_data.ok",
					"mode":    "managed",
					"type":    "terraform_data",
					"name":    "ok",
					"values":  map[string]any{"input": "ok"},
				})), nil
			},
		})
		if binRes.Outcome != model.OutcomeProven || len(gotWorkDirs) != 2 || gotWorkDirs[0] != infraDir || gotWorkDirs[1] != infraDir {
			t.Fatalf("expected binary git range proven with WorkDir=%q, got outcome=%s dirs=%v err=%q", infraDir, binRes.Outcome, gotWorkDirs, binRes.Error)
		}

		mustGit("checkout", "-b", "tf-drift", "main")
		if err := os.WriteFile(filepath.Join(infraDir, "sg.tf"), []byte("# modified\n"), 0o600); err != nil {
			t.Fatalf("write sg.tf: %v", err)
		}
		mustGit("add", ".")
		mustGit("commit", "-m", "modify sg.tf")

		driftRes := tofudiff.EvaluateGitRange(t.Context(), tofudiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "infra/plan.tfplan",
			BaseSHA:  "main",
			HeadSHA:  "tf-drift",
		})
		if driftRes.Outcome != model.OutcomeUnknown || driftRes.ReasonCode != model.ReasonIncompleteInputs || !slices.Contains(driftRes.Unsupported, "committed_plan_unverified_against_iac_source_changes") {
			t.Fatalf("expected git range IaC drift unknown/incomplete_inputs, got %+v", driftRes)
		}
	})

	t.Run("cloudfront_removed_and_reordered_ordered_behaviors", func(t *testing.T) {
		t.Parallel()
		removed := makeSinglePlan(makeResourceChange(
			"aws_cloudfront_distribution.rem", "aws_cloudfront_distribution", []string{"update"},
			map[string]any{
				"default_cache_behavior": []any{map[string]any{"viewer_protocol_policy": "allow-all"}},
				"ordered_cache_behavior": []any{map[string]any{"path_pattern": "/api/*", "viewer_protocol_policy": "https-only"}},
			},
			map[string]any{
				"default_cache_behavior": []any{map[string]any{"viewer_protocol_policy": "allow-all"}},
				"ordered_cache_behavior": []any{},
			},
			nil,
		))
		r1 := tofudiff.ComparePlanBytes(mustPlanJSON(t, removed), tofudiff.Options{})
		if r1.Outcome != model.OutcomeDisproven || r1.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("expected removed https-only ordered behavior falling back to allow-all disproven, got %+v", r1)
		}

		reordered := makeSinglePlan(makeResourceChange(
			"aws_cloudfront_distribution.reord", "aws_cloudfront_distribution", []string{"update"},
			map[string]any{
				"default_cache_behavior": []any{map[string]any{"viewer_protocol_policy": "https-only"}},
				"ordered_cache_behavior": []any{
					map[string]any{"path_pattern": "/a/*", "viewer_protocol_policy": "https-only"},
					map[string]any{"path_pattern": "/b/*", "viewer_protocol_policy": "redirect-to-https"},
				},
			},
			map[string]any{
				"default_cache_behavior": []any{map[string]any{"viewer_protocol_policy": "https-only"}},
				"ordered_cache_behavior": []any{
					map[string]any{"path_pattern": "/b/*", "viewer_protocol_policy": "redirect-to-https"},
					map[string]any{"path_pattern": "/a/*", "viewer_protocol_policy": "https-only"},
				},
			},
			nil,
		))
		r2 := tofudiff.ComparePlanBytes(mustPlanJSON(t, reordered), tofudiff.Options{})
		if r2.Outcome != model.OutcomeUnknown || r2.ReasonCode != model.ReasonUnsupportedSemantics || !slices.Contains(r2.Unsupported, "cloudfront_ordered_behavior_reordered:aws_cloudfront_distribution.reord") {
			t.Fatalf("expected reordered ordered_cache_behavior unknown/unsupported_semantics, got %+v", r2)
		}
	})

	t.Run("gcp_cartesian_rule_cap_trips_before_full_allocation", func(t *testing.T) {
		t.Parallel()
		ports := make([]any, 0, 100)
		for i := range 100 {
			ports = append(ports, string(rune('0'+i/100))+string(rune('0'+(i/10)%10))+string(rune('0'+i%10)))
		}
		prefixes := make([]any, 0, 100)
		for i := range 100 {
			prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 0}), 24).String())
		}
		plan := makeSinglePlan(makeResourceChange(
			"google_compute_firewall.cartesian", "google_compute_firewall", []string{"create"},
			nil,
			map[string]any{
				"direction":     "INGRESS",
				"source_ranges": prefixes,
				"allow":         []any{map[string]any{"protocol": "tcp", "ports": ports}},
			},
			nil,
		))
		res := tofudiff.ComparePlanBytes(mustPlanJSON(t, plan), tofudiff.Options{})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted || res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected GCP 100x100 Cartesian product to trip solver_budget_exhausted, got %+v", res)
		}
	})
}
