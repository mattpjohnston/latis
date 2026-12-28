package tofudiff

import (
	"fmt"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
)

const (
	tlsProtoSSLv3 uint8 = 1 << iota
	tlsProto10
	tlsProto11
	tlsProto12
	tlsProto13
)

type tlsPolicyProfile struct {
	protocols uint8
	pq        bool
	fips      bool
	strength  int
	extTag    string
}

var (
	awsS3PublicAccessFlags = []string{
		"block_public_acls",
		"block_public_policy",
		"ignore_public_acls",
		"restrict_public_buckets",
	}

	awsLBTLSPolicyProfiles = map[string]tlsPolicyProfile{
		"ELBSecurityPolicy-2015-05":                  {protocols: tlsProto10 | tlsProto11 | tlsProto12, strength: 10},
		"ELBSecurityPolicy-TLS-1-0-2015-04":          {protocols: tlsProto10 | tlsProto11 | tlsProto12, strength: 10},
		"ELBSecurityPolicy-2016-08":                  {protocols: tlsProto10 | tlsProto11 | tlsProto12, strength: 15},
		"ELBSecurityPolicy-FS-1-1-2019-08":           {protocols: tlsProto11 | tlsProto12, strength: 20},
		"ELBSecurityPolicy-TLS-1-1-2017-01":          {protocols: tlsProto11 | tlsProto12, strength: 20},
		"ELBSecurityPolicy-TLS-1-2-2017-01":          {protocols: tlsProto12, strength: 30},
		"ELBSecurityPolicy-TLS-1-2-Ext-2018-06":      {protocols: tlsProto12, strength: 30, extTag: "ext-2018-06"},
		"ELBSecurityPolicy-FS-2018-06":               {protocols: tlsProto10 | tlsProto11 | tlsProto12, strength: 18},
		"ELBSecurityPolicy-FS-1-2-2019-08":           {protocols: tlsProto12, strength: 40},
		"ELBSecurityPolicy-FS-1-2-Res-2019-08":       {protocols: tlsProto12, strength: 45},
		"ELBSecurityPolicy-FS-1-2-Res-2020-10":       {protocols: tlsProto12, strength: 45},
		"ELBSecurityPolicy-TLS13-1-2-2021-06":        {protocols: tlsProto12 | tlsProto13, strength: 60},
		"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06":   {protocols: tlsProto12 | tlsProto13, strength: 60, extTag: "ext1"},
		"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06":   {protocols: tlsProto12 | tlsProto13, strength: 60, extTag: "ext2"},
		"ELBSecurityPolicy-TLS13-1-2-Res-2021-06":    {protocols: tlsProto12 | tlsProto13, strength: 65},
		"ELBSecurityPolicy-TLS13-1-3-2021-06":        {protocols: tlsProto13, strength: 70},
		"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04":   {protocols: tlsProto13, fips: true, strength: 75},
		"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09":     {protocols: tlsProto12 | tlsProto13, pq: true, strength: 60},
		"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09": {protocols: tlsProto12 | tlsProto13, pq: true, strength: 65},
		"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09":     {protocols: tlsProto13, pq: true, strength: 70},
	}

	cloudFrontTLSPolicyProfiles = map[string]tlsPolicyProfile{
		"SSLv3":        {protocols: tlsProtoSSLv3 | tlsProto10 | tlsProto11 | tlsProto12, strength: 0},
		"TLSv1":        {protocols: tlsProto10 | tlsProto11 | tlsProto12, strength: 10},
		"TLSv1_2016":   {protocols: tlsProto10 | tlsProto11 | tlsProto12, strength: 10},
		"TLSv1.1_2016": {protocols: tlsProto11 | tlsProto12, strength: 20},
		"TLSv1.2_2018": {protocols: tlsProto12 | tlsProto13, strength: 30},
		"TLSv1.2_2019": {protocols: tlsProto12 | tlsProto13, strength: 35},
		"TLSv1.2_2021": {protocols: tlsProto12 | tlsProto13, strength: 45},
		"TLSv1.2_2025": {protocols: tlsProto12 | tlsProto13, strength: 55},
	}

	apiGatewayTLSPolicyProfiles = map[string]tlsPolicyProfile{
		"TLS_1_0": {protocols: tlsProto10 | tlsProto11 | tlsProto12, strength: 10},
		"TLS_1_2": {protocols: tlsProto12 | tlsProto13, strength: 40},
		"TLS_1_3": {protocols: tlsProto13, strength: 70},
	}

	azureStorageTLSPolicyProfiles = map[string]tlsPolicyProfile{
		"TLS1_0": {protocols: tlsProto10 | tlsProto11 | tlsProto12, strength: 10},
		"TLS1_1": {protocols: tlsProto11 | tlsProto12, strength: 20},
		"TLS1_2": {protocols: tlsProto12 | tlsProto13, strength: 40},
		"TLS1_3": {protocols: tlsProto13, strength: 70},
	}

	knownS3ACLPublic = map[string]bool{
		"public-read":        true,
		"public-read-write":  true,
		"authenticated-read": true,
		"website":            true,
	}

	knownS3ACLSafe = map[string]bool{
		"private":                   true,
		"bucket-owner-read":         true,
		"bucket-owner-full-control": true,
		"aws-exec-read":             true,
		"log-delivery-write":        true,
	}
)

func comparePublicAccessBlock(pair resourcePair, st *diffState) {
	collectSecurityUnknowns(pair.Address, "head", pair.AfterUnknown, awsS3PublicAccessFlags, st)
	collectSecurityUnknowns(pair.Address, "base", pair.BaseUnknown, awsS3PublicAccessFlags, st)

	for _, flag := range awsS3PublicAccessFlags {
		// Never treat an absent unknown attribute as false.
		if hasUnknownAttr(pair.AfterUnknown, flag) || hasUnknownAttr(pair.BaseUnknown, flag) {
			continue
		}
		baseVal, hasBase := asBool(pair.Before[flag])
		headVal, _ := asBool(pair.After[flag])
		if (len(pair.Before) == 0 && !headVal) || (hasBase && baseVal && !headVal) {
			summary := fmt.Sprintf("S3 public access block weakened on %s: %s became false", pair.Address, flag)
			ce := &model.Counterexample{
				ObligationID: st.obligationID,
				Summary:      summary,
				Input: map[string]any{
					"resource":  pair.Address,
					"attribute": flag,
				},
				BaseResult:              "true",
				HeadResult:              "false",
				ReproducibleInEvaluator: true,
			}
			st.addRegression(Regression{
				Resource:  pair.Address,
				Type:      pair.Type,
				Category:  "public_access",
				Attribute: flag,
				BaseValue: "true",
				HeadValue: "false",
				Summary:   summary,
			}, ce)
			return
		}
	}
}

func isPublicS3ACLField(obj map[string]any, checkACL, checkACP bool) (public bool, unknownVal string, label string) {
	if obj == nil {
		return false, "", ""
	}
	if checkACL {
		if aclRaw, ok := asString(obj["acl"]); ok && strings.TrimSpace(aclRaw) != "" {
			acl := strings.ToLower(strings.TrimSpace(aclRaw))
			switch {
			case knownS3ACLPublic[acl]:
				return true, "", acl
			case knownS3ACLSafe[acl]:
			default:
				return false, aclRaw, ""
			}
		}
	}
	if checkACP {
		rawACP, hasACP := obj["access_control_policy"]
		if !hasACP || rawACP == nil {
			return false, "", ""
		}
		acps, acpOK := asMapSlice(rawACP)
		if !acpOK {
			return false, "invalid_access_control_policy_shape", ""
		}
		for _, acp := range acps {
			rawGrant, hasGrant := acp["grant"]
			if !hasGrant || rawGrant == nil {
				continue
			}
			grants, gOK := asMapSlice(rawGrant)
			if !gOK {
				return false, "invalid_grant_shape", ""
			}
			for _, g := range grants {
				rawGrantee, hasGrantee := g["grantee"]
				if !hasGrantee || rawGrantee == nil {
					continue
				}
				// AWS provider renders grantee as a list; also support single object shape.
				grantees, gtOK := asMapSlice(rawGrantee)
				if !gtOK {
					return false, "invalid_grantee_shape", ""
				}
				for _, grantee := range grantees {
					uri, _ := asString(grantee["uri"])
					if strings.Contains(uri, "AllUsers") || strings.Contains(uri, "AuthenticatedUsers") {
						return true, "", uri
					}
				}
			}
		}
	}
	return false, "", ""
}

func compareS3BucketACL(pair resourcePair, st *diffState) {
	attrs := []string{"acl", "access_control_policy"}
	collectSecurityUnknowns(pair.Address, "head", pair.AfterUnknown, attrs, st)
	collectSecurityUnknowns(pair.Address, "base", pair.BaseUnknown, attrs, st)

	baseUnkACL := hasUnknownAttr(pair.BaseUnknown, "acl")
	headUnkACL := hasUnknownAttr(pair.AfterUnknown, "acl")
	baseUnkACP := hasUnknownAttr(pair.BaseUnknown, "access_control_policy")
	headUnkACP := hasUnknownAttr(pair.AfterUnknown, "access_control_policy")

	baseACLPub, baseACLUnk, baseACLLabel := isPublicS3ACLField(pair.Before, !baseUnkACL, false)
	baseACPPub, baseACPUnk, baseACPLabel := isPublicS3ACLField(pair.Before, false, !baseUnkACP)
	headACLPub, headACLUnk, headACLLabel := isPublicS3ACLField(pair.After, !headUnkACL, false)
	headACPPub, headACPUnk, headACPLabel := isPublicS3ACLField(pair.After, false, !headUnkACP)

	for _, u := range []string{baseACLUnk, baseACPUnk, headACLUnk, headACPUnk} {
		if u != "" {
			st.addUnsupported("unknown_s3_acl:"+u, false)
		}
	}

	baseKnownPub := baseACLPub || baseACPPub
	baseLabel := baseACLLabel
	if baseLabel == "" {
		baseLabel = baseACPLabel
	}
	if baseLabel == "" {
		baseLabel = "private"
	}

	aclWidened := !headUnkACL && !baseUnkACL && headACLPub && !baseKnownPub && !baseUnkACP
	acpWidened := !headUnkACP && !baseUnkACP && headACPPub && !baseKnownPub && !baseUnkACL

	var headLabel string
	switch {
	case aclWidened:
		headLabel = headACLLabel
	case acpWidened:
		headLabel = headACPLabel
	default:
		return
	}

	summary := fmt.Sprintf("S3 bucket ACL became public on %s: %s -> %s", pair.Address, baseLabel, headLabel)
	ce := &model.Counterexample{
		ObligationID: st.obligationID,
		Summary:      summary,
		Input: map[string]any{
			"resource":  pair.Address,
			"attribute": "acl",
		},
		BaseResult:              baseLabel,
		HeadResult:              headLabel,
		ReproducibleInEvaluator: true,
	}
	st.addRegression(Regression{
		Resource:  pair.Address,
		Type:      pair.Type,
		Category:  "public_access",
		Attribute: "acl",
		BaseValue: baseLabel,
		HeadValue: headLabel,
		Summary:   summary,
	}, ce)
}

func compareDBPosture(pair resourcePair, st *diffState) {
	attrs := []string{"publicly_accessible", "storage_encrypted"}
	collectSecurityUnknowns(pair.Address, "head", pair.AfterUnknown, attrs, st)
	collectSecurityUnknowns(pair.Address, "base", pair.BaseUnknown, attrs, st)

	if len(pair.After) == 0 {
		return
	}

	if !hasUnknownAttr(pair.AfterUnknown, "publicly_accessible") && !hasUnknownAttr(pair.BaseUnknown, "publicly_accessible") {
		basePub, _ := asBool(pair.Before["publicly_accessible"])
		headPub, _ := asBool(pair.After["publicly_accessible"])
		if !basePub && headPub {
			summary := fmt.Sprintf("database %s became publicly_accessible (false -> true)", pair.Address)
			ce := &model.Counterexample{
				ObligationID: st.obligationID,
				Summary:      summary,
				Input: map[string]any{
					"resource":  pair.Address,
					"attribute": "publicly_accessible",
				},
				BaseResult:              "false",
				HeadResult:              "true",
				ReproducibleInEvaluator: true,
			}
			st.addRegression(Regression{
				Resource:  pair.Address,
				Type:      pair.Type,
				Category:  "public_access",
				Attribute: "publicly_accessible",
				BaseValue: "false",
				HeadValue: "true",
				Summary:   summary,
			}, ce)
		}
	}

	if !hasUnknownAttr(pair.AfterUnknown, "storage_encrypted") && !hasUnknownAttr(pair.BaseUnknown, "storage_encrypted") {
		baseEnc, hasBaseEnc := asBool(pair.Before["storage_encrypted"])
		headEnc, hasHeadEnc := asBool(pair.After["storage_encrypted"])
		if (hasBaseEnc && baseEnc && !headEnc) || (len(pair.Before) == 0 && hasHeadEnc && !headEnc) {
			summary := fmt.Sprintf("database %s disabled storage_encrypted (true -> false)", pair.Address)
			ce := &model.Counterexample{
				ObligationID: st.obligationID,
				Summary:      summary,
				Input: map[string]any{
					"resource":  pair.Address,
					"attribute": "storage_encrypted",
				},
				BaseResult:              "true",
				HeadResult:              "false",
				ReproducibleInEvaluator: true,
			}
			st.addRegression(Regression{
				Resource:  pair.Address,
				Type:      pair.Type,
				Category:  "encryption",
				Attribute: "storage_encrypted",
				BaseValue: "true",
				HeadValue: "false",
				Summary:   summary,
			}, ce)
		}
	}
}

func extractNestedString(obj map[string]any, blockKey, fieldKey string) string {
	if obj == nil {
		return ""
	}
	if blocks, ok := asMapSlice(obj[blockKey]); ok && len(blocks) > 0 {
		if v, ok := asString(blocks[0][fieldKey]); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func compareTLSPolicy(pair resourcePair, st *diffState) {
	var (
		table      map[string]tlsPolicyProfile
		attrName   string
		tlsUnkAttr string
		unkAttrs   []string
		baseVal    string
		headVal    string
	)

	switch pair.Type {
	case "aws_lb_listener":
		table = awsLBTLSPolicyProfiles
		attrName = "ssl_policy"
		tlsUnkAttr = "ssl_policy"
		unkAttrs = []string{"ssl_policy", "protocol"}
		baseVal, _ = asString(pair.Before["ssl_policy"])
		headVal, _ = asString(pair.After["ssl_policy"])
	case "aws_cloudfront_distribution":
		table = cloudFrontTLSPolicyProfiles
		attrName = "viewer_certificate.minimum_protocol_version"
		tlsUnkAttr = "viewer_certificate"
		unkAttrs = []string{"viewer_certificate"}
		baseVal = extractNestedString(pair.Before, "viewer_certificate", "minimum_protocol_version")
		headVal = extractNestedString(pair.After, "viewer_certificate", "minimum_protocol_version")
	case "aws_apigatewayv2_domain_name":
		table = apiGatewayTLSPolicyProfiles
		attrName = "domain_name_configuration.security_policy"
		tlsUnkAttr = "domain_name_configuration"
		unkAttrs = []string{"domain_name_configuration"}
		baseVal = extractNestedString(pair.Before, "domain_name_configuration", "security_policy")
		headVal = extractNestedString(pair.After, "domain_name_configuration", "security_policy")
	case "aws_api_gateway_domain_name":
		table = apiGatewayTLSPolicyProfiles
		attrName = "security_policy"
		tlsUnkAttr = "security_policy"
		unkAttrs = []string{"security_policy"}
		baseVal, _ = asString(pair.Before["security_policy"])
		headVal, _ = asString(pair.After["security_policy"])
	case "azurerm_storage_account":
		table = azureStorageTLSPolicyProfiles
		attrName = "min_tls_version"
		tlsUnkAttr = "min_tls_version"
		unkAttrs = []string{"min_tls_version", "https_traffic_only_enabled", "enable_https_traffic_only", "allow_nested_items_to_be_public"}
		baseVal, _ = asString(pair.Before["min_tls_version"])
		headVal, _ = asString(pair.After["min_tls_version"])
	}

	collectSecurityUnknowns(pair.Address, "head", pair.AfterUnknown, unkAttrs, st)
	collectSecurityUnknowns(pair.Address, "base", pair.BaseUnknown, unkAttrs, st)

	if len(pair.After) == 0 {
		return
	}

	if pair.Type == "azurerm_storage_account" {
		for _, httpsAttr := range []string{"https_traffic_only_enabled", "enable_https_traffic_only"} {
			if hasUnknownAttr(pair.AfterUnknown, httpsAttr) || hasUnknownAttr(pair.BaseUnknown, httpsAttr) {
				continue
			}
			bHTTPS, hasB := asBool(pair.Before[httpsAttr])
			hHTTPS, hasH := asBool(pair.After[httpsAttr])
			if (hasB && bHTTPS && !hHTTPS) || (len(pair.Before) == 0 && hasH && !hHTTPS) {
				summary := fmt.Sprintf("storage account %s disabled %s (true -> false)", pair.Address, httpsAttr)
				st.addRegression(Regression{
					Resource:  pair.Address,
					Type:      pair.Type,
					Category:  "tls_policy",
					Attribute: httpsAttr,
					BaseValue: "true",
					HeadValue: "false",
					Summary:   summary,
				}, &model.Counterexample{
					ObligationID:            st.obligationID,
					Summary:                 summary,
					Input:                   map[string]any{"resource": pair.Address, "attribute": httpsAttr},
					BaseResult:              "true",
					HeadResult:              "false",
					ReproducibleInEvaluator: true,
				})
			}
		}
		if !hasUnknownAttr(pair.AfterUnknown, "allow_nested_items_to_be_public") && !hasUnknownAttr(pair.BaseUnknown, "allow_nested_items_to_be_public") {
			bPub, _ := asBool(pair.Before["allow_nested_items_to_be_public"])
			hPub, _ := asBool(pair.After["allow_nested_items_to_be_public"])
			if !bPub && hPub {
				summary := fmt.Sprintf("storage account %s enabled allow_nested_items_to_be_public (false -> true)", pair.Address)
				st.addRegression(Regression{
					Resource:  pair.Address,
					Type:      pair.Type,
					Category:  "public_access",
					Attribute: "allow_nested_items_to_be_public",
					BaseValue: "false",
					HeadValue: "true",
					Summary:   summary,
				}, &model.Counterexample{
					ObligationID:            st.obligationID,
					Summary:                 summary,
					Input:                   map[string]any{"resource": pair.Address, "attribute": "allow_nested_items_to_be_public"},
					BaseResult:              "false",
					HeadResult:              "true",
					ReproducibleInEvaluator: true,
				})
			}
		}
	}

	if hasUnknownAttr(pair.AfterUnknown, tlsUnkAttr) || hasUnknownAttr(pair.BaseUnknown, tlsUnkAttr) {
		return
	}

	baseVal = strings.TrimSpace(baseVal)
	headVal = strings.TrimSpace(headVal)
	if baseVal == "" && headVal == "" {
		return
	}
	if baseVal == headVal {
		return
	}

	headProf, headKnown := tlsPolicyProfile{}, false
	if headVal != "" {
		headProf, headKnown = table[headVal]
		if !headKnown {
			st.addUnsupported("unknown_tls_policy:"+pair.Type+":"+headVal, false)
			return
		}
	}
	baseProf, baseKnown := tlsPolicyProfile{}, false
	if baseVal != "" {
		baseProf, baseKnown = table[baseVal]
		if !baseKnown {
			st.addUnsupported("unknown_tls_policy:"+pair.Type+":"+baseVal, false)
			return
		}
	}

	addTLSRegression := func(summary string) {
		st.addRegression(Regression{
			Resource:  pair.Address,
			Type:      pair.Type,
			Category:  "tls_policy",
			Attribute: attrName,
			BaseValue: baseVal,
			HeadValue: headVal,
			Summary:   summary,
		}, &model.Counterexample{
			ObligationID:            st.obligationID,
			Summary:                 summary,
			Input:                   map[string]any{"resource": pair.Address, "attribute": attrName},
			BaseResult:              baseVal,
			HeadResult:              headVal,
			ReproducibleInEvaluator: true,
		})
	}

	if baseKnown && !headKnown {
		addTLSRegression(fmt.Sprintf("TLS policy removed on %s: %s -> <empty>", pair.Address, baseVal))
		return
	}

	if baseKnown && headKnown {
		// Re-enabling any protocol version disallowed by base (other than adding TLS 1.3
		// alongside TLS 1.2) is a protocol downgrade.
		reEnabledOlder := (headProf.protocols &^ baseProf.protocols) &^ tlsProto13
		if reEnabledOlder != 0 {
			addTLSRegression(fmt.Sprintf("TLS policy re-enabled older protocol(s) on %s: %s -> %s", pair.Address, baseVal, headVal))
			return
		}
		if baseProf.pq && !headProf.pq {
			addTLSRegression(fmt.Sprintf("TLS policy dropped post-quantum requirement on %s: %s -> %s", pair.Address, baseVal, headVal))
			return
		}
		if baseProf.fips && !headProf.fips {
			addTLSRegression(fmt.Sprintf("TLS policy dropped FIPS requirement on %s: %s -> %s", pair.Address, baseVal, headVal))
			return
		}
		if baseProf.extTag != "" && headProf.extTag != "" && baseProf.extTag != headProf.extTag {
			st.addUnsupported("incomparable_tls_policy:"+pair.Type+":"+baseVal+"->"+headVal, false)
			return
		}
		if headProf.strength < baseProf.strength {
			addTLSRegression(fmt.Sprintf("TLS policy downgraded on %s: %s -> %s", pair.Address, baseVal, headVal))
			return
		}
		return
	}

	if !baseKnown && headKnown {
		if headProf.protocols&(tlsProtoSSLv3|tlsProto10|tlsProto11) != 0 {
			baseVal = "none"
			addTLSRegression(fmt.Sprintf("weak TLS policy introduced on %s: %s", pair.Address, headVal))
		}
	}
}

func compareModeledResource(pair resourcePair, st *diffState) bool {
	switch pair.Type {
	case "aws_security_group",
		"aws_security_group_rule",
		"aws_vpc_security_group_ingress_rule",
		"google_compute_firewall",
		"azurerm_network_security_rule":
		compareNetworkResource(pair, st)
	case "aws_iam_policy",
		"aws_iam_role_policy",
		"aws_iam_user_policy",
		"aws_iam_group_policy",
		"aws_s3_bucket_policy",
		"aws_kms_key_policy":
		compareIAMResource(pair, st)
	case "aws_s3_bucket_public_access_block":
		comparePublicAccessBlock(pair, st)
	case "aws_s3_bucket_acl":
		compareS3BucketACL(pair, st)
	case "aws_db_instance", "aws_rds_cluster":
		compareDBPosture(pair, st)
	case "aws_lb_listener",
		"aws_cloudfront_distribution",
		"aws_apigatewayv2_domain_name",
		"aws_api_gateway_domain_name",
		"azurerm_storage_account":
		compareTLSPolicy(pair, st)
	default:
		return false
	}
	return true
}

var securityResourceSubstrings = []string{
	"security",
	"firewall",
	"network",
	"iam",
	"policy",
	"acl",
	"kms",
	"key_vault",
	"key_pair",
	"secret",
	"waf",
	"role",
	"permission",
	"encrypt",
	"tls",
	"ssl",
	"cert",
	"ingress",
	"egress",
	"public_access",
	"rds",
	"sql",
	"db_",
	"database",
	"cosmosdb",
	"cloudfront",
	"listener",
	"load_balancer",
	"aws_lb",
	"aws_alb",
	"aws_elb",
	"lb_",
	"target_group",
	"api_gateway",
	"apigateway",
	"storage_account",
	"s3_",
	"bucket",
	"ebs_",
	"efs_",
	"opensearch",
	"elasticsearch",
	"eks_",
	"gke_",
	"aks_",
	"ecs_",
	"lambda_function",
	"cloud_run",
	"instance",
	"launch_template",
	"launch_configuration",
	"autoscaling",
	"virtual_machine",
	"subnet",
	"route",
	"vpc",
	"nat_gateway",
	"internet_gateway",
	"cognito",
	"auth",
	"dns",
	"route53",
	"proxy",
	"bastion",
	"vpn",
	"peering",
	"endpoint",
	"identity",
	"service_account",
	"ssh",
	"cloudtrail",
	"audit",
	"logging",
}

func isSecurityRelevantResourceType(resType string) bool {
	lower := strings.ToLower(resType)
	// Explicit non-security utility resources.
	switch lower {
	case "terraform_data", "null_resource":
		return false
	}
	if strings.HasPrefix(lower, "random_") || strings.HasPrefix(lower, "time_") || strings.HasPrefix(lower, "local_") {
		return false
	}
	for _, sub := range securityResourceSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}
