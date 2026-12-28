package tofudiff

import (
	"fmt"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
)

var (
	awsS3PublicAccessFlags = []string{
		"block_public_acls",
		"block_public_policy",
		"ignore_public_acls",
		"restrict_public_buckets",
	}

	// Higher rank means stricter minimum TLS protocol requirements.
	awsLBTLSPolicyRank = map[string]int{
		"ELBSecurityPolicy-2015-05":                  10,
		"ELBSecurityPolicy-TLS-1-0-2015-04":          10,
		"ELBSecurityPolicy-2016-08":                  10,
		"ELBSecurityPolicy-FS-1-1-2019-08":           20,
		"ELBSecurityPolicy-TLS-1-1-2017-01":          20,
		"ELBSecurityPolicy-TLS-1-2-2017-01":          30,
		"ELBSecurityPolicy-TLS-1-2-Ext-2018-06":      30,
		"ELBSecurityPolicy-FS-2018-06":               35,
		"ELBSecurityPolicy-FS-1-2-2019-08":           40,
		"ELBSecurityPolicy-FS-1-2-Res-2019-08":       45,
		"ELBSecurityPolicy-FS-1-2-Res-2020-10":       45,
		"ELBSecurityPolicy-TLS13-1-2-2021-06":        60,
		"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06":   60,
		"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06":   60,
		"ELBSecurityPolicy-TLS13-1-2-Res-2021-06":    65,
		"ELBSecurityPolicy-TLS13-1-3-2021-06":        70,
		"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04":   75,
		"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09":     85,
		"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09": 90,
		"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09":     95,
	}

	cloudFrontTLSPolicyRank = map[string]int{
		"SSLv3":        0,
		"TLSv1":        10,
		"TLSv1_2016":   10,
		"TLSv1.1_2016": 20,
		"TLSv1.2_2018": 30,
		"TLSv1.2_2019": 35,
		"TLSv1.2_2021": 45,
		"TLSv1.2_2025": 55,
	}

	apiGatewayTLSPolicyRank = map[string]int{
		"TLS_1_0": 10,
		"TLS_1_2": 40,
		"TLS_1_3": 70,
	}

	azureStorageTLSPolicyRank = map[string]int{
		"TLS1_0": 10,
		"TLS1_1": 20,
		"TLS1_2": 40,
		"TLS1_3": 70,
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
	collectSecurityUnknowns(pair.Type, pair.Address, "head", pair.AfterUnknown, awsS3PublicAccessFlags, st)
	collectSecurityUnknowns(pair.Type, pair.Address, "base", pair.BaseUnknown, awsS3PublicAccessFlags, st)

	for _, flag := range awsS3PublicAccessFlags {
		baseVal, hasBase := asBool(pair.Before[flag])
		headVal, _ := asBool(pair.After[flag])
		// On create (pair.Before == nil), require all four blocks enabled.
		// On update/delete, disallow any true -> false (or deleted true) change.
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

func isPublicS3ACL(obj map[string]any) (public bool, unknownVal string, label string) {
	if obj == nil {
		return false, "", ""
	}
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
	if acp, ok := obj["access_control_policy"].(map[string]any); ok {
		grants, _ := asMapSlice(acp["grant"])
		for _, g := range grants {
			grantee, _ := g["grantee"].(map[string]any)
			uri, _ := asString(grantee["uri"])
			if strings.Contains(uri, "AllUsers") || strings.Contains(uri, "AuthenticatedUsers") {
				return true, "", uri
			}
		}
	} else if acpList, ok := asMapSlice(obj["access_control_policy"]); ok {
		for _, acp := range acpList {
			grants, _ := asMapSlice(acp["grant"])
			for _, g := range grants {
				grantee, _ := g["grantee"].(map[string]any)
				uri, _ := asString(grantee["uri"])
				if strings.Contains(uri, "AllUsers") || strings.Contains(uri, "AuthenticatedUsers") {
					return true, "", uri
				}
			}
		}
	}
	return false, "", ""
}

func compareS3BucketACL(pair resourcePair, st *diffState) {
	attrs := []string{"acl", "access_control_policy"}
	collectSecurityUnknowns(pair.Type, pair.Address, "head", pair.AfterUnknown, attrs, st)
	collectSecurityUnknowns(pair.Type, pair.Address, "base", pair.BaseUnknown, attrs, st)

	basePub, baseUnk, baseLabel := isPublicS3ACL(pair.Before)
	headPub, headUnk, headLabel := isPublicS3ACL(pair.After)
	if baseUnk != "" {
		st.addUnsupported("unknown_s3_acl:"+baseUnk, false)
	}
	if headUnk != "" {
		st.addUnsupported("unknown_s3_acl:"+headUnk, false)
	}
	if headPub && !basePub {
		if baseLabel == "" {
			baseLabel = "private"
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
}

func compareDBPosture(pair resourcePair, st *diffState) {
	attrs := []string{"publicly_accessible", "storage_encrypted"}
	collectSecurityUnknowns(pair.Type, pair.Address, "head", pair.AfterUnknown, attrs, st)
	collectSecurityUnknowns(pair.Type, pair.Address, "base", pair.BaseUnknown, attrs, st)

	if len(pair.After) == 0 {
		// Resource deleted; not a widening of DB exposure or encryption settings.
		return
	}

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
		table     map[string]int
		attrName  string
		unkAttrs  []string
		baseVal   string
		headVal   string
		minCreate int
	)

	switch pair.Type {
	case "aws_lb_listener":
		table = awsLBTLSPolicyRank
		attrName = "ssl_policy"
		unkAttrs = []string{"ssl_policy", "protocol"}
		baseVal, _ = asString(pair.Before["ssl_policy"])
		headVal, _ = asString(pair.After["ssl_policy"])
		minCreate = 30
	case "aws_cloudfront_distribution":
		table = cloudFrontTLSPolicyRank
		attrName = "viewer_certificate.minimum_protocol_version"
		unkAttrs = []string{"viewer_certificate"}
		baseVal = extractNestedString(pair.Before, "viewer_certificate", "minimum_protocol_version")
		headVal = extractNestedString(pair.After, "viewer_certificate", "minimum_protocol_version")
		minCreate = 30
	case "aws_apigatewayv2_domain_name":
		table = apiGatewayTLSPolicyRank
		attrName = "domain_name_configuration.security_policy"
		unkAttrs = []string{"domain_name_configuration"}
		baseVal = extractNestedString(pair.Before, "domain_name_configuration", "security_policy")
		headVal = extractNestedString(pair.After, "domain_name_configuration", "security_policy")
		minCreate = 40
	case "aws_api_gateway_domain_name":
		table = apiGatewayTLSPolicyRank
		attrName = "security_policy"
		unkAttrs = []string{"security_policy"}
		baseVal, _ = asString(pair.Before["security_policy"])
		headVal, _ = asString(pair.After["security_policy"])
		minCreate = 40
	case "azurerm_storage_account":
		table = azureStorageTLSPolicyRank
		attrName = "min_tls_version"
		unkAttrs = []string{"min_tls_version", "https_traffic_only_enabled", "enable_https_traffic_only", "allow_nested_items_to_be_public"}
		baseVal, _ = asString(pair.Before["min_tls_version"])
		headVal, _ = asString(pair.After["min_tls_version"])
		minCreate = 40
	}

	collectSecurityUnknowns(pair.Type, pair.Address, "head", pair.AfterUnknown, unkAttrs, st)
	collectSecurityUnknowns(pair.Type, pair.Address, "base", pair.BaseUnknown, unkAttrs, st)

	if len(pair.After) == 0 {
		return
	}

	if pair.Type == "azurerm_storage_account" {
		for _, httpsAttr := range []string{"https_traffic_only_enabled", "enable_https_traffic_only"} {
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

	baseVal = strings.TrimSpace(baseVal)
	headVal = strings.TrimSpace(headVal)
	if baseVal == "" && headVal == "" {
		return
	}
	if baseVal == headVal {
		return
	}

	headRank, headKnown := 0, false
	if headVal != "" {
		headRank, headKnown = table[headVal]
		if !headKnown {
			st.addUnsupported("unknown_tls_policy:"+pair.Type+":"+headVal, false)
			return
		}
	}
	baseRank, baseKnown := 0, false
	if baseVal != "" {
		baseRank, baseKnown = table[baseVal]
		if !baseKnown {
			st.addUnsupported("unknown_tls_policy:"+pair.Type+":"+baseVal, false)
			return
		}
	}

	if baseKnown && !headKnown {
		summary := fmt.Sprintf("TLS policy removed on %s: %s -> <empty>", pair.Address, baseVal)
		st.addRegression(Regression{
			Resource:  pair.Address,
			Type:      pair.Type,
			Category:  "tls_policy",
			Attribute: attrName,
			BaseValue: baseVal,
			HeadValue: "",
			Summary:   summary,
		}, &model.Counterexample{
			ObligationID:            st.obligationID,
			Summary:                 summary,
			Input:                   map[string]any{"resource": pair.Address, "attribute": attrName},
			BaseResult:              baseVal,
			HeadResult:              "",
			ReproducibleInEvaluator: true,
		})
		return
	}

	if baseKnown && headKnown && headRank < baseRank {
		summary := fmt.Sprintf("TLS policy downgraded on %s: %s -> %s", pair.Address, baseVal, headVal)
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
		return
	}

	if !baseKnown && headKnown && headRank < minCreate {
		summary := fmt.Sprintf("weak TLS policy introduced on %s: %s", pair.Address, headVal)
		st.addRegression(Regression{
			Resource:  pair.Address,
			Type:      pair.Type,
			Category:  "tls_policy",
			Attribute: attrName,
			BaseValue: "none",
			HeadValue: headVal,
			Summary:   summary,
		}, &model.Counterexample{
			ObligationID:            st.obligationID,
			Summary:                 summary,
			Input:                   map[string]any{"resource": pair.Address, "attribute": attrName},
			BaseResult:              "none",
			HeadResult:              headVal,
			ReproducibleInEvaluator: true,
		})
	}
}

func isModeledResourceType(resType string) bool {
	switch resType {
	case "aws_security_group",
		"aws_security_group_rule",
		"aws_vpc_security_group_ingress_rule",
		"google_compute_firewall",
		"azurerm_network_security_rule",
		"aws_iam_policy",
		"aws_iam_role_policy",
		"aws_iam_user_policy",
		"aws_iam_group_policy",
		"aws_s3_bucket_policy",
		"aws_kms_key_policy",
		"aws_s3_bucket_public_access_block",
		"aws_s3_bucket_acl",
		"aws_db_instance",
		"aws_rds_cluster",
		"aws_lb_listener",
		"aws_cloudfront_distribution",
		"aws_apigatewayv2_domain_name",
		"aws_api_gateway_domain_name",
		"azurerm_storage_account":
		return true
	default:
		return false
	}
}

var securityResourceSubstrings = []string{
	"security_group",
	"security_rule",
	"security_policy",
	"firewall",
	"network_acl",
	"network_policy",
	"iam",
	"policy",
	"acl",
	"kms",
	"key_vault",
	"secret",
	"waf",
	"role_assignment",
	"role_binding",
	"cluster_role",
	"permission",
	"encrypt",
	"tls",
	"ssl",
	"cert",
	"ingress",
	"egress",
	"public_access",
	"rds",
	"sql_",
	"mssql",
	"postgresql",
	"mysql",
	"cosmosdb",
	"cloudfront",
	"lb_listener",
	"alb_listener",
	"api_gateway",
	"apigateway",
	"storage_account",
	"s3_bucket",
	"ebs_volume",
	"ebs_encryption",
	"efs_file_system",
	"opensearch",
	"elasticsearch",
	"eks_cluster",
	"cognito",
	"auth",
}

func isSecurityRelevantResourceType(resType string) bool {
	if isModeledResourceType(resType) {
		return true
	}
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
