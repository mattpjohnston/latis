package scanner

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func loop10AccessHardeningPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = model.PackHardening
	return pol
}

func loop10CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if !f.Exempted && f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func buildLoop10CFNMultiplicativeIfYAML(levels int) string {
	var b strings.Builder
	b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
	b.WriteString("Parameters:\n")
	b.WriteString("  Env:\n")
	b.WriteString("    Type: String\n")
	b.WriteString("Conditions:\n")
	b.WriteString("  IsProd: !Equals [!Ref Env, prod]\n")
	b.WriteString("Metadata:\n")
	b.WriteString("  d0: &d0\n")
	b.WriteString("    Version: \"2012-10-17\"\n")
	b.WriteString("    Statement:\n")
	b.WriteString("      - Effect: Allow\n")
	b.WriteString("        Action: s3:GetObject\n")
	b.WriteString("        Resource: \"arn:aws:s3:::corp/*\"\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  d%d: &d%d !If [IsProd, *d%d, *d%d]\n", i, i, i-1, i-1)
	}
	fmt.Fprintf(&b, "  e0: &e0\n    PolicyName: p\n    PolicyDocument: *d%d\n", levels)
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  e%d: &e%d !If [IsProd, *e%d, *e%d]\n", i, i, i-1, i-1)
	}
	fmt.Fprintf(&b, "  l0: &l0 [*e%d]\n", levels)
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &l%d !If [IsProd, *l%d, *l%d]\n", i, i, i-1, i-1)
	}
	b.WriteString("Resources:\n")
	b.WriteString("  AppRole:\n")
	b.WriteString("    Type: AWS::IAM::Role\n")
	b.WriteString("    Properties:\n")
	b.WriteString("      AssumeRolePolicyDocument:\n")
	b.WriteString("        Version: \"2012-10-17\"\n")
	b.WriteString("        Statement:\n")
	b.WriteString("          - Effect: Allow\n")
	b.WriteString("            Principal: { Service: ec2.amazonaws.com }\n")
	b.WriteString("            Action: sts:AssumeRole\n")
	fmt.Fprintf(&b, "      Policies: *l%d\n", levels)
	return b.String()
}

func TestHardeningAccessLoop10(t *testing.T) {
	t.Parallel()
	pol := loop10AccessHardeningPolicy(t)

	t.Run("b1_tf_heredoc_if_false_positives_and_bypasses", func(t *testing.T) {
		t.Run("safe_two_condition_branches_no_false_positive", func(t *testing.T) {
			tf := `
resource "aws_s3_bucket_policy" "safe_two_conds" {
  bucket = aws_s3_bucket.b.id
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*",
      %{if var.use_org_id}
      "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1111111111"}}
      %{else}
      "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
      %{endif}
    }]
  }
  EOF
}

resource "aws_s3_bucket_policy" "safe_two_conds_with_for" {
  bucket = aws_s3_bucket.b.id
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp/*",
        %{if var.use_org_id}
        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1111111111"}}
        %{else}
        "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
        %{endif}
      }
      %{for s in var.extra_denies}
      , {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}
      %{endfor}
    ]
  }
  EOF
}
`
			fp, _ := ScanFileBytes("infra/b1_safe_conds.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 false-positive findings for safe two-Condition heredocs, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected heredoc directives to withhold strict IAM credit, got %+v", fp.Hardening)
			}
		})

		t.Run("safe_effect_deny_deny_and_parenthesized_polarity_no_false_positive", func(t *testing.T) {
			tf := `
resource "aws_iam_policy" "safe_both_deny" {
  name = "safe-both-deny"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if var.strict}"Deny"%{else}"Deny"%{endif},
      "Action": "*",
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "safe_paren_negated" {
  name = "safe-paren-negated"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if !(var.lockdown)}"Deny"%{else}"Allow"%{endif},
      "Action": %{if var.lockdown}"s3:GetObject"%{else}"*"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "safe_double_paren_and_eq_false" {
  name = "safe-double-paren"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if (!var.lockdown)}"Deny"%{else}"Allow"%{endif},
      "Action": %{if ((var.lockdown)) == (false)}"*"%{else}"s3:GetObject"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "safe_more_than_four_security_slots" {
  name = "safe-six-sec-slots"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {"Effect": %{if var.s1}"Deny"%{else}"Deny"%{endif}, "Action": "*", "Resource": "*"},
      {"Effect": %{if var.s2}"Deny"%{else}"Deny"%{endif}, "Action": "*", "Resource": "*"},
      {"Effect": %{if var.s3}"Deny"%{else}"Deny"%{endif}, "Action": "*", "Resource": "*"},
      {"Effect": %{if var.s4}"Deny"%{else}"Deny"%{endif}, "Action": "*", "Resource": "*"},
      {"Effect": %{if var.s5}"Deny"%{else}"Deny"%{endif}, "Action": "*", "Resource": "*"},
      {"Effect": %{if var.s6}"Deny"%{else}"Deny"%{endif}, "Action": "*", "Resource": "*"}
    ]
  }
  EOF
}
`
			fp, _ := ScanFileBytes("infra/b1_safe_deny_paren.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 false-positive findings for safe Deny/Deny and parenthesized-polarity heredocs, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected heredoc directives to withhold strict IAM credit, got %+v", fp.Hardening)
			}
		})

		t.Run("k5_metadata_slots_and_security_slots_bypasses_caught", func(t *testing.T) {
			tf := `
resource "aws_iam_policy" "k5_repro_sid_in_string" {
  name = "k5-repro"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Sid": "%{if var.p1}a%{endif}%{if var.p2}b%{endif}%{if var.p3}c%{endif}",
      "Effect": %{if var.a}"Allow"%{else}"Deny"%{endif},
      "Action": %{if var.b}"s3:GetObject"%{else}"*"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "k5_sid_value_pos" {
  name = "k5-sid-valpos"
  policy = <<-EOF
  {
    "Version": %{if var.v1}"2012-10-17"%{else}"2012-10-17"%{endif},
    "Id": "%{if var.id1}a%{endif}%{if var.id2}b%{endif}",
    "Statement": [{
      "Sid": %{if var.p1}"s1"%{else}"s2"%{endif},
      "Effect": %{if var.a}"Allow"%{else}"Deny"%{endif},
      "Action": %{if var.b}"s3:GetObject"%{else}"*"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "k5_all_security_slots_single_flip" {
  name = "k5-all-sec"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {"Effect": "Allow", "Action": %{if var.s1}"s3:GetObject"%{else}"s3:ListBucket"%{endif}, "Resource": "arn:aws:s3:::b1/*"},
      {"Effect": "Allow", "Action": %{if var.s2}"s3:GetObject"%{else}"s3:ListBucket"%{endif}, "Resource": "arn:aws:s3:::b2/*"},
      {"Effect": "Allow", "Action": %{if var.s3}"s3:GetObject"%{else}"s3:ListBucket"%{endif}, "Resource": "arn:aws:s3:::b3/*"},
      {
        "Effect": %{if var.a}"Allow"%{else}"Deny"%{endif},
        "Action": %{if var.b}"s3:GetObject"%{else}"*"%{endif},
        "Resource": "*"
      }
    ]
  }
  EOF
}

resource "aws_iam_policy" "skipped_template_for_ifs_do_not_exhaust_slots" {
  name = "skipped-for-ifs"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Sid": "%{for x in var.xs}%{if var.z1}${x}%{endif}%{if var.z2}${x}%{endif}%{if var.z3}${x}%{endif}%{if var.z4}${x}%{endif}%{endfor}",
      "Effect": %{if var.a}"Allow"%{else}"Deny"%{endif},
      "Action": %{if var.b}"s3:GetObject"%{else}"*"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "sid_json_breakout_not_excluded" {
  name = "sid-breakout"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Deny",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*",
      "Sid": "%{if var.p1}x"},{"Effect":"Allow","Action":"*","Resource":"*","Sid":"y%{endif}"
    }]
  }
  EOF
}

resource "aws_iam_policy" "split_quote_key_confusion_caught" {
  name = "split-quote-key"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": "*",
      %{if var.trick}"Sid": "%{else}"Resource": "%{endif}%{if var.p1}*%{endif}"
    }]
  }
  EOF
}

resource "aws_iam_policy" "static_parenthesized_if_not_false_caught" {
  name = "static-paren-not-false"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      %{if !(true)}
        %{if var.d1}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::a/*"},%{endif}
        %{if var.d2}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},%{endif}
        %{if var.d3}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::c/*"},%{endif}
        %{if var.d4}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::d/*"},%{endif}
      %{endif}
      %{if !(false)}
      {
        "Effect": %{if var.a}"Allow"%{else}"Deny"%{endif},
        "Action": %{if var.b}"s3:GetObject"%{else}"*"%{endif},
        "Resource": "*"
      }
      %{endif}
    ]
  }
  EOF
}

resource "aws_s3_bucket_policy" "empty_for_drops_condition_with_if" {
  bucket = aws_s3_bucket.b.id
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if var.allow}"Allow"%{else}"Deny"%{endif},
      "Principal": "*",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*"
      %{for _ in var.enable_cond}
      , "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1111111111"}}
      %{endfor}
    }]
  }
  EOF
}
`
			fp, _ := ScanFileBytes("infra/b1_bypasses.tf", []byte(tf), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 8 {
				t.Fatalf("expected 8 LATIS-HARD-002 findings across k=5/breakout/static-paren/empty-for bypasses, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected no strict IAM credit, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b4_tf_for_each_unresolved_element_retention", func(t *testing.T) {
		extractForEachExpr := func(t *testing.T, tf string) ([]hclIterItem, bool, bool) {
			t.Helper()
			src := []byte(tf)
			tree, lang := parseHCLTree(src)
			if tree == nil {
				t.Fatal("parseHCLTree returned nil")
			}
			root := tree.RootNode()
			scope := hclEvalScope{locals: collectTFFileLocals(root, lang, src)}
			for _, blk := range hclTopLevelBlocks(root, lang) {
				_, _, blkBody := hclBlockHeader(blk, lang, src)
				for _, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
					_, _, dynBody := hclBlockHeader(dyn, lang, src)
					attrs := hclBodyAttrs(dynBody, lang, src, "for_each")
					if len(attrs) > 0 {
						return hclExprResolveForEachDetailed(attrs[0].expr, lang, src, scope)
					}
				}
			}
			t.Fatal("failed to locate dynamic for_each attribute in HCL fixture")
			return nil, false, false
		}

		t.Run("toset_retains_unresolved_element", func(t *testing.T) {
			tf := `
resource "aws_iam_role" "app" {
  name = "app"
  dynamic "inline_policy" {
    for_each = toset([var.extra_name, "bad"])
    content {
      name   = inline_policy.value
      policy = "{}"
    }
  }
}
`
			items, fullyResolved, ok := extractForEachExpr(t, tf)
			if !ok {
				t.Fatal("expected hclExprResolveForEachDetailed ok=true for partial toset")
			}
			if fullyResolved {
				t.Fatal("expected fullyResolved=false for partial toset([var.extra_name, \"bad\"])")
			}
			if len(items) != 2 {
				t.Fatalf("expected 2 items (resolved \"bad\" + retained unresolved), got %d: %+v", len(items), items)
			}
			if items[0].key != "bad" || items[0].unresolved {
				t.Fatalf("expected items[0] to be resolved key \"bad\", got %+v", items[0])
			}
			if items[1].key != hclInterpPlaceholder || !items[1].unresolved || !items[1].val.isUnresolved {
				t.Fatalf("expected items[1] to be unresolved placeholder item, got %+v", items[1])
			}
		})

		t.Run("map_dynamic_key_sets_unresolved_flag", func(t *testing.T) {
			tf := `
resource "aws_iam_role" "app" {
  name = "app"
  dynamic "inline_policy" {
    for_each = {
      (var.dyn_name) = "strict-val"
      bad            = "wild-val"
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
			items, fullyResolved, ok := extractForEachExpr(t, tf)
			if !ok || fullyResolved {
				t.Fatalf("expected ok=true, fullyResolved=false; got ok=%v fullyResolved=%v", ok, fullyResolved)
			}
			if len(items) != 2 {
				t.Fatalf("expected 2 map items, got %d: %+v", len(items), items)
			}
			var sawResolvedBad, sawUnresolvedDyn bool
			for _, it := range items {
				switch {
				case it.key == "bad" && !it.unresolved && it.val.hasStr && it.val.str == "wild-val":
					sawResolvedBad = true
				case isTFInterpString(it.key) && it.unresolved && it.val.hasStr && it.val.str == "strict-val":
					sawUnresolvedDyn = true
				}
			}
			if !sawResolvedBad || !sawUnresolvedDyn {
				t.Fatalf("expected resolved bad and unresolved dynamic-key items, got %+v", items)
			}
		})

		t.Run("scanner_handles_unresolved_for_each_items_cleanly", func(t *testing.T) {
			wildRole := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = toset([var.extra_a, var.extra_b, "bad"])
    content {
      name = inline_policy.value
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
      })
    }
  }
}
`
			fpWild, _ := ScanFileBytes("infra/b4_wild_role.tf", []byte(wildRole), pol, nil)
			if got := loop10CountRule(fpWild.Findings, policy.RuleHardeningAccess); got == 0 {
				t.Fatalf("expected LATIS-HARD-002 finding on partial toset wildcard role, got %+v", fpWild.Findings)
			}
			if fpWild.Hardening.HasStrictAuthOrMTLS || len(fpWild.Hardening.AuthControls) != 0 {
				t.Fatalf("expected no strict IAM credit, got %+v", fpWild.Hardening)
			}

			safeRole := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = toset([var.extra_a, var.extra_b, "good"])
    content {
      name = inline_policy.value
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp/${inline_policy.value}/*" }]
      })
    }
  }
}
`
			fpSafe, _ := ScanFileBytes("infra/b4_safe_role.tf", []byte(safeRole), pol, nil)
			if got := loop10CountRule(fpSafe.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 false-positive findings on safe partial toset role, got %d: %+v", got, fpSafe.Findings)
			}
			if fpSafe.Hardening.HasStrictAuthOrMTLS || len(fpSafe.Hardening.AuthControls) != 0 {
				t.Fatalf("expected partial toset role to withhold strict IAM credit, got %+v", fpSafe.Hardening)
			}

			safeSG := `
resource "aws_security_group" "app" {
  name = "app"
  dynamic "ingress" {
    for_each = toset([var.extra_cidr, "10.0.0.0/8"])
    content {
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }
}
`
			fpSG, _ := ScanFileBytes("infra/b4_safe_sg.tf", []byte(safeSG), pol, nil)
			if got := loop10CountRule(fpSG.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 false-positive findings on partial toset SG, got %d: %+v", got, fpSG.Findings)
			}
			if fpSG.Hardening.HasStrictAuthOrMTLS || len(fpSG.Hardening.AuthControls) != 0 {
				t.Fatalf("expected partial toset SG to withhold strict credit, got %+v", fpSG.Hardening)
			}
		})
	})

	t.Run("b5_cfn_access_multiplicative_if_dos_bounded", func(t *testing.T) {
		for _, levels := range []int{5, 10} {
			name := fmt.Sprintf("levels_%d", levels)
			t.Run(name, func(t *testing.T) {
				cfg := buildLoop10CFNMultiplicativeIfYAML(levels)
				start := time.Now()
				fp, _ := ScanFileBytes("cfn/mult_if_bomb.yaml", []byte(cfg), pol, nil)
				elapsed := time.Since(start)
				if elapsed >= 100*time.Millisecond {
					t.Fatalf("CFN multiplicative !If (%s) took too long: %v (want <100ms)", name, elapsed)
				}
				if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
					t.Fatalf("CFN multiplicative !If (%s): expected exactly 1 bounded LATIS-HARD-002 finding, got %d: %+v", name, got, fp.Findings)
				}
				if !fp.Hardening.HasWeakAccessControl {
					t.Fatalf("CFN multiplicative !If (%s): expected HasWeakAccessControl=true", name)
				}
				if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
					t.Fatalf("CFN multiplicative !If (%s): expected HasStrictAuthOrMTLS=false and empty AuthControls, got %+v", name, fp.Hardening)
				}
				for i, f := range fp.Findings {
					if err := f.ValidateInvariants(); err != nil {
						t.Fatalf("finding[%d] invariant failed: %v", i, err)
					}
				}
			})
		}

		t.Run("multidoc_strict_then_bomb_withholds_all_positive_controls", func(t *testing.T) {
			strictDoc := `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodPolicy:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: s3:GetObject
            Resource: "arn:aws:s3:::corp/*"
`
			multi := strictDoc + "---\n" + buildLoop10CFNMultiplicativeIfYAML(5)
			start := time.Now()
			fp, _ := ScanFileBytes("cfn/multidoc_if_bomb.yaml", []byte(multi), pol, nil)
			elapsed := time.Since(start)
			if elapsed >= 100*time.Millisecond {
				t.Fatalf("multi-doc CFN multiplicative !If took too long: %v (want <100ms)", elapsed)
			}
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 bounded LATIS-HARD-002 finding, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected multi-doc CFN bomb to withhold all positive controls, got %+v", fp.Hardening)
			}
		})

		t.Run("large_benign_cfn_template_not_budget_rejected", func(t *testing.T) {
			var b strings.Builder
			b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
			b.WriteString("Metadata:\n")
			b.WriteString("  SharedTags: &tags\n")
			for i := 0; i < 60; i++ {
				fmt.Fprintf(&b, "    - { Key: k%d, Value: v%d }\n", i, i)
			}
			b.WriteString("Resources:\n")
			for i := 0; i < 150; i++ {
				fmt.Fprintf(&b, "  Bucket%d:\n    Type: AWS::S3::Bucket\n    Properties:\n      Tags: *tags\n", i)
			}
			b.WriteString("  GoodPolicy:\n")
			b.WriteString("    Type: AWS::IAM::ManagedPolicy\n")
			b.WriteString("    Properties:\n")
			b.WriteString("      PolicyDocument:\n")
			b.WriteString("        Version: \"2012-10-17\"\n")
			b.WriteString("        Statement:\n")
			b.WriteString("          - Effect: Allow\n")
			b.WriteString("            Action: s3:GetObject\n")
			b.WriteString("            Resource: \"arn:aws:s3:::corp/*\"\n")

			fp, _ := ScanFileBytes("cfn/large_benign.yaml", []byte(b.String()), pol, nil)
			if got := loop10CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings on large benign CFN template, got %d: %+v", got, fp.Findings)
			}
			if !fp.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fp.Hardening.AuthControls, "cfn-iam-strict:GoodPolicy") {
				t.Fatalf("expected cfn-iam-strict:GoodPolicy credit, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b9_cloudwatch_logs_prefix_segment_wildcard", func(t *testing.T) {
		wildTF := `
resource "aws_iam_policy" "cw_prefix_star_stream" {
  name = "cw-prefix-star-stream"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group*:log-stream:*"
    }]
  })
}

resource "aws_iam_policy" "cw_prefix_star_bare" {
  name = "cw-prefix-star-bare"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group*"
    }]
  })
}

resource "aws_iam_policy" "cw_prefix_qmark" {
  name = "cw-prefix-qmark"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-gr?up:/aws/lambda/my-fn"
    }]
  })
}

resource "aws_iam_policy" "cw_scoped_action_prefix_star" {
  name = "cw-scoped-action-prefix-star"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:PutLogEvents"]
      Resource = "arn:aws:logs:${var.region}:${var.account}:log-group*:log-stream:*"
    }]
  })
}
`
		fpWild, _ := ScanFileBytes("infra/b9_cw_prefix_wild.tf", []byte(wildTF), pol, nil)
		if got := loop10CountRule(fpWild.Findings, policy.RuleHardeningAccess); got != 3 {
			t.Fatalf("expected 3 LATIS-HARD-002 findings for Action=* with log-group* prefix-segment wildcards, got %d: %+v", got, fpWild.Findings)
		}
		if fpWild.Hardening.HasStrictAuthOrMTLS || len(fpWild.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO tf-iam-strict credit for log-group* prefix-segment wildcards, got %+v", fpWild.Hardening)
		}

		scopedTF := `
resource "aws_iam_policy" "cw_scoped" {
  name = "cw-scoped"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = [
        "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/my-fn:*",
        "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/my-fn:log-stream:*"
      ]
    }]
  })
}
`
		fpOK, _ := ScanFileBytes("infra/b9_cw_scoped.tf", []byte(scopedTF), pol, nil)
		if got := loop10CountRule(fpOK.Findings, policy.RuleHardeningAccess); got != 0 {
			t.Fatalf("expected 0 findings for scoped CloudWatch Logs ARNs, got %d: %+v", got, fpOK.Findings)
		}
		if !fpOK.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fpOK.Hardening.AuthControls, "tf-iam-strict:aws_iam_policy.cw_scoped") {
			t.Fatalf("expected tf-iam-strict:aws_iam_policy.cw_scoped credit, got %+v", fpOK.Hardening)
		}
	})
}
