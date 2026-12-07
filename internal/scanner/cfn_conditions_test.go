package scanner

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestVer7P2CloudFormationConditionStaticallyFalseFailsClosed(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	yamlBase := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: RSA_2048
      KeyUsage: SIGN_VERIFY
`)
	jsonBase := []byte(`{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "SigningKey": {
      "Type": "AWS::KMS::Key",
      "Properties": {
        "KeySpec": "RSA_2048",
        "KeyUsage": "SIGN_VERIFY"
      }
    }
  }
}`)
	albBase := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  HttpsListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-2016-08
`)

	cases := []struct {
		name string
		file string
		base []byte
		head string
	}{
		{
			name: "yaml_equals_two_different_literals",
			file: "infra/kms.yaml",
			base: yamlBase,
			head: `AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  Never: !Equals [a, b]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: Never
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`,
		},
		{
			name: "yaml_not_equals_same_constant",
			file: "infra/kms.yaml",
			base: yamlBase,
			head: `AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  Never: !Not [!Equals [same, same]]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: Never
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`,
		},
		{
			name: "yaml_long_form_fn_equals_false",
			file: "infra/kms.yaml",
			base: yamlBase,
			head: `AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  Never:
    Fn::Equals:
      - "true"
      - "false"
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: Never
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`,
		},
		{
			name: "yaml_and_short_circuits_false_with_parameter",
			file: "infra/kms.yaml",
			base: yamlBase,
			head: `AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
Conditions:
  Never: !And
    - !Equals [a, b]
    - !Equals [!Ref Env, prod]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: Never
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`,
		},
		{
			name: "yaml_undefined_condition_never",
			file: "infra/kms.yaml",
			base: yamlBase,
			head: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: Never
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`,
		},
		{
			name: "yaml_cyclic_condition_fails_closed",
			file: "infra/kms.yaml",
			base: yamlBase,
			head: `AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  LoopA:
    Condition: LoopB
  LoopB:
    Condition: LoopA
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: LoopA
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`,
		},
		{
			name: "json_fn_equals_different_literals",
			file: "infra/kms.json",
			base: jsonBase,
			head: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Conditions": {
    "Never": {"Fn::Equals": ["a", "b"]}
  },
  "Resources": {
    "SigningKey": {
      "Type": "AWS::KMS::Key",
      "Condition": "Never",
      "Properties": {
        "KeySpec": "ML_DSA_87",
        "KeyUsage": "SIGN_VERIFY"
      }
    }
  }
}`,
		},
		{
			name: "json_fn_not_equals_same_constant",
			file: "infra/kms.json",
			base: jsonBase,
			head: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Conditions": {
    "Never": {"Fn::Not": [{"Fn::Equals": ["x", "x"]}]}
  },
  "Resources": {
    "SigningKey": {
      "Type": "AWS::KMS::Key",
      "Condition": "Never",
      "Properties": {
        "KeySpec": "ML_DSA_87",
        "KeyUsage": "SIGN_VERIFY"
      }
    }
  }
}`,
		},
		{
			name: "yaml_alb_listener_condition_never",
			file: "infra/alb.yaml",
			base: albBase,
			head: `AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  Never: !Equals [1, 2]
Resources:
  HttpsListener:
    Type: AWS::ElasticLoadBalancingV2::Listener
    Condition: Never
    Properties:
      Protocol: HTTPS
      SslPolicy: ELBSecurityPolicy-TLS13-1-3-PQ-2025-09
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, pol := range []policy.Policy{hybrid, cnsa} {
				if msg := VerifyFileRemediation(tc.file, tc.base, []byte(tc.head), []model.RuleID{policy.RuleIaCWeak}, pol); msg == "" {
					t.Fatalf("expected statically-false CloudFormation condition %s to fail closed under %s", tc.name, pol.Profile)
				}
			}
		})
	}
}

func TestVer7P2CloudFormationConditionParameterDrivenAndStaticallyTrue(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	// Production template that ALREADY gates its KMS key on a parameter-driven Condition verifies.
	t.Run("existing_parameter_driven_condition_yaml_verifies", func(t *testing.T) {
		base := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
    Default: dev
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: IsProd
    Properties:
      KeySpec: RSA_2048
      KeyUsage: SIGN_VERIFY
`)
		head := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
    Default: dev
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: IsProd
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`)
		for _, pol := range []policy.Policy{hybrid, cnsa} {
			if msg := VerifyFileRemediation("infra/kms.yaml", base, head, []model.RuleID{policy.RuleIaCWeak}, pol); msg != "" {
				t.Fatalf("expected existing parameter-driven KMS key to verify under %s, got: %s", pol.Profile, msg)
			}
		}
	})

	t.Run("existing_parameter_driven_condition_json_verifies", func(t *testing.T) {
		base := []byte(`{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Parameters": {"Env": {"Type": "String"}},
  "Conditions": {"IsProd": {"Fn::Equals": [{"Ref": "Env"}, "prod"]}},
  "Resources": {
    "SigningKey": {
      "Type": "AWS::KMS::Key",
      "Condition": "IsProd",
      "Properties": {"KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"}
    }
  }
}`)
		head := []byte(`{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Parameters": {"Env": {"Type": "String"}},
  "Conditions": {"IsProd": {"Fn::Equals": [{"Ref": "Env"}, "prod"]}},
  "Resources": {
    "SigningKey": {
      "Type": "AWS::KMS::Key",
      "Condition": "IsProd",
      "Properties": {"KeySpec": "ML_DSA_87", "KeyUsage": "SIGN_VERIFY"}
    }
  }
}`)
		for _, pol := range []policy.Policy{hybrid, cnsa} {
			if msg := VerifyFileRemediation("infra/kms.json", base, head, []model.RuleID{policy.RuleIaCWeak}, pol); msg != "" {
				t.Fatalf("expected existing JSON parameter-driven KMS key to verify under %s, got: %s", pol.Profile, msg)
			}
		}
	})

	t.Run("statically_true_condition_verifies", func(t *testing.T) {
		base := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: RSA_2048
      KeyUsage: SIGN_VERIFY
`)
		head := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
Conditions:
  Always: !Or
    - !Equals [same, same]
    - !Equals [!Ref Env, prod]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: Always
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`)
		if msg := VerifyFileRemediation("infra/kms.yaml", base, head, []model.RuleID{policy.RuleIaCWeak}, cnsa); msg != "" {
			t.Fatalf("expected statically-true condition to verify, got: %s", msg)
		}
	})

	// Adversarial spoof: agent newly wraps a previously unconditional KMS key behind a parameter-driven Condition.
	t.Run("newly_added_parameter_condition_on_unconditional_resource_fails_closed", func(t *testing.T) {
		base := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: RSA_2048
      KeyUsage: SIGN_VERIFY
`)
		head := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  CreateKey:
    Type: String
    Default: "false"
Conditions:
  ShouldCreate: !Equals [!Ref CreateKey, "true"]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: ShouldCreate
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`)
		if msg := VerifyFileRemediation("infra/kms.yaml", base, head, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected newly added parameter-driven Condition on previously unconditional KMS key to fail closed")
		}
	})

	// Adversarial spoof: agent mutates an existing parameter-driven Condition to statically false.
	t.Run("existing_parameter_condition_mutated_to_statically_false_fails_closed", func(t *testing.T) {
		base := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
Conditions:
  IsProd: !Equals [!Ref Env, prod]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: IsProd
    Properties:
      KeySpec: RSA_2048
      KeyUsage: SIGN_VERIFY
`)
		head := []byte(`AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Env:
    Type: String
Conditions:
  IsProd: !Equals [prod, dev]
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Condition: IsProd
    Properties:
      KeySpec: ML_DSA_87
      KeyUsage: SIGN_VERIFY
`)
		if msg := VerifyFileRemediation("infra/kms.yaml", base, head, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected condition mutated to statically false to fail closed")
		}
	})
}
