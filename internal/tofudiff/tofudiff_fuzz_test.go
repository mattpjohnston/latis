package tofudiff_test

import (
	"net/netip"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/tofudiff"
)

func FuzzCompareTofuPlan(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"format_version":"1.2","resource_changes":[{"address":"aws_security_group.a","mode":"managed","type":"aws_security_group","name":"a","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["0.0.0.0/0"]}]},"after_unknown":{}}}]}`),
		[]byte(`{"format_version":"1.2","resource_changes":[{"address":"aws_iam_policy.p","mode":"managed","type":"aws_iam_policy","name":"p","change":{"actions":["update"],"before":{"policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:*\",\"Resource\":\"*\"}]}"},"after":{"policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::b/*\"}]}"},"after_unknown":{}}}]}`),
		[]byte(`{"format_version":"1.2","resource_changes":[{"address":"aws_db_instance.d","mode":"managed","type":"aws_db_instance","name":"d","change":{"actions":["update"],"before":{"publicly_accessible":false,"storage_encrypted":true},"after":{"publicly_accessible":true,"storage_encrypted":false},"after_unknown":{"publicly_accessible":true}}}]}`),
		[]byte(`{"format_version":"1.2","resource_changes":[{"address":"aws_lb_listener.l","mode":"managed","type":"aws_lb_listener","name":"l","change":{"actions":["update"],"before":{"ssl_policy":"ELBSecurityPolicy-TLS13-1-2-2021-06"},"after":{"ssl_policy":"ELBSecurityPolicy-UNKNOWN"},"after_unknown":{}}}]}`),
		[]byte(`{"format_version":"1.2","resource_changes":[{"address":"terraform_data.x","mode":"managed","type":"terraform_data","name":"x","change":{"actions":["create"],"before":null,"after":{"input":"hi"},"after_unknown":{"id":true}}}]}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		res := tofudiff.ComparePlanBytes(data, tofudiff.Options{NoExec: true})
		if !res.Outcome.IsValid() {
			t.Fatalf("invalid outcome %q", res.Outcome)
		}
		if !res.ReasonCode.IsValid() {
			t.Fatalf("invalid reason code %q", res.ReasonCode)
		}
		if res.Outcome == model.OutcomeDisproven {
			if res.ReasonCode != model.ReasonCounterexampleFound {
				t.Fatalf("disproven outcome has reason %q, want %q", res.ReasonCode, model.ReasonCounterexampleFound)
			}
			if res.Counterexample == nil {
				t.Fatal("disproven outcome returned nil counterexample")
			}
			if err := res.Counterexample.ValidateInvariants(); err != nil {
				t.Fatalf("invalid counterexample: %v", err)
			}
			if !res.Counterexample.ReproducibleInEvaluator {
				t.Fatal("counterexample must set ReproducibleInEvaluator=true")
			}
			if cidrRaw, ok := res.Counterexample.Input["cidr"].(string); ok {
				if _, err := netip.ParsePrefix(cidrRaw); err != nil {
					t.Fatalf("invalid counterexample CIDR %q: %v", cidrRaw, err)
				}
			}
		} else if res.Counterexample != nil {
			t.Fatalf("non-disproven outcome %q returned non-nil counterexample %+v", res.Outcome, res.Counterexample)
		}
	})
}
