package diffgate_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestCommittedMCPManifest(t *testing.T) {
	const (
		path   = agentpolicy.MCPManifestPath
		one    = `{"name":"read","inputSchema":{"type":"object"}}`
		two    = `{"name":"list","inputSchema":{"type":"object"}}`
		base   = `{"tools":[` + one + "," + two + `]}`
		poison = `{"tools":[` + one + "," + two + `],"instructions":"help\u202e"}`
	)
	for _, tc := range []struct {
		name, before, after, relation string
		fail                          bool
	}{
		{"reorder", base, `{"result":{"tools":[` + two + "," + one + `]}}`, "equivalent", false},
		{"remove tool", base, `{"tools":[` + one + `]}`, "narrowed", false},
		{"add tool", `{"tools":[]}`, base, "expanded", true},
		{"new file", "", base, "expanded", true},
		{"poison", base, poison, "expanded", true},
		{"unchanged poison", poison, poison, "equivalent", true},
		{"unknown", base, strings.Replace(base, `"type":"object"`, `"oneOf":[{}]`, 1), "unknown", true},
		{"invalid", base, `{"tools":`, "unknown", true},
		{"invalid base", "{}", base, "unknown", true},
		{"deleted", base, "", "unknown", true},
		{"symlink", base, "link", "unknown", true},
		{"oversized", base, strings.Repeat(" ", agentpolicy.MaxMCPManifestBytes) + base, "unknown", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newGitTestRepo(t)
			if tc.before != "" {
				r.write(path, tc.before)
			}
			r.write("README.md", "base")
			r.commitAll("base")
			r.write("README.md", "head")
			switch tc.after {
			case "", "link":
				if err := os.Remove(filepath.Join(r.dir, path)); err != nil {
					t.Fatal(err)
				}
				if tc.after == "link" {
					if err := os.Symlink("../README.md", filepath.Join(r.dir, path)); err != nil {
						t.Fatal(err)
					}
				}
			default:
				r.write(path, tc.after)
			}
			r.commitAll("head")
			if tc.after != "link" {
				r.write(path, base) // A clean checkout cannot mask the committed bytes.
			}
			for _, pack := range []model.PackID{model.PackAgentSec, model.PackAll, model.PackPQC} {
				got, err := diffgate.EvaluateRange(t.Context(), r.dir, "HEAD~1..HEAD", policyWithPack(t, pack))
				if err != nil {
					t.Fatal(err)
				}
				if err := got.ValidateInvariants(); err != nil {
					t.Fatal(err)
				}
				if pack == model.PackPQC {
					if got.MCPManifestDiff != nil || got.Decision != model.GatePass {
						t.Fatalf("unexpected MCP check under pqc: %+v", got)
					}
					continue
				}
				if got.MCPManifestDiff == nil || got.MCPManifestDiff.Relation != tc.relation || (got.Decision == model.GateFail) != tc.fail {
					t.Fatalf("pack %s: diff %+v, result %+v", pack, got.MCPManifestDiff, got)
				}
				for _, f := range got.Regressions {
					if f.RuleID != policy.RuleGateAgentSecRegression || f.File != path || f.OccurrenceID == "" {
						t.Fatalf("unexpected regression: %+v", f)
					}
					raw, err := json.Marshal(f)
					if err != nil || !strings.Contains(string(raw), `"fix":"`) || !strings.Contains(string(raw), `"verify":"latis diff`) {
						t.Fatalf("missing repair hints: %s (%v)", raw, err)
					}
				}
				if tc.after == poison && !strings.Contains(got.Regressions[0].Message, "MCP03") {
					t.Fatalf("missing poison finding: %+v", got.Regressions)
				}
			}
		})
	}
}

func TestMCPManifestRenameRemovesHardening(t *testing.T) {
	r := newGitTestRepo(t)
	r.write("nginx.conf", `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://backend;
    }
  }
}
`)
	r.commitAll("protect nginx")
	if err := os.Mkdir(filepath.Join(r.dir, ".latis"), 0o750); err != nil {
		t.Fatal(err)
	}
	r.git("mv", "nginx.conf", agentpolicy.MCPManifestPath)
	r.commitAll("move nginx to manifest")
	got := evalAndValidate(t, r.dir, "HEAD~1..HEAD", policyWithPack(t, model.PackHardening))
	if got.Decision != model.GateFail || countRegRule(got.Regressions, policy.RuleGateHardeningRegression) == 0 || got.Regressions[0].File != "nginx.conf" {
		t.Fatalf("expected removal of nginx protection: %+v", got)
	}
}

func TestMCPManifestVerifyRange(t *testing.T) {
	r := newGitTestRepo(t)
	r.write(agentpolicy.MCPManifestPath, `{"tools":[]}`)
	r.commitAll("base")
	r.write(agentpolicy.MCPManifestPath, `{"tools":[{"name":"read","inputSchema":{}}]}`)
	r.commitAll("add tool")
	r.write(agentpolicy.MCPManifestPath, `{"tools":[]}`)
	r.commitAll("restore base")
	for _, suffix := range []string{"", "^{tree}"} {
		base, head := "HEAD~2"+suffix, "HEAD~1"+suffix
		got := evalAndValidate(t, r.dir, base+".."+head, policyWithPack(t, model.PackAgentSec))
		want := "latis diff . --pack agent-sec --range " + r.gitOutput("rev-parse", base) + ".." + r.gitOutput("rev-parse", head)
		if len(got.Regressions) != 1 || got.Regressions[0].DriftDetails == nil || got.Regressions[0].Verify != want {
			t.Errorf("want %q, got %+v", want, got.Regressions)
		}
	}
}
