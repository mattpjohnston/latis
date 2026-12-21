package scanner_test

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestHAProxyBCSrcNotUnconditionallyAvailable(t *testing.T) {
	run := func(t *testing.T, cfg string) bool {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "haproxy.cfg"), []byte(cfg), 0o600); err != nil {
			t.Fatalf("write haproxy.cfg: %v", err)
		}
		pol, err := policy.Default("")
		if err != nil {
			t.Fatalf("policy.Default: %v", err)
		}
		pol.Pack = model.PackHardening
		res, err := scanner.ScanRepo(t.Context(), dir, pol)
		if err != nil {
			t.Fatalf("ScanRepo: %v", err)
		}
		for _, f := range res.ActiveFindings {
			if f.RuleID == policy.RuleHardeningWAF && f.Severity == model.SeverityError {
				return false
			}
		}
		return true
	}

	// src is always present in http-request, so !{ var(txn.x) -m found } is unreachable (no credit).
	if run(t, `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) src
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`) {
		t.Fatal("expected !{ var(txn.x) -m found } after set-var(txn.x) src NOT to grant rate-limit credit")
	}

	// bc_src (backend connection source IP) is unavailable during http-request before server connect;
	// it must NOT be treated as unconditionally always-present, so !{ var(txn.x) -m found } remains reachable.
	if !run(t, `
frontend public
  bind *:80
  mode http
  stick-table type ip size 100k expire 30s store http_req_rate(10s)
  http-request set-var(txn.x) bc_src
  http-request track-sc0 src
  http-request deny deny_status 429 if !{ var(txn.x) -m found } { sc_http_req_rate(0) gt 10 }
`) {
		t.Fatal("expected !{ var(txn.x) -m found } after set-var(txn.x) bc_src to stay reachable and grant rate-limit credit")
	}
}

func TestScanRepoHardeningControlsPopulatedOnlyForPassingHardeningFiles(t *testing.T) {
	dir := t.TempDir()
	goodNginx := `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	badNginx := `http {
  server {
    listen 80;
    location / {
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "good.conf"), []byte(goodNginx), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.conf"), []byte(badNginx), 0o600); err != nil {
		t.Fatal(err)
	}

	polHard, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	polHard.Pack = model.PackHardening
	resHard, err := scanner.ScanRepo(t.Context(), dir, polHard)
	if err != nil {
		t.Fatal(err)
	}
	if len(resHard.HardeningControls["good.conf"]) == 0 {
		t.Fatalf("expected good.conf in HardeningControls, got %+v", resHard.HardeningControls)
	}
	if len(resHard.HardeningControls["bad.conf"]) != 0 {
		t.Fatalf("expected failing bad.conf excluded from HardeningControls, got %+v", resHard.HardeningControls)
	}

	polPQC, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	polPQC.Pack = model.PackPQC
	resPQC, err := scanner.ScanRepo(t.Context(), dir, polPQC)
	if err != nil {
		t.Fatal(err)
	}
	if len(resPQC.HardeningControls) != 0 {
		t.Fatalf("expected empty HardeningControls under pqc pack, got %+v", resPQC.HardeningControls)
	}

	// Root-level testdata/ fixtures must be excluded from HardeningControls.
	if err = os.MkdirAll(filepath.Join(dir, "testdata"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "testdata", "sample.conf"), []byte(goodNginx), 0o600); err != nil {
		t.Fatal(err)
	}
	resRootTD, err := scanner.ScanRepo(t.Context(), dir, polHard)
	if err != nil {
		t.Fatal(err)
	}
	if len(resRootTD.HardeningControls["testdata/sample.conf"]) != 0 {
		t.Fatalf("expected root-level testdata/sample.conf excluded from HardeningControls, got %+v", resRootTD.HardeningControls)
	}
}

type countingMemSSHTree struct {
	files map[string][]byte
	reads int
}

func (c *countingMemSSHTree) ListPaths() ([]string, error) {
	out := make([]string, 0, len(c.files))
	for p := range c.files {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func (c *countingMemSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	c.reads++
	b, ok := c.files[rel]
	if !ok {
		return nil, false, "", os.ErrNotExist
	}
	return b, false, "", nil
}

func TestInspectSSHIncludeGraphStopsAtVisitBudget(t *testing.T) {
	files := make(map[string][]byte, 277)
	var b strings.Builder
	for i := 1; i <= 276; i++ {
		name := fmt.Sprintf("sshd_config.d/%03d.conf", i)
		fmt.Fprintf(&b, "Include %s\n", name)
		files[name] = []byte("KexAlgorithms mlkem768x25519-sha256\n")
	}
	files["sshd_config"] = []byte(b.String())

	tree := &countingMemSSHTree{files: files}
	graph := scanner.InspectSSHIncludeGraph("sshd_config", tree)
	if !graph.Incomplete || !graph.Indeterminate {
		t.Fatalf("expected Incomplete=true and Indeterminate=true, got %+v", graph)
	}
	if len(graph.BranchErrors) != 1 || !strings.Contains(graph.BranchErrors[0].Error(), "expansion limit") {
		t.Fatalf("expected exactly 1 expansion-limit error, got %+v", graph.BranchErrors)
	}
	if graph.IncludedPaths["sshd_config.d/276.conf"] {
		t.Fatalf("expected final 276th file NOT recorded after budget exhaustion")
	}
	if len(graph.IncludedPaths) > 257 || tree.reads > 257 {
		t.Fatalf("expected strictly bounded reads/paths <= 257, got reads=%d included=%d", tree.reads, len(graph.IncludedPaths))
	}
}
