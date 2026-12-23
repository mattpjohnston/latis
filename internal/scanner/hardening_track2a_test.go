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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

type symlinkMemSSHTree struct {
	files map[string][]byte
	links map[string]string
}

func (s *symlinkMemSSHTree) ListPaths() ([]string, error) {
	out := make([]string, 0, len(s.files)+len(s.links))
	for p := range s.files {
		out = append(out, p)
	}
	for p := range s.links {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func (s *symlinkMemSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	if target, ok := s.links[rel]; ok {
		return nil, true, target, nil
	}
	if b, ok := s.files[rel]; ok {
		return b, false, "", nil
	}
	return nil, false, "", os.ErrNotExist
}

func TestInspectSSHIncludeGraphLoop9SymlinkSemantics(t *testing.T) {
	t.Parallel()
	t.Run("B8.3b repeated symlink targets hit visit budget", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config": []byte("Include */10.conf\n"),
				"ssh/shared.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
			links: make(map[string]string, 257),
		}
		for i := 1; i <= 257; i++ {
			tree.links[fmt.Sprintf("ssh/dir%03d/10.conf", i)] = "../shared.conf"
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if !graph.Incomplete || !graph.Indeterminate {
			t.Fatalf("expected Incomplete=true and Indeterminate=true, got %+v", graph)
		}
		if len(graph.BranchErrors) != 1 || !strings.Contains(graph.BranchErrors[0].Error(), "expansion limit") {
			t.Fatalf("expected 1 expansion-limit error, got %+v", graph.BranchErrors)
		}
		if _, err := scanner.ResolveSSHConfigFromTree("ssh/sshd_config", tree); err == nil || !strings.Contains(err.Error(), "expansion limit") {
			t.Fatalf("expected ResolveSSHConfigFromTree expansion limit error, got %v", err)
		}
	})

	t.Run("B8.2 symlink targets with brackets stay literal", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config":         []byte("Include active/*.conf\nInclude oth*/10.conf\n"),
				"ssh/profiles[1]/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
				"ssh/profiles[1]/a.conf":  []byte("KexAlgorithms mlkem768x25519-sha256\n"),
				"ssh/profiles1/10.conf":   []byte("KexAlgorithms curve25519-sha256\n"),
				"ssh/profiles1/a.conf":    []byte("KexAlgorithms curve25519-sha256\n"),
			},
			links: map[string]string{
				"ssh/active":        "profiles[1]",
				"ssh/other/10.conf": "../profiles[1]/a.conf",
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if graph.Indeterminate || len(graph.BranchErrors) != 0 {
			t.Fatalf("unexpected graph errors: indeterminate=%v errs=%+v", graph.Indeterminate, graph.BranchErrors)
		}
		if !graph.IncludedPaths["ssh/profiles[1]/10.conf"] || !graph.IncludedPaths["ssh/profiles[1]/a.conf"] {
			t.Fatalf("expected literal bracket targets recorded, got %+v", graph.IncludedPaths)
		}
		if graph.IncludedPaths["ssh/profiles1/10.conf"] || graph.IncludedPaths["ssh/profiles1/a.conf"] {
			t.Fatalf("unexpected glob expansion of symlink target into profiles1: %+v", graph.IncludedPaths)
		}
	})

	t.Run("B8.4 cumulative dir and leaf hops fail at 17", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config": []byte("Include active/*.conf\n"),
				"ssh/base.conf":   []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
			links: map[string]string{
				"ssh/active": "profiles",
			},
		}
		prev := "../base.conf"
		for i := 15; i >= 1; i-- {
			name := fmt.Sprintf("link%d", i)
			tree.links["ssh/profiles/"+name] = prev
			prev = name
		}
		tree.links["ssh/profiles/10.conf"] = prev

		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if !graph.Indeterminate || len(graph.BranchErrors) == 0 || !strings.Contains(strings.ToLower(graph.BranchErrors[0].Error()), "symlink loop or depth exceeded") {
			t.Fatalf("expected indeterminate symlink depth error, got %+v", graph)
		}
		if _, err := scanner.ResolveSSHConfigFromTree("ssh/sshd_config", tree); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink loop or depth exceeded") {
			t.Fatalf("expected ResolveSSHConfigFromTree symlink depth error, got %v", err)
		}
	})
}

func TestInspectSSHIncludeGraphLoop10SymlinkDiscoveryOrderAndSlashes(t *testing.T) {
	t.Parallel()
	t.Run("B9.1 records traversed symlink entries in IncludedPaths", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config": []byte("Include active/*.conf\n"),
				"ssh/base.conf":   []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
			links: map[string]string{
				"ssh/active":           "profiles",
				"ssh/profiles/10.conf": "../base.conf",
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if graph.Indeterminate || len(graph.BranchErrors) != 0 {
			t.Fatalf("unexpected graph errors: indeterminate=%v errs=%+v", graph.Indeterminate, graph.BranchErrors)
		}
		for _, want := range []string{"ssh/active", "ssh/profiles/10.conf", "ssh/active/10.conf", "ssh/base.conf"} {
			if !graph.IncludedPaths[want] {
				t.Fatalf("expected %s in IncludedPaths, got %+v", want, graph.IncludedPaths)
			}
		}
	})

	t.Run("B9.2 sorts complete logical paths in C byte order", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config": []byte("Include */10.conf\n"),
				"ssh/a/10.conf":   []byte("KexAlgorithms mlkem768x25519-sha256\n"),
				"ssh/a-/10.conf":  []byte("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"),
			},
		}
		resolved, err := scanner.ResolveSSHConfigFromTree("ssh/sshd_config", tree)
		if err != nil {
			t.Fatalf("ResolveSSHConfigFromTree: %v", err)
		}
		got := resolved.Includes[0]
		if len(got) != 2 || got[0].RelPath != "ssh/a-/10.conf" || got[1].RelPath != "ssh/a/10.conf" {
			t.Fatalf("expected [ssh/a-/10.conf, ssh/a/10.conf], got %+v", got)
		}
	})

	t.Run("B9.3 skips valid file symlinks in wildcard dir position and rejects invalid intermediate targets", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/config":           []byte("Include */10.conf\n"),
				"ssh/notes":            []byte("# harmless\n"),
				"ssh/profiles/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
			links: map[string]string{
				"ssh/sshd_config": "config",
				"ssh/current":     "notes",
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if graph.Indeterminate || len(graph.BranchErrors) != 0 {
			t.Fatalf("expected clean graph with valid file symlinks, indeterminate=%v errs=%+v", graph.Indeterminate, graph.BranchErrors)
		}
		if _, err := scanner.ResolveSSHConfigFromTree("ssh/sshd_config", tree); err != nil {
			t.Fatalf("expected ResolveSSHConfigFromTree to succeed, got %v", err)
		}

		tree.links["ssh/bad"] = "config/sub"
		badGraph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if !badGraph.Indeterminate || len(badGraph.BranchErrors) == 0 {
			t.Fatalf("expected indeterminate error for bad intermediate symlink target, got %+v", badGraph)
		}
		if _, err := scanner.ResolveSSHConfigFromTree("ssh/sshd_config", tree); err == nil {
			t.Fatalf("expected ResolveSSHConfigFromTree to fail for ssh/bad -> config/sub")
		}
	})

	t.Run("B9.4 plain missing literal directory stays non-indeterminate in backup graph", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config.old": []byte("Include archive/10.conf\n"),
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config.old", tree)
		if graph.Indeterminate || len(graph.BranchErrors) != 1 {
			t.Fatalf("expected Indeterminate=false and 1 branch error, got indeterminate=%v errs=%+v", graph.Indeterminate, graph.BranchErrors)
		}
		if _, err := scanner.ResolveSSHConfigFromTree("ssh/sshd_config.old", tree); err == nil {
			t.Fatalf("expected ResolveSSHConfigFromTree to fail for missing archive/10.conf")
		}
	})

	t.Run("N9.1 trailing slash rejected on both absolute and relative patterns", func(t *testing.T) {
		for _, pat := range []string{"/etc/ssh/sub/10.conf/", "/etc/ssh/sub/*.conf/", "sub/10.conf/", "sub/*.conf/"} {
			tree := &symlinkMemSSHTree{
				files: map[string][]byte{
					"ssh/sshd_config": []byte("Include " + pat + "\n"),
					"ssh/sub/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
				},
			}
			if _, err := scanner.ResolveSSHConfigFromTree("ssh/sshd_config", tree); err == nil {
				t.Fatalf("expected trailing-slash pattern %q to fail closed on regular file", pat)
			}
		}
	})
}

func TestInspectSSHIncludeGraphLoop11DirDepsRootGlobsAndBudget(t *testing.T) {
	t.Parallel()
	t.Run("B10.1 literal file alias recorded while wildcard file alias skipped", func(t *testing.T) {
		litTree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config": []byte("Include active/*.conf\n"),
				"ssh/notes":       []byte("# regular file\n"),
			},
			links: map[string]string{
				"ssh/active": "notes",
			},
		}
		litGraph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", litTree)
		if !litGraph.IncludedPaths["ssh/active"] {
			t.Fatalf("expected literal ssh/active recorded in IncludedPaths, got %+v", litGraph.IncludedPaths)
		}

		wcTree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config":      []byte("Include */10.conf\n"),
				"ssh/notes":            []byte("# regular file\n"),
				"ssh/profiles/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
			links: map[string]string{
				"ssh/current": "notes",
			},
		}
		wcGraph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", wcTree)
		if wcGraph.Indeterminate || len(wcGraph.BranchErrors) != 0 {
			t.Fatalf("unexpected wildcard errors: indeterminate=%v errs=%+v", wcGraph.Indeterminate, wcGraph.BranchErrors)
		}
		if wcGraph.IncludedPaths["ssh/current"] {
			t.Fatalf("expected incidental wildcard file symlink ssh/current NOT recorded, got %+v", wcGraph.IncludedPaths)
		}
	})

	t.Run("B10.2 bracket-bearing sshRoot stays literal for glob and literal includes", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh[1]/sshd_config":      []byte("Include active/*.conf\nInclude profiles/10.conf\n"),
				"ssh[1]/profiles/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
			links: map[string]string{
				"ssh[1]/active": "profiles",
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh[1]/sshd_config", tree)
		if graph.Indeterminate || len(graph.BranchErrors) != 0 {
			t.Fatalf("unexpected bracket root errors: indeterminate=%v errs=%+v", graph.Indeterminate, graph.BranchErrors)
		}
		for _, want := range []string{"ssh[1]/active", "ssh[1]/profiles/10.conf"} {
			if !graph.IncludedPaths[want] {
				t.Fatalf("expected %s in IncludedPaths, got %+v", want, graph.IncludedPaths)
			}
		}
		if _, err := scanner.ResolveSSHConfigFromTree("ssh[1]/sshd_config", tree); err != nil {
			t.Fatalf("expected ResolveSSHConfigFromTree to succeed under ssh[1]/, got %v", err)
		}
	})

	t.Run("B10.3 tracks directory deps for resolved traversal without promoting backup dirs", func(t *testing.T) {
		activeTree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config":      []byte("Include archive/../profiles/10.conf\n"),
				"ssh/archive/keep":     []byte("# dir exists\n"),
				"ssh/profiles/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
		}
		activeGraph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", activeTree)
		if !activeGraph.DirDeps["ssh/archive"] {
			t.Fatalf("expected ssh/archive in DirDeps, got %+v", activeGraph.DirDeps)
		}

		backupTree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config.old": []byte("Include archive/10.conf\n"),
				"ssh/archive/keep":    []byte("# dir exists but 10.conf missing\n"),
			},
		}
		backupGraph := scanner.InspectSSHIncludeGraph("ssh/sshd_config.old", backupTree)
		if backupGraph.Indeterminate {
			t.Fatalf("expected backup Indeterminate=false, got %+v", backupGraph)
		}
		if backupGraph.DirDeps["ssh/archive"] {
			t.Fatalf("expected existing ssh/archive NOT promoted into DirDeps for missing backup file, got %+v", backupGraph.DirDeps)
		}
	})

	t.Run("N10.1 records dangling symlink matched by wildcard dir", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config": []byte("Include bad*/*.conf\n"),
			},
			links: map[string]string{
				"ssh/bad": "missing",
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if !graph.Indeterminate || !graph.IncludedPaths["ssh/bad"] {
			t.Fatalf("expected Indeterminate=true and ssh/bad in IncludedPaths, got %+v", graph)
		}
	})

	t.Run("N10.2 visits a-/ before a/ even when truncated at visit budget", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config": []byte("Include */*.conf\n"),
				"ssh/a-/10.conf":  []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
		}
		for i := 1; i <= 257; i++ {
			tree.files[fmt.Sprintf("ssh/a/%03d.conf", i)] = []byte("KexAlgorithms mlkem768x25519-sha256\n")
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if !graph.Incomplete || !graph.Indeterminate {
			t.Fatalf("expected Incomplete=true and Indeterminate=true, got %+v", graph)
		}
		if !graph.IncludedPaths["ssh/a-/10.conf"] {
			t.Fatalf("expected lexically first ssh/a-/10.conf visited before truncation")
		}
	})

	t.Run("N10.3 does not expand or record aliases after visit budget is exhausted", func(t *testing.T) {
		var cfg strings.Builder
		files := make(map[string][]byte, 258)
		for i := 1; i <= 256; i++ {
			name := fmt.Sprintf("lit/%03d.conf", i)
			fmt.Fprintf(&cfg, "Include %s\n", name)
			files["ssh/"+name] = []byte("KexAlgorithms mlkem768x25519-sha256\n")
		}
		cfg.WriteString("Include alias*/*.conf\n")
		files["ssh/sshd_config"] = []byte(cfg.String())
		files["ssh/profiles/10.conf"] = []byte("KexAlgorithms mlkem768x25519-sha256\n")
		tree := &symlinkMemSSHTree{
			files: files,
			links: map[string]string{
				"ssh/alias": "profiles",
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if !graph.Incomplete || !graph.Indeterminate {
			t.Fatalf("expected Incomplete=true and Indeterminate=true, got %+v", graph)
		}
		if graph.IncludedPaths["ssh/alias"] {
			t.Fatalf("expected ssh/alias NOT recorded after visit budget exhausted, got %+v", graph.IncludedPaths)
		}
	})
}

type countingSymlinkMemSSHTree struct {
	files map[string][]byte
	links map[string]string
	reads int
}

func (c *countingSymlinkMemSSHTree) ListPaths() ([]string, error) {
	out := make([]string, 0, len(c.files)+len(c.links))
	for p := range c.files {
		out = append(out, p)
	}
	for p := range c.links {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func (c *countingSymlinkMemSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	c.reads++
	if target, ok := c.links[rel]; ok {
		return nil, true, target, nil
	}
	if b, ok := c.files[rel]; ok {
		return b, false, "", nil
	}
	return nil, false, "", os.ErrNotExist
}

func TestInspectSSHIncludeGraphLoop12BranchDepsAndBudgetReads(t *testing.T) {
	t.Parallel()
	t.Run("B11.2 dead sibling wildcard branch does not pollute DirDeps", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config.old":  []byte("Include */10.conf\n"),
				"ssh/profiles/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
				"ssh/archive/keep":     []byte("# unrelated dir\n"),
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config.old", tree)
		if graph.Indeterminate || len(graph.BranchErrors) != 0 {
			t.Fatalf("unexpected graph errors: indeterminate=%v errs=%+v", graph.Indeterminate, graph.BranchErrors)
		}
		if !graph.DirDeps["ssh/profiles"] {
			t.Fatalf("expected matching ssh/profiles in DirDeps, got %+v", graph.DirDeps)
		}
		if graph.DirDeps["ssh/archive"] {
			t.Fatalf("expected non-matching sibling ssh/archive excluded from DirDeps, got %+v", graph.DirDeps)
		}
	})

	t.Run("N11.1 stops before expanding or reading any pattern after 256 visits", func(t *testing.T) {
		cases := []struct {
			name        string
			extraLine   string
			alias       string
			target      string
			wantLimit   bool
			extraFile   string
			checkAbsent string
		}{
			{
				name:      "exactly 256 visits without extra pattern",
				wantLimit: false,
			},
			{
				name:        "successful alias glob after 256 visits",
				extraLine:   "Include alias*/*.conf\n",
				alias:       "ssh/alias",
				target:      "profiles",
				extraFile:   "ssh/profiles/10.conf",
				wantLimit:   true,
				checkAbsent: "ssh/alias",
			},
			{
				name:        "unmatched alias glob after 256 visits",
				extraLine:   "Include empty*/*.conf\n",
				alias:       "ssh/empty",
				target:      "empty_dir",
				extraFile:   "ssh/empty_dir/keep.txt",
				wantLimit:   true,
				checkAbsent: "ssh/empty",
			},
			{
				name:        "dangling alias glob after 256 visits",
				extraLine:   "Include bad*/*.conf\n",
				alias:       "ssh/bad",
				target:      "missing",
				wantLimit:   true,
				checkAbsent: "ssh/bad",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var cfg strings.Builder
				files := make(map[string][]byte, 259)
				for i := 1; i <= 256; i++ {
					name := fmt.Sprintf("lit/%03d.conf", i)
					fmt.Fprintf(&cfg, "Include %s\n", name)
					files["ssh/"+name] = []byte("KexAlgorithms mlkem768x25519-sha256\n")
				}
				cfg.WriteString(tc.extraLine)
				files["ssh/sshd_config"] = []byte(cfg.String())
				if tc.extraFile != "" {
					files[tc.extraFile] = []byte("KexAlgorithms mlkem768x25519-sha256\n")
				}
				links := map[string]string{}
				if tc.alias != "" {
					links[tc.alias] = tc.target
				}
				tree := &countingSymlinkMemSSHTree{files: files, links: links}
				graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
				if graph.Incomplete != tc.wantLimit || graph.Indeterminate != tc.wantLimit {
					t.Fatalf("expected Incomplete=%v Indeterminate=%v, got %+v", tc.wantLimit, tc.wantLimit, graph)
				}
				if tree.reads != 257 {
					t.Fatalf("expected exactly 257 ReadEntry calls, got %d", tree.reads)
				}
				if tc.checkAbsent != "" && graph.IncludedPaths[tc.checkAbsent] {
					t.Fatalf("expected %s NOT recorded after visit budget exhausted", tc.checkAbsent)
				}

				resolveTree := &countingSymlinkMemSSHTree{files: files, links: links}
				_, resErr := scanner.ResolveSSHConfigFromTree("ssh/sshd_config", resolveTree)
				if tc.wantLimit {
					if resErr == nil || !strings.Contains(resErr.Error(), "expansion limit") {
						t.Fatalf("N12.3 expected ResolveSSHConfigFromTree expansion limit error, got %v", resErr)
					}
				} else if resErr != nil {
					t.Fatalf("N12.3 expected ResolveSSHConfigFromTree to succeed at 256 visits, got %v", resErr)
				}
				if resolveTree.reads != 257 {
					t.Fatalf("N12.3 expected ResolveSSHConfigFromTree exactly 257 ReadEntry calls, got %d", resolveTree.reads)
				}
			})
		}
	})
}

func TestInspectSSHIncludeGraphLoop14NestedWildcardAlias(t *testing.T) {
	t.Parallel()
	t.Run("B13.1 dead nested alias beneath wildcard stays excluded", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config.old":     []byte("Include */active/*.conf\n"),
				"ssh/live/active/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
				"ssh/profiles/keep":       []byte("#\n"),
			},
			links: map[string]string{
				"ssh/dead/active": "../profiles",
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config.old", tree)
		if graph.Indeterminate || len(graph.BranchErrors) != 0 {
			t.Fatalf("unexpected graph errors: indeterminate=%v errs=%+v", graph.Indeterminate, graph.BranchErrors)
		}
		if graph.IncludedPaths["ssh/dead/active"] {
			t.Fatalf("expected dead nested alias ssh/dead/active excluded from IncludedPaths, got %+v", graph.IncludedPaths)
		}
		for _, absentDir := range []string{"ssh/dead", "ssh/profiles"} {
			if graph.DirDeps[absentDir] {
				t.Fatalf("expected %s excluded from DirDeps, got %+v", absentDir, graph.DirDeps)
			}
		}
	})

	t.Run("B13.1 matching nested alias beneath wildcard is recorded", func(t *testing.T) {
		tree := &symlinkMemSSHTree{
			files: map[string][]byte{
				"ssh/sshd_config":      []byte("Include */active/*.conf\n"),
				"ssh/profiles/10.conf": []byte("KexAlgorithms mlkem768x25519-sha256\n"),
			},
			links: map[string]string{
				"ssh/dead/active": "../profiles",
			},
		}
		graph := scanner.InspectSSHIncludeGraph("ssh/sshd_config", tree)
		if graph.Indeterminate || len(graph.BranchErrors) != 0 {
			t.Fatalf("unexpected graph errors: indeterminate=%v errs=%+v", graph.Indeterminate, graph.BranchErrors)
		}
		if !graph.IncludedPaths["ssh/dead/active"] {
			t.Fatalf("expected matching nested alias ssh/dead/active in IncludedPaths, got %+v", graph.IncludedPaths)
		}
		for _, wantDir := range []string{"ssh/dead", "ssh/profiles"} {
			if !graph.DirDeps[wantDir] {
				t.Fatalf("expected %s in DirDeps, got %+v", wantDir, graph.DirDeps)
			}
		}
	})
}
