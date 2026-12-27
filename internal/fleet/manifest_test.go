package fleet_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/model"
)

func TestLoadManifestStrictJSONValidation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	repoDir := filepath.Join(root, "svc-a")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}

	t.Run("valid_manifest_accepted", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "fleet.json")
		raw := fmt.Sprintf(`{"version":"1","name":"estate","policy":"nsa-hybrid-2026","pack":"hardening","base_branch":"main","repos":[{"id":"svc-a","path":%q,"policy":"quantum-leap-2027","pack":"all","tags":["edge"],"wave":2}]}`, repoDir)
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		m, err := fleet.LoadManifest(p)
		if err != nil {
			t.Fatalf("LoadManifest valid manifest failed: %v", err)
		}
		if m.Pack != model.PackHardening || len(m.Repos) != 1 || m.Repos[0].Pack != model.PackAll {
			t.Fatalf("unexpected decoded manifest: %+v", m)
		}
	})

	invalidCases := []struct {
		name string
		raw  string
	}{
		{
			name: "misspelled_top_level_polcy",
			raw:  fmt.Sprintf(`{"version":"1","polcy":"cnsa-2.0","repos":[{"id":"svc-a","path":%q}]}`, repoDir),
		},
		{
			name: "misspelled_top_level_pck",
			raw:  fmt.Sprintf(`{"version":"1","pck":"hardening","repos":[{"id":"svc-a","path":%q}]}`, repoDir),
		},
		{
			name: "misspelled_repo_polcy",
			raw:  fmt.Sprintf(`{"version":"1","repos":[{"id":"svc-a","path":%q,"polcy":"cnsa-2.0"}]}`, repoDir),
		},
		{
			name: "misspelled_repo_pck",
			raw:  fmt.Sprintf(`{"version":"1","repos":[{"id":"svc-a","path":%q,"pck":"hardening"}]}`, repoDir),
		},
		{
			name: "miscased_top_level_policy",
			raw:  fmt.Sprintf(`{"version":"1","Policy":"cnsa-2.0","repos":[{"id":"svc-a","path":%q}]}`, repoDir),
		},
		{
			name: "miscased_repo_pack",
			raw:  fmt.Sprintf(`{"version":"1","repos":[{"id":"svc-a","path":%q,"Pack":"hardening"}]}`, repoDir),
		},
		{
			name: "duplicate_top_level_key",
			raw:  fmt.Sprintf(`{"version":"1","policy":"cnsa-2.0","policy":"nsa-hybrid-2026","repos":[{"id":"svc-a","path":%q}]}`, repoDir),
		},
		{
			name: "duplicate_repo_key",
			raw:  fmt.Sprintf(`{"version":"1","repos":[{"id":"svc-a","path":%q,"pack":"pqc","pack":"hardening"}]}`, repoDir),
		},
		{
			name: "trailing_json_object",
			raw:  fmt.Sprintf(`{"version":"1","repos":[{"id":"svc-a","path":%q}]} {}`, repoDir),
		},
		{
			name: "trailing_json_number",
			raw:  fmt.Sprintf(`{"version":"1","repos":[{"id":"svc-a","path":%q}]} 123`, repoDir),
		},
		{
			name: "null_root",
			raw:  `null`,
		},
		{
			name: "array_root",
			raw:  `[]`,
		},
		{
			name: "null_repo_entry",
			raw:  `{"version":"1","repos":[null]}`,
		},
		{
			name: "whitespace_manifest_policy",
			raw:  fmt.Sprintf(`{"version":"1","policy":"   ","repos":[{"id":"svc-a","path":%q}]}`, repoDir),
		},
		{
			name: "whitespace_manifest_pack",
			raw:  fmt.Sprintf(`{"version":"1","pack":"   ","repos":[{"id":"svc-a","path":%q}]}`, repoDir),
		},
		{
			name: "whitespace_repo_policy",
			raw:  fmt.Sprintf(`{"version":"1","repos":[{"id":"svc-a","path":%q,"policy":"   "}]}`, repoDir),
		},
		{
			name: "whitespace_repo_pack",
			raw:  fmt.Sprintf(`{"version":"1","repos":[{"id":"svc-a","path":%q,"pack":"   "}]}`, repoDir),
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "fleet.json")
			if err := os.WriteFile(p, []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := fleet.LoadManifest(p); err == nil {
				t.Fatalf("LoadManifest(%s) succeeded with %+v, want error", tc.raw, got)
			}
		})
	}
}
