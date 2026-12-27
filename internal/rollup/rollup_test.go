package rollup_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/internal/rollup"
)

func TestEstateRollupNDJSONAndDuckDBSQL(t *testing.T) {
	dir := t.TempDir()

	writeCBOM := func(filename, repo string, assets []model.Asset) string {
		t.Helper()
		b, err := output.RenderCBOM(&model.ScanResult{
			Repo:   repo,
			Policy: "nsa-hybrid-2026",
			Assets: assets,
		}, "0.1.0")
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, filename)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	p1 := writeCBOM("repo-a.cbom.json", "org/service-a", []model.Asset{
		{BomRef: "alg:1", Name: "X25519MLKEM768", AssetType: "algorithm", Primitive: "kem", File: "nginx.conf", Line: 10, Posture: model.PosturePQCReady, NISTQuantumLevel: 3},
		{BomRef: "alg:2", Name: "RSA-2048", AssetType: "algorithm", Primitive: "pke", File: "auth.py", Line: 8, Posture: model.PostureQuantumVulnerable},
	})
	p2 := writeCBOM("repo-b.cbom.json", "org/service-b", []model.Asset{
		{BomRef: "alg:1", Name: "RSA-2048", AssetType: "algorithm", Primitive: "pke", File: "legacy.pem", Line: 1, Posture: model.PostureQuantumVulnerable},
		{BomRef: "alg:2", Name: "AES-256-GCM", AssetType: "algorithm", Primitive: "ae", File: "sym.go", Line: 12, Posture: model.PostureQuantumSafe, NISTQuantumLevel: 1},
	})

	sum, err := rollup.AggregateFiles([]string{p1, p2})
	if err != nil {
		t.Fatal(err)
	}
	if sum.TotalRepos != 2 || sum.TotalAssets != 4 || sum.QuantumVulnerable != 2 || sum.PQCReady != 1 || sum.QuantumSafe != 1 {
		t.Fatalf("unexpected rollup summary: %+v", sum)
	}
	if len(sum.TopVulnerable) != 1 || sum.TopVulnerable[0].Name != "RSA-2048" || sum.TopVulnerable[0].Count != 2 {
		t.Fatalf("unexpected top vulnerable ranking: %+v", sum.TopVulnerable)
	}

	ndjson, err := rollup.RenderNDJSON(sum.Assets)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(ndjson)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 NDJSON lines, got %d", len(lines))
	}

	sql := rollup.RenderDuckDBSQL("estate-assets.ndjson")
	if !strings.Contains(sql, "v_estate_repo_posture") || !strings.Contains(sql, "read_json_auto('estate-assets.ndjson')") {
		t.Fatalf("unexpected DuckDB SQL: %s", sql)
	}
}

func TestEstateRollupZeroAssetsDoesNotClaimFullReadiness(t *testing.T) {
	t.Parallel()

	emptyCBOM, err := output.RenderCBOM(&model.ScanResult{
		Repo:   "org/agent-only",
		Policy: "nsa-hybrid-2026",
		Pack:   model.PackAgentSec,
	}, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	sum, err := rollup.AggregateDocuments([]rollup.Document{
		{Name: "agent-only.cbom.json", Data: emptyCBOM},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sum.TotalAssets != 0 || sum.ReadinessAvailable || sum.ReadinessPct != 0.0 {
		t.Fatalf("expected 0-asset estate rollup to report ReadinessAvailable=false ReadinessPct=0, got %+v", sum)
	}
	if len(sum.Repos) != 1 || sum.Repos[0].ReadinessAvailable || sum.Repos[0].ReadinessPct != 0.0 {
		t.Fatalf("expected 0-asset repo summary to report ReadinessAvailable=false ReadinessPct=0, got %+v", sum.Repos)
	}
}
