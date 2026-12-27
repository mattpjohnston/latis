package rollup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EstateAsset is a flat, DuckDB-ready row representing one cryptographic asset from a repo CBOM.
type EstateAsset struct {
	Repo             string `json:"repo"`
	CommitSHA        string `json:"commit_sha,omitempty"`
	SourceCBOM       string `json:"source_cbom"`
	BomRef           string `json:"bom_ref"`
	Name             string `json:"name"`
	AssetType        string `json:"asset_type"`
	Primitive        string `json:"primitive,omitempty"`
	OID              string `json:"oid,omitempty"`
	Posture          string `json:"posture"`
	File             string `json:"file,omitempty"`
	Line             int    `json:"line,omitempty"`
	Policy           string `json:"policy,omitempty"`
	NISTQuantumLevel int    `json:"nist_quantum_level"`
}

// RepoSummary aggregates posture counts for one repository inside an estate.
type RepoSummary struct {
	Repo               string  `json:"repo"`
	CommitSHA          string  `json:"commit_sha,omitempty"`
	TotalAssets        int     `json:"total_assets"`
	TestAssets         int     `json:"test_assets,omitempty"`
	PQCReady           int     `json:"pqc_ready"`
	Stopgap            int     `json:"stopgap"`
	QuantumSafe        int     `json:"quantum_safe"`
	QuantumVulnerable  int     `json:"quantum_vulnerable"`
	ReadinessAvailable bool    `json:"readiness_available"`
	ReadinessPct       float64 `json:"readiness_pct"`
}

// VulnerableAlgoCount ranks the most prevalent quantum-vulnerable algorithms across the estate.
type VulnerableAlgoCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Summary holds the multi-repo portfolio cryptographic rollup.
type Summary struct {
	TotalRepos         int                   `json:"total_repos"`
	TotalAssets        int                   `json:"total_assets"`
	TestAssets         int                   `json:"test_assets,omitempty"`
	PQCReady           int                   `json:"pqc_ready"`
	Stopgap            int                   `json:"stopgap"`
	QuantumSafe        int                   `json:"quantum_safe"`
	QuantumVulnerable  int                   `json:"quantum_vulnerable"`
	ReadinessAvailable bool                  `json:"readiness_available"`
	ReadinessPct       float64               `json:"readiness_pct"`
	Repos              []RepoSummary         `json:"repos"`
	TopVulnerable      []VulnerableAlgoCount `json:"top_vulnerable"`
	Assets             []EstateAsset         `json:"-"`
}

type rawCBOM struct {
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    struct {
		Component struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"component"`
	} `json:"metadata"`
	Components []struct {
		Type             string `json:"type"`
		BOMRef           string `json:"bom-ref"`
		Name             string `json:"name"`
		CryptoProperties struct {
			AssetType           string `json:"assetType"`
			OID                 string `json:"oid"`
			AlgorithmProperties *struct {
				Primitive                string `json:"primitive"`
				NISTQuantumSecurityLevel int    `json:"nistQuantumSecurityLevel"`
			} `json:"algorithmProperties"`
		} `json:"cryptoProperties"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"components"`
}

// Document holds raw CycloneDX CBOM JSON bytes and a source label for in-memory rollup aggregation.
type Document struct {
	Name string
	Data []byte
}

// AggregateFiles reads one or more CycloneDX CBOM JSON files and produces an estate rollup.
func AggregateFiles(paths []string) (*Summary, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("at least one CBOM file path is required")
	}
	sortedPaths := append([]string{}, paths...)
	sort.Strings(sortedPaths)

	docs := make([]Document, 0, len(sortedPaths))
	for _, p := range sortedPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read CBOM %s: %w", p, err)
		}
		docs = append(docs, Document{
			Name: filepath.Base(p),
			Data: data,
		})
	}
	return AggregateDocuments(docs)
}

// AggregateDocuments parses pre-read CycloneDX CBOM JSON documents and produces an estate rollup.
func AggregateDocuments(docs []Document) (*Summary, error) {
	if len(docs) == 0 {
		return nil, fmt.Errorf("at least one CBOM document is required")
	}
	sortedDocs := append([]Document{}, docs...)
	sort.SliceStable(sortedDocs, func(i, j int) bool {
		return sortedDocs[i].Name < sortedDocs[j].Name
	})

	summary := &Summary{
		Repos:         []RepoSummary{},
		TopVulnerable: []VulnerableAlgoCount{},
		Assets:        []EstateAsset{},
	}
	vulnCounts := map[string]int{}

	for _, item := range sortedDocs {
		var doc rawCBOM
		if err := json.Unmarshal(item.Data, &doc); err != nil {
			return nil, fmt.Errorf("parse CBOM %s: %w", item.Name, err)
		}
		if doc.BOMFormat != "CycloneDX" {
			return nil, fmt.Errorf("%s is not a CycloneDX document (bomFormat=%q)", item.Name, doc.BOMFormat)
		}

		repoName := doc.Metadata.Component.Name
		if repoName == "" {
			repoName = item.Name
		}
		rs := RepoSummary{
			Repo:      repoName,
			CommitSHA: doc.Metadata.Component.Version,
		}

		for _, c := range doc.Components {
			if c.Type != "cryptographic-asset" {
				continue
			}
			row := EstateAsset{
				Repo:       repoName,
				CommitSHA:  doc.Metadata.Component.Version,
				SourceCBOM: item.Name,
				BomRef:     c.BOMRef,
				Name:       c.Name,
				AssetType:  c.CryptoProperties.AssetType,
				OID:        c.CryptoProperties.OID,
			}
			if c.CryptoProperties.AlgorithmProperties != nil {
				row.Primitive = c.CryptoProperties.AlgorithmProperties.Primitive
				row.NISTQuantumLevel = c.CryptoProperties.AlgorithmProperties.NISTQuantumSecurityLevel
			}
			isTest := false
			for _, prop := range c.Properties {
				switch prop.Name {
				case "latis:posture":
					row.Posture = prop.Value
				case "latis:file":
					row.File = prop.Value
				case "latis:policy":
					row.Policy = prop.Value
				case "latis:line":
					_, _ = fmt.Sscanf(prop.Value, "%d", &row.Line)
				case "latis:is_test":
					isTest = strings.EqualFold(strings.TrimSpace(prop.Value), "true")
				}
			}
			if isTest {
				rs.TestAssets++
				summary.TestAssets++
				continue
			}

			rs.TotalAssets++
			summary.TotalAssets++
			switch row.Posture {
			case "pqc-ready":
				rs.PQCReady++
				summary.PQCReady++
			case "stopgap":
				rs.Stopgap++
				summary.Stopgap++
			case "quantum-safe":
				rs.QuantumSafe++
				summary.QuantumSafe++
			case "quantum-vulnerable":
				rs.QuantumVulnerable++
				summary.QuantumVulnerable++
				vulnCounts[row.Name]++
			}
			summary.Assets = append(summary.Assets, row)
		}

		rs.ReadinessPct, rs.ReadinessAvailable = calcReadiness(rs.TotalAssets, rs.QuantumVulnerable)
		summary.Repos = append(summary.Repos, rs)
	}

	summary.TotalRepos = len(summary.Repos)
	summary.ReadinessPct, summary.ReadinessAvailable = calcReadiness(summary.TotalAssets, summary.QuantumVulnerable)

	for name, cnt := range vulnCounts {
		summary.TopVulnerable = append(summary.TopVulnerable, VulnerableAlgoCount{Name: name, Count: cnt})
	}
	sort.Slice(summary.TopVulnerable, func(i, j int) bool {
		if summary.TopVulnerable[i].Count != summary.TopVulnerable[j].Count {
			return summary.TopVulnerable[i].Count > summary.TopVulnerable[j].Count
		}
		return summary.TopVulnerable[i].Name < summary.TopVulnerable[j].Name
	})
	return summary, nil
}

// RenderNDJSON writes one JSON object per line for zero-copy DuckDB `read_json_auto` ingestion.
func RenderNDJSON(assets []EstateAsset) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, a := range assets {
		if err := enc.Encode(a); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// RenderDuckDBSQL emits a ready-to-run DuckDB SQL script defining estate tables and analytical views.
func RenderDuckDBSQL(ndjsonPath string) string {
	escaped := strings.ReplaceAll(ndjsonPath, "'", "''")
	return fmt.Sprintf(`-- Generated by latis rollup (Tier 2 estate cryptographic inventory for DuckDB)
CREATE OR REPLACE TABLE estate_crypto_assets AS
SELECT * FROM read_json_auto('%s');

CREATE OR REPLACE VIEW v_estate_repo_posture AS
SELECT
  repo,
  commit_sha,
  COUNT(*) AS total_assets,
  COUNT(*) FILTER (WHERE posture = 'pqc-ready') AS pqc_ready,
  COUNT(*) FILTER (WHERE posture = 'stopgap') AS stopgap,
  COUNT(*) FILTER (WHERE posture = 'quantum-safe') AS quantum_safe,
  COUNT(*) FILTER (WHERE posture = 'quantum-vulnerable') AS quantum_vulnerable,
  ROUND(100.0 * (COUNT(*) - COUNT(*) FILTER (WHERE posture = 'quantum-vulnerable')) / NULLIF(COUNT(*), 0), 1) AS readiness_pct
FROM estate_crypto_assets
GROUP BY repo, commit_sha
ORDER BY quantum_vulnerable DESC, repo ASC;

CREATE OR REPLACE VIEW v_estate_vulnerable_algorithms AS
SELECT
  name,
  asset_type,
  COUNT(*) AS occurrences,
  COUNT(DISTINCT repo) AS affected_repos
FROM estate_crypto_assets
WHERE posture = 'quantum-vulnerable'
GROUP BY name, asset_type
ORDER BY occurrences DESC, name ASC;
`, escaped)
}

func calcReadiness(total, vulnerable int) (float64, bool) {
	if total == 0 {
		return 0.0, false
	}
	safe := float64(total - vulnerable)
	return float64(int((safe/float64(total))*1000+0.5)) / 10.0, true
}
