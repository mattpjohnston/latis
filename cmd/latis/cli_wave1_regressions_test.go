package main_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISymlinkScanAndUnmodeledTofuDiff(t *testing.T) {
	t.Parallel()

	t.Run("scan_plan_and_discover_through_symlink_root", func(t *testing.T) {
		t.Parallel()
		parent := t.TempDir()
		realRepo := filepath.Join(parent, "real")
		writeTestFile(t, realRepo, "nginx/site.conf", "http {\n  server {\n    listen 443 ssl;\n    server_name edge.example.invalid;\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve X25519;\n  }\n}\n")
		linkRepo := filepath.Join(parent, "current")
		if err := os.Symlink(realRepo, linkRepo); err != nil {
			t.Fatal(err)
		}

		scanRes := runLatis(t, parent, "scan", linkRepo, "--fail-on-error")
		assertExitCode(t, scanRes, 1)
		if !strings.Contains(scanRes.stdout, `"files_scanned": 1`) {
			t.Fatalf("expected files_scanned: 1 through symlink root, got:\n%s", scanRes.stdout)
		}

		planRes := runLatis(t, parent, "plan", linkRepo)
		assertExitCode(t, planRes, 0)
		if !strings.Contains(planRes.stdout, "nginx/site.conf") {
			t.Fatalf("expected plan through symlink root to include nginx/site.conf, got:\n%s", planRes.stdout)
		}

		discRes := runLatis(t, parent, "probe", "--discover", linkRepo, "--discover-only")
		assertExitCode(t, discRes, 0)
		if !strings.Contains(discRes.stdout, "edge.example.invalid") {
			t.Fatalf("expected probe --discover through symlink root to find edge.example.invalid, got:\n%s", discRes.stdout)
		}
	})

	t.Run("tofu_diff_unmodeled_redshift_returns_unknown", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		planPath := filepath.Join(dir, "plan.json")
		planBody := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_redshift_cluster.dw","mode":"managed","type":"aws_redshift_cluster","name":"dw","change":{"actions":["update"],"before":{"publicly_accessible":false,"encrypted":true},"after":{"publicly_accessible":true,"encrypted":false},"after_unknown":{}}}]}`
		if err := os.WriteFile(planPath, []byte(planBody), 0o600); err != nil {
			t.Fatal(err)
		}
		res := runLatis(t, dir, "proof", "tofu-diff", "--plan", planPath, "--json")
		assertExitCode(t, res, 1)
		if !strings.Contains(res.stdout, `"outcome": "unknown"`) || !strings.Contains(res.stdout, `"unmodeled_security_resource:aws_redshift_cluster"`) || !strings.Contains(res.stdout, `"complete_for_scope": false`) {
			t.Fatalf("expected unknown/incomplete outcome with unmodeled_security_resource:aws_redshift_cluster, got:\n%s", res.stdout)
		}
	})
}
