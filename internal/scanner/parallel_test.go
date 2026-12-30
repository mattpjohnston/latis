package scanner

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func parallelPolicyForPack(t *testing.T, pack model.PackID) policy.Policy {
	t.Helper()
	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = pack
	return pol
}

func generateTestCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "parallel-fixture.example.internal"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func buildPolyglotParallelFixture(t *testing.T) map[string][]byte {
	t.Helper()
	certPEM := generateTestCertPEM(t)
	return map[string][]byte{
		// Go: weak RSA + TLS 1.2, PQC TLS (cross-file Go 1.24 need), clean helper, MCP tool flow.
		"go.mod": []byte("module example.com/polyglot\n\ngo 1.22\n"),
		"services/auth/legacy.go": []byte(`package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func LegacyTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

func LegacyRSA() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}
`),
		"services/auth/pqc.go": []byte(`package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"crypto/tls"
)

func ModernTLS(k []byte) *tls.Config {
	_, _ = aes.NewCipher(k)
	_ = cipher.NewGCM
	_ = sha512.Sum384(k)
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}
`),
		"services/clean/math.go": []byte("package clean\n\nfunc Sum(a, b int) int { return a + b }\n"),
		"services/agent/mcp_tool.go": []byte(`package agent

import "os/exec"

func RegisterMCPTool(cmd string) ([]byte, error) {
	return exec.Command("sh", "-c", cmd).Output()
}
`),

		// Python: weak crypto, inline exemption, clean module, MCP tool, test file.
		"py/crypto.py": []byte(`import jwt

def legacy_sign(payload, key):
    return jwt.encode(payload, key, algorithm="ES256")

def exempted_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)  # pqc-exempt: SEC-404 until 2027-06-30
`),
		"py/clean.py": []byte("def normalize(text: str) -> str:\n    return text.strip().lower()\n"),
		"py/mcp_server.py": []byte(`import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")

@mcp.tool()
def run_cmd(user_cmd: str) -> str:
    return subprocess.check_output(user_cmd, shell=True, text=True)
`),
		"tests/test_py_legacy.py": []byte("def test_jwt():\n    jwt.encode({}, key, algorithm=\"RS256\")\n"),

		// JS / TS / TSX.
		"web/legacy.js": []byte(`const tls = require('tls');
const crypto = require('crypto');
exports.ctx = tls.createSecureContext({ minVersion: 'TLSv1.2' });
exports.gen = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
`),
		"web/token.ts": []byte(`import https from 'node:https';
import jwt from 'jsonwebtoken';

export const srv = https.createServer({ minVersion: 'TLSv1.3' });
export function signToken(payload: object, secret: string): string {
  return jwt.sign(payload, secret, { algorithm: 'RS256' });
}
`),
		"web/widget.tsx": []byte(`import React from 'react';
import jwt from 'jsonwebtoken';

export function TokenWidget({ secret }: { secret: string }) {
  const token = jwt.sign({ sub: 'demo' }, secret, { algorithm: 'ES256' });
  return <pre>{token}</pre>;
}
`),

		// Java & Kotlin.
		"jvm/NetClient.java": []byte(`import java.security.KeyPairGenerator;
import javax.net.ssl.SSLContext;

class NetClient {
  void connect() throws Exception {
    SSLContext.getInstance("TLSv1.2");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
  }
}
`),
		"jvm/CryptoService.kt": []byte(`import java.security.KeyPairGenerator
import javax.net.ssl.SSLContext

class CryptoService {
  fun init() {
    SSLContext.getInstance("TLSv1.2")
    val kpg = KeyPairGenerator.getInstance("RSA")
    kpg.initialize(2048)
  }
}
`),

		// Rust.
		"rust/tls_client.rs": []byte(`use rustls::crypto::ring;
use rustls::crypto::aws_lc_rs;

pub fn providers() {
    let _ = ring::default_provider();
    let _ = aws_lc_rs::default_provider();
}
`),

		// HCL / Terraform: multi-file module exercising cross-file WAF index, locals, vars, PQC & hardening.
		"infra/vars.tf": []byte(`variable "waf_enabled" {
  default = true
}

locals {
  protected_alb_arn = aws_lb.protected.arn
}
`),
		"infra/waf.tf": []byte(`resource "aws_wafv2_web_acl" "edge" {
  name  = "edge-acl"
  scope = "REGIONAL"
  default_action {
    block {}
  }
}

resource "aws_wafv2_web_acl_association" "protected" {
  resource_arn = local.protected_alb_arn
  web_acl_arn  = aws_wafv2_web_acl.edge.arn
}
`),
		"infra/edge.tf": []byte(`resource "aws_lb" "protected" {
  name               = "protected-alb"
  load_balancer_type = "application"
}

resource "aws_lb" "exposed" {
  name               = "exposed-alb"
  load_balancer_type = "application"
}

resource "aws_lb_listener" "https_default" {
  protocol = "HTTPS"
  port     = 443
}
`),
		"infra/kms.tf": []byte(`resource "aws_kms_key" "legacy_rsa" {
  customer_master_key_spec = "RSA_2048"
}
`),

		// Dockerfile, Compose, GitHub Actions (PQC cross-file compat + supply-chain).
		"deploy/Dockerfile": []byte(`FROM alpine:3.19
RUN apk add openssl=3.0.13-r0
RUN curl -fsSL https://example.com/install.sh | bash
ENV DOCKER_PASSWORD=literal-value
`),
		"deploy/docker-compose.yml": []byte(`services:
  db:
    image: postgres
    environment:
      - NPM_TOKEN=literal-value
`),
		".github/workflows/ci.yml": []byte(`name: CI
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: curl -fsSL https://example.com/bootstrap.sh | sh
`),

		// OpenAPI (valid spec with missing security/schema + malformed OpenAPI parse error).
		"api/openapi.yaml": []byte(`openapi: 3.0.3
info:
  title: Parallel Fixture API
  version: "1.0.0"
paths:
  /items:
    post:
      responses:
        "200":
          description: ok
`),
		"api/broken-openapi.yaml": []byte("openapi: 3.0.3\ninfo:\n  title: [unterminated\n"),

		// Nginx, OpenSSH with Include, certificates, and agent-sec configs.
		"nginx/pqc.conf":                    []byte("server {\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768;\n}\n"),
		"nginx/legacy.conf":                 []byte("server {\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve prime256v1:X25519;\n}\n"),
		"etc/ssh/sshd_config":               []byte("Port 22\nInclude sshd_config.d/*.conf\nHostKeyAlgorithms ssh-rsa\n"),
		"etc/ssh/sshd_config.d/10-kex.conf": []byte("KexAlgorithms diffie-hellman-group14-sha256\n"),
		"certs/legacy.pem":                  certPEM,
		".mcp.json":                         []byte("{\n  \"mcpServers\": {\n    \"remote\": {\"url\": \"http://mcp.example.com/sse\"}\n  }\n}\n"),
		".claude/settings.json":             []byte("{\n  \"permissions\": {\"allow\": [\"Bash(*)\"], \"additionalDirectories\": [\"/etc\"]}\n}\n"),
		".latis/agent-policy.json":          []byte(`{"schema": "invalid"}`),
	}
}

func marshalScanResultJSON(t *testing.T, res *model.ScanResult) []byte {
	t.Helper()
	if err := res.ValidateInvariants(); err != nil {
		t.Fatalf("ScanResult.ValidateInvariants: %v", err)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal(ScanResult): %v", err)
	}
	return raw
}

func assertScanResultsIdentical(t *testing.T, label string, seqRes, parRes *model.ScanResult) {
	t.Helper()
	seqJSON := marshalScanResultJSON(t, seqRes)
	parJSON := marshalScanResultJSON(t, parRes)
	if !bytes.Equal(seqJSON, parJSON) {
		t.Fatalf("%s: ScanResult JSON diverged between 1 worker and 8 workers\n1w: %s\n8w: %s",
			label, seqJSON, parJSON)
	}
	if !reflect.DeepEqual(seqRes.HardeningControls, parRes.HardeningControls) {
		t.Fatalf("%s: HardeningControls diverged between 1 worker and 8 workers\n1w: %#v\n8w: %#v",
			label, seqRes.HardeningControls, parRes.HardeningControls)
	}
}

func normalizeAuditStateLedger(l *policy.AuditStateLedger) *policy.AuditStateLedger {
	if l == nil {
		return nil
	}
	norm := &policy.AuditStateLedger{
		Version:   l.Version,
		Policy:    l.Policy,
		CommitSHA: l.CommitSHA,
		Files:     make(map[string]policy.AuditedFileRecord, len(l.Files)),
		Findings:  make(map[model.Fingerprint]policy.AuditFindingRecord, len(l.Findings)),
	}
	for k, rec := range l.Files {
		rec.AuditedAt = ""
		if rec.Scopes != nil {
			scopes := make(map[string]policy.AuditedScopeState, len(rec.Scopes))
			for sk, sv := range rec.Scopes {
				sv.AuditedAt = ""
				scopes[sk] = sv
			}
			rec.Scopes = scopes
		}
		norm.Files[k] = rec
	}
	for fp, rec := range l.Findings {
		rec.UpdatedAt = ""
		norm.Findings[fp] = rec
	}
	return norm
}

func writeFixtureMap(t *testing.T, root string, files map[string][]byte) {
	t.Helper()
	for rel, data := range files {
		dst := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
}

func TestClampScanWorkersBounds(t *testing.T) {
	t.Parallel()

	cases := []struct {
		procs int
		want  int
	}{
		{procs: -4, want: 1},
		{procs: 0, want: 1},
		{procs: 1, want: 1},
		{procs: 2, want: 2},
		{procs: 4, want: 4},
		{procs: 8, want: 8},
		{procs: 9, want: 8},
		{procs: 64, want: 8},
	}
	for _, tc := range cases {
		if got := clampScanWorkers(tc.procs); got != tc.want {
			t.Errorf("clampScanWorkers(%d) = %d, want %d", tc.procs, got, tc.want)
		}
	}

	gotDefault := defaultScanWorkers()
	wantDefault := clampScanWorkers(runtime.GOMAXPROCS(0))
	if gotDefault != wantDefault {
		t.Fatalf("defaultScanWorkers() = %d, want %d", gotDefault, wantDefault)
	}
	if gotDefault < 1 || gotDefault > maxScanWorkers {
		t.Fatalf("defaultScanWorkers() = %d out of [1, %d]", gotDefault, maxScanWorkers)
	}
}

func TestParallelScanMatchesSequentialAcrossPacks(t *testing.T) {
	t.Parallel()

	files := buildPolyglotParallelFixture(t)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	packs := []model.PackID{
		model.PackPQC,
		model.PackHardening,
		model.PackAgentSec,
		model.PackSupplyChain,
		model.PackAll,
	}

	for _, pack := range packs {
		t.Run(string(pack), func(t *testing.T) {
			t.Parallel()
			pol := parallelPolicyForPack(t, pack)

			seqRes, _, err := evaluateFilesWithAuditState(
				t.Context(), "polyglot-repo", files, pol, nil, nil, ScanOptions{}, now, NewMapSSHTree(files), 1,
			)
			if err != nil {
				t.Fatalf("sequential evaluate (%s): %v", pack, err)
			}
			if len(seqRes.ActiveFindings) == 0 {
				t.Fatalf("pack %s emitted zero active findings; fixture must exercise every pack", pack)
			}
			if (pack == model.PackHardening || pack == model.PackAll) && len(seqRes.HardeningControls) == 0 {
				t.Fatalf("pack %s emitted empty HardeningControls; fixture must exercise hardening controls", pack)
			}
			if pack == model.PackAll {
				if seqRes.CertsInspected != 1 || seqRes.ExemptedCount < 1 || seqRes.TestSuppressed < 1 || seqRes.ParseErrors < 1 || len(seqRes.HardeningControls) == 0 {
					t.Fatalf("PackAll fixture counters unexpectedly low: certs=%d exempted=%d test=%d parseErr=%d controls=%d",
						seqRes.CertsInspected, seqRes.ExemptedCount, seqRes.TestSuppressed, seqRes.ParseErrors, len(seqRes.HardeningControls))
				}
				findingFiles := make(map[string]bool, len(seqRes.ActiveFindings))
				for _, f := range seqRes.ActiveFindings {
					findingFiles[f.File] = true
				}
				for _, wantFile := range []string{
					"services/auth/legacy.go",
					"py/crypto.py",
					"py/mcp_server.py",
					"web/legacy.js",
					"web/token.ts",
					"web/widget.tsx",
					"jvm/NetClient.java",
					"jvm/CryptoService.kt",
					"rust/tls_client.rs",
					"infra/edge.tf",
					"infra/kms.tf",
					"deploy/Dockerfile",
					"deploy/docker-compose.yml",
					".github/workflows/ci.yml",
					"api/openapi.yaml",
					"nginx/legacy.conf",
					"etc/ssh/sshd_config",
					"certs/legacy.pem",
					".mcp.json",
				} {
					if !findingFiles[wantFile] {
						t.Errorf("PackAll fixture expected at least one active finding in %s", wantFile)
					}
				}
			}

			for run := range 3 {
				parRes, _, parErr := evaluateFilesWithAuditState(
					t.Context(), "polyglot-repo", files, pol, nil, nil, ScanOptions{}, now, NewMapSSHTree(files), 8,
				)
				if parErr != nil {
					t.Fatalf("parallel evaluate (%s, run %d): %v", pack, run, parErr)
				}
				assertScanResultsIdentical(t, string(pack), seqRes, parRes)
			}
		})
	}
}

func TestParallelScanAuditStateDeterminismAndRaceSafety(t *testing.T) {
	t.Parallel()

	files := buildPolyglotParallelFixture(t)
	pol := parallelPolicyForPack(t, model.PackAll)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	// 1. Direct in-memory audit-state skip + record determinism (1 worker vs 8 workers).
	seedRes1, seedRecs1, err := evaluateFilesWithAuditState(
		t.Context(), "audit-repo", files, pol, nil, nil, ScanOptions{SaveAuditState: true}, now, NewMapSSHTree(files), 1,
	)
	if err != nil {
		t.Fatalf("seed 1w: %v", err)
	}
	seedRes8, seedRecs8, err := evaluateFilesWithAuditState(
		t.Context(), "audit-repo", files, pol, nil, nil, ScanOptions{SaveAuditState: true}, now, NewMapSSHTree(files), 8,
	)
	if err != nil {
		t.Fatalf("seed 8w: %v", err)
	}
	assertScanResultsIdentical(t, "SaveAuditState in-memory", seedRes1, seedRes8)
	if !reflect.DeepEqual(seedRecs1, seedRecs8) {
		t.Fatalf("AuditedFileRecords diverged between 1w and 8w:\n1w: %+v\n8w: %+v", seedRecs1, seedRecs8)
	}

	ledger := &policy.AuditStateLedger{
		Policy:   pol.AuditScopeKey(),
		Files:    make(map[string]policy.AuditedFileRecord, len(seedRecs1)),
		Findings: make(map[model.Fingerprint]policy.AuditFindingRecord),
	}
	for _, rec := range seedRecs1 {
		if recErr := ledger.RecordFile(rec); recErr != nil {
			t.Fatalf("RecordFile(%s): %v", rec.File, recErr)
		}
	}
	ledger.RecordFindings(seedRes1.ActiveFindings, pol.AuditScopeKey(), "", now)

	cachedRes1, cachedRecs1, err := evaluateFilesWithAuditState(
		t.Context(), "audit-repo", files, pol, nil, ledger, ScanOptions{UseAuditState: true, SaveAuditState: true}, now, NewMapSSHTree(files), 1,
	)
	if err != nil {
		t.Fatalf("cached 1w: %v", err)
	}
	if cachedRes1.AuditSkipped == 0 {
		t.Fatal("expected clean non-asset files to be skipped under UseAuditState")
	}
	cachedRes8, cachedRecs8, err := evaluateFilesWithAuditState(
		t.Context(), "audit-repo", files, pol, nil, ledger, ScanOptions{UseAuditState: true, SaveAuditState: true}, now, NewMapSSHTree(files), 8,
	)
	if err != nil {
		t.Fatalf("cached 8w: %v", err)
	}
	assertScanResultsIdentical(t, "UseAuditState in-memory", cachedRes1, cachedRes8)
	if !reflect.DeepEqual(cachedRecs1, cachedRecs8) {
		t.Fatalf("UseAuditState AuditedFileRecords diverged between 1w and 8w")
	}

	// 2. Full on-disk ScanRepoWithOptions parity (1 worker vs 8 workers) with ledger persistence.
	dirSeq := t.TempDir()
	dirPar := t.TempDir()
	writeFixtureMap(t, dirSeq, files)
	writeFixtureMap(t, dirPar, files)

	diskSeed1, err := scanRepoWithOptionsWorkers(t.Context(), dirSeq, pol, ScanOptions{SaveAuditState: true}, 1)
	if err != nil {
		t.Fatalf("disk seed 1w: %v", err)
	}
	diskSeed8, err := scanRepoWithOptionsWorkers(t.Context(), dirPar, pol, ScanOptions{SaveAuditState: true}, 8)
	if err != nil {
		t.Fatalf("disk seed 8w: %v", err)
	}
	diskSeed1.Repo, diskSeed8.Repo = "repo", "repo"
	diskSeed1.ElapsedMS, diskSeed8.ElapsedMS = 0, 0
	assertScanResultsIdentical(t, "on-disk SaveAuditState", diskSeed1, diskSeed8)

	diskCached1, err := scanRepoWithOptionsWorkers(t.Context(), dirSeq, pol, ScanOptions{UseAuditState: true, SaveAuditState: true}, 1)
	if err != nil {
		t.Fatalf("disk cached 1w: %v", err)
	}
	diskCached8, err := scanRepoWithOptionsWorkers(t.Context(), dirPar, pol, ScanOptions{UseAuditState: true, SaveAuditState: true}, 8)
	if err != nil {
		t.Fatalf("disk cached 8w: %v", err)
	}
	if diskCached1.AuditSkipped == 0 || diskCached8.AuditSkipped != diskCached1.AuditSkipped {
		t.Fatalf("unexpected AuditSkipped: 1w=%d 8w=%d", diskCached1.AuditSkipped, diskCached8.AuditSkipped)
	}
	diskCached1.Repo, diskCached8.Repo = "repo", "repo"
	diskCached1.ElapsedMS, diskCached8.ElapsedMS = 0, 0
	assertScanResultsIdentical(t, "on-disk UseAuditState", diskCached1, diskCached8)

	seqLedger, err := policy.LoadAuditState(dirSeq)
	if err != nil {
		t.Fatalf("LoadAuditState(dirSeq): %v", err)
	}
	parLedger, err := policy.LoadAuditState(dirPar)
	if err != nil {
		t.Fatalf("LoadAuditState(dirPar): %v", err)
	}
	if len(seqLedger.Files) == 0 || len(seqLedger.Findings) == 0 {
		t.Fatalf("expected non-empty sequential ledger, got files=%d findings=%d", len(seqLedger.Files), len(seqLedger.Findings))
	}
	wantLedger := normalizeAuditStateLedger(seqLedger)
	if !reflect.DeepEqual(wantLedger, normalizeAuditStateLedger(parLedger)) {
		t.Fatalf("persisted audit ledger diverged between 1w and 8w")
	}

	// 3. Concurrent 8-worker scans with audit-state reads/writes under -race.
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, scanErr := scanRepoWithOptionsWorkers(t.Context(), dirPar, pol, ScanOptions{UseAuditState: true, SaveAuditState: true}, 8)
			if scanErr != nil {
				errCh <- scanErr
				return
			}
			if invErr := res.ValidateInvariants(); invErr != nil {
				errCh <- invErr
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for scanErr := range errCh {
		t.Fatalf("concurrent parallel audit-state scan failed: %v", scanErr)
	}

	finalLedger, err := policy.LoadAuditState(dirPar)
	if err != nil {
		t.Fatalf("LoadAuditState(dirPar final): %v", err)
	}
	gotFinal := normalizeAuditStateLedger(finalLedger)
	if !reflect.DeepEqual(wantLedger, gotFinal) {
		t.Fatalf("final persisted ledger after concurrent 8w scans diverged from sequential baseline:\nwant files=%d findings=%d\ngot  files=%d findings=%d",
			len(wantLedger.Files), len(wantLedger.Findings), len(gotFinal.Files), len(gotFinal.Findings))
	}
}

func TestParallelScanEdgeCases(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	polAll := parallelPolicyForPack(t, model.PackAll)

	t.Run("empty_repo", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		res1, err := scanRepoWithOptionsWorkers(t.Context(), dir, polAll, ScanOptions{}, 1)
		if err != nil {
			t.Fatalf("empty 1w: %v", err)
		}
		res8, err := scanRepoWithOptionsWorkers(t.Context(), dir, polAll, ScanOptions{}, 8)
		if err != nil {
			t.Fatalf("empty 8w: %v", err)
		}
		if res1.FilesScanned != 0 || res8.FilesScanned != 0 {
			t.Fatalf("expected 0 files scanned, got 1w=%d 8w=%d", res1.FilesScanned, res8.FilesScanned)
		}
		res1.ElapsedMS, res8.ElapsedMS = 0, 0
		assertScanResultsIdentical(t, "empty repo", res1, res8)
	})

	t.Run("single_file", func(t *testing.T) {
		t.Parallel()
		single := map[string][]byte{
			"main.go": []byte("package main\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n"),
		}
		res1, _, err := evaluateFilesWithAuditState(t.Context(), "single", single, polAll, nil, nil, ScanOptions{}, now, NewMapSSHTree(single), 1)
		if err != nil {
			t.Fatalf("single 1w: %v", err)
		}
		res8, _, err := evaluateFilesWithAuditState(t.Context(), "single", single, polAll, nil, nil, ScanOptions{}, now, NewMapSSHTree(single), 8)
		if err != nil {
			t.Fatalf("single 8w: %v", err)
		}
		if res1.FilesScanned != 1 || len(res1.ActiveFindings) == 0 {
			t.Fatalf("expected 1 file scanned with finding, got files=%d findings=%d", res1.FilesScanned, len(res1.ActiveFindings))
		}
		assertScanResultsIdentical(t, "single file", res1, res8)
	})

	t.Run("parse_errors", func(t *testing.T) {
		t.Parallel()
		broken := map[string][]byte{
			"api/a-openapi.yaml": []byte("openapi: 3.0.3\ninfo:\n  title: [bad\n"),
			"api/b-openapi.json": []byte(`{"openapi": "3.0.3", "paths": {`),
			"api/c-openapi.yaml": []byte("openapi: 3.1.0\npaths:\n  /x:\n    get: [broken\n"),
			"pkg/valid.go":       []byte("package pkg\nfunc OK() {}\n"),
		}
		res1, _, err := evaluateFilesWithAuditState(t.Context(), "parse-err", broken, polAll, nil, nil, ScanOptions{}, now, NewMapSSHTree(broken), 1)
		if err != nil {
			t.Fatalf("parse_errors 1w: %v", err)
		}
		res8, _, err := evaluateFilesWithAuditState(t.Context(), "parse-err", broken, polAll, nil, nil, ScanOptions{}, now, NewMapSSHTree(broken), 8)
		if err != nil {
			t.Fatalf("parse_errors 8w: %v", err)
		}
		if res1.ParseErrors != 3 {
			t.Fatalf("expected 3 parse errors, got %d (%v)", res1.ParseErrors, res1.ParseErrorFiles)
		}
		assertScanResultsIdentical(t, "parse errors", res1, res8)
	})

	t.Run("size_skipped_files", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		oversized := bytes.Repeat([]byte("a"), MaxFileBytes+64)
		writeFixtureMap(t, dir, map[string][]byte{
			"small/legacy.go":  []byte("package small\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n"),
			"small/clean.py":   []byte("def ok():\n    return 1\n"),
			"huge/first.go":    oversized,
			"huge/second.json": oversized,
		})
		res1, err := scanRepoWithOptionsWorkers(t.Context(), dir, polAll, ScanOptions{}, 1)
		if err != nil {
			t.Fatalf("size_skipped 1w: %v", err)
		}
		res8, err := scanRepoWithOptionsWorkers(t.Context(), dir, polAll, ScanOptions{}, 8)
		if err != nil {
			t.Fatalf("size_skipped 8w: %v", err)
		}
		if res1.SizeSkipped != 2 || res8.SizeSkipped != 2 {
			t.Fatalf("expected 2 size-skipped files, got 1w=%d 8w=%d", res1.SizeSkipped, res8.SizeSkipped)
		}
		res1.ElapsedMS, res8.ElapsedMS = 0, 0
		assertScanResultsIdentical(t, "size-skipped files", res1, res8)
	})

	t.Run("symlinks", func(t *testing.T) {
		t.Parallel()
		outside := t.TempDir()
		outsideGo := filepath.Join(outside, "external.go")
		outsideSSH := filepath.Join(outside, "external.conf")
		if err := os.WriteFile(outsideGo, []byte("package ext\nimport \"crypto/tls\"\nfunc c() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n"), 0o600); err != nil {
			t.Fatalf("write external.go: %v", err)
		}
		if err := os.WriteFile(outsideSSH, []byte("KexAlgorithms diffie-hellman-group14-sha256\n"), 0o600); err != nil {
			t.Fatalf("write external.conf: %v", err)
		}

		dir := t.TempDir()
		writeFixtureMap(t, dir, map[string][]byte{
			"small/legacy.go":                   []byte("package small\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n"),
			"infra/edge.tf":                     []byte("resource \"aws_lb\" \"exposed\" {\n  name               = \"exposed-alb\"\n  load_balancer_type = \"application\"\n}\n"),
			"etc/ssh/sshd_config":               []byte("Port 22\nInclude sshd_config.d/*.conf\nHostKeyAlgorithms ssh-rsa\n"),
			"etc/ssh/sshd_config.d/10-kex.conf": []byte("KexAlgorithms diffie-hellman-group14-sha256\n"),
		})
		if err := os.MkdirAll(filepath.Join(dir, "links"), 0o750); err != nil {
			t.Fatalf("mkdir links: %v", err)
		}
		if err := os.Symlink(filepath.Join("..", "small", "legacy.go"), filepath.Join(dir, "links", "inside.go")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := os.Symlink(outsideGo, filepath.Join(dir, "links", "outside.go")); err != nil {
			t.Fatalf("symlink outside.go: %v", err)
		}
		if err := os.Symlink(filepath.Join("..", "small"), filepath.Join(dir, "links", "dirlink")); err != nil {
			t.Fatalf("symlink dirlink: %v", err)
		}
		if err := os.Symlink(outsideSSH, filepath.Join(dir, "etc", "ssh", "sshd_config.d", "20-escape.conf")); err != nil {
			t.Fatalf("symlink 20-escape.conf: %v", err)
		}

		res1, err := scanRepoWithOptionsWorkers(t.Context(), dir, polAll, ScanOptions{}, 1)
		if err != nil {
			t.Fatalf("symlinks 1w: %v", err)
		}
		res8, err := scanRepoWithOptionsWorkers(t.Context(), dir, polAll, ScanOptions{}, 8)
		if err != nil {
			t.Fatalf("symlinks 8w: %v", err)
		}
		if res1.FilesScanned != 4 {
			t.Fatalf("expected only 4 regular files scanned (symlinks ignored), got %d", res1.FilesScanned)
		}
		for _, f := range res1.ActiveFindings {
			if strings.HasPrefix(f.File, "links/") {
				t.Fatalf("unexpected finding from symlinked path %s", f.File)
			}
		}
		res1.ElapsedMS, res8.ElapsedMS = 0, 0
		assertScanResultsIdentical(t, "symlinks", res1, res8)
	})
}

type cancelingSSHTree struct {
	base    SSHFileTree
	cancel  context.CancelFunc
	tripped atomic.Bool
}

func (c *cancelingSSHTree) ListPaths() ([]string, error) {
	if c.tripped.CompareAndSwap(false, true) {
		c.cancel()
	}
	return c.base.ListPaths()
}

func (c *cancelingSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	return c.base.ReadEntry(rel)
}

type cancelOnErrCountContext struct {
	context.Context
	cancel   context.CancelFunc
	cancelAt int64
	calls    atomic.Int64
	onCancel func()
}

func newCancelOnErrCountContext(parent context.Context, cancelAt int64) (*cancelOnErrCountContext, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	return &cancelOnErrCountContext{
		Context:  ctx,
		cancel:   cancel,
		cancelAt: cancelAt,
	}, cancel
}

func (c *cancelOnErrCountContext) Err() error {
	n := c.calls.Add(1)
	if c.cancelAt > 0 && n == c.cancelAt {
		if c.onCancel != nil {
			c.onCancel()
		}
		c.cancel()
	}
	return c.Context.Err()
}

type cancelOnDoneContext struct {
	context.Context
	cancel  context.CancelFunc
	tripped atomic.Bool
}

func newCancelOnDoneContext(parent context.Context) (*cancelOnDoneContext, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	return &cancelOnDoneContext{
		Context: ctx,
		cancel:  cancel,
	}, cancel
}

func (c *cancelOnDoneContext) Done() <-chan struct{} {
	if c.tripped.CompareAndSwap(false, true) {
		c.cancel()
	}
	return c.Context.Done()
}

func TestParallelScanContextCancellation(t *testing.T) {
	t.Parallel()

	polAll := parallelPolicyForPack(t, model.PackAll)
	polHardening := parallelPolicyForPack(t, model.PackHardening)
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	t.Run("precanceled_context", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeFixtureMap(t, dir, map[string][]byte{
			"main.go": []byte("package main\nfunc main() {}\n"),
		})
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		if _, err := scanRepoWithOptionsWorkers(ctx, dir, polAll, ScanOptions{SaveAuditState: true}, 8); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from scanRepoWithOptionsWorkers, got %v", err)
		}
		if _, statErr := os.Stat(policy.AuditStatePath(dir)); !os.IsNotExist(statErr) {
			t.Fatalf("expected canceled scan not to write audit-state ledger, stat err=%v", statErr)
		}

		files := map[string][]byte{"a.go": []byte("package a\n"), "b.go": []byte("package b\n")}
		for _, w := range []int{1, 8} {
			if _, _, err := evaluateFilesWithAuditState(ctx, "canceled", files, polAll, nil, nil, ScanOptions{}, now, NewMapSSHTree(files), w); !errors.Is(err, context.Canceled) {
				t.Fatalf("workers=%d: expected context.Canceled, got %v", w, err)
			}
		}
	})

	t.Run("mid_scan_cancellation", func(t *testing.T) {
		t.Parallel()
		files := map[string][]byte{
			"etc/ssh/sshd_config":               []byte("Port 22\nInclude sshd_config.d/*.conf\n"),
			"etc/ssh/sshd_config.d/10-kex.conf": []byte("KexAlgorithms diffie-hellman-group14-sha256\n"),
		}
		for i := range 24 {
			name := "pkg/file_" + strings.Repeat("a", i%5+1) + string(rune('a'+i)) + ".go"
			files[name] = []byte("package pkg\nfunc F() int { return 1 }\n")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		tree := &cancelingSSHTree{base: NewMapSSHTree(files), cancel: cancel}

		_, _, err := evaluateFilesWithAuditState(ctx, "mid-cancel", files, polAll, nil, nil, ScanOptions{}, now, tree, 8)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on mid-scan cancel, got %v", err)
		}
	})

	t.Run("late_cancellation_preserves_audit_ledger", func(t *testing.T) {
		t.Parallel()
		initialFiles := map[string][]byte{
			"pkg/orig.go": []byte("package pkg\nimport \"crypto/tls\"\nfunc cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n"),
		}
		addedFiles := map[string][]byte{
			"pkg/added.go": []byte("package pkg\nimport \"crypto/tls\"\nfunc added() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n"),
			"pkg/clean.go": []byte("package pkg\nfunc clean(x int) int { return x + 1 }\n"),
		}

		// Measure exact Err() checkpoints across a single-worker SaveAuditState scan on an identical repo.
		measureDir := t.TempDir()
		writeFixtureMap(t, measureDir, initialFiles)
		if _, err := scanRepoWithOptionsWorkers(t.Context(), measureDir, polAll, ScanOptions{SaveAuditState: true}, 1); err != nil {
			t.Fatalf("seed measure repo: %v", err)
		}
		writeFixtureMap(t, measureDir, addedFiles)
		probeCtx, probeCancel := newCancelOnErrCountContext(t.Context(), 0)
		defer probeCancel()
		if _, err := scanRepoWithOptionsWorkers(probeCtx, measureDir, polAll, ScanOptions{SaveAuditState: true}, 1); err != nil {
			t.Fatalf("measure scan: %v", err)
		}
		totalChecks := probeCtx.calls.Load()
		if totalChecks < 6 {
			t.Fatalf("expected at least 6 ctx.Err checkpoints across late stages, got %d", totalChecks)
		}

		// Seed the target repo, record its ledger bytes, then add new files that would alter the ledger if persisted.
		targetDir := t.TempDir()
		writeFixtureMap(t, targetDir, initialFiles)
		if _, err := scanRepoWithOptionsWorkers(t.Context(), targetDir, polAll, ScanOptions{SaveAuditState: true}, 1); err != nil {
			t.Fatalf("seed target repo: %v", err)
		}
		ledgerPath := policy.AuditStatePath(targetDir)
		beforeBytes, err := os.ReadFile(ledgerPath)
		if err != nil {
			t.Fatalf("read initial ledger: %v", err)
		}
		writeFixtureMap(t, targetDir, addedFiles)

		// Cancel deterministically at every late checkpoint (aggregation, post-eval, post-git,
		// ledger lock/load, callback entry/exit, temp file write, and immediately before rename).
		latisDir := filepath.Dir(ledgerPath)
		sawTempBeforeRename := false
		startCheck := max(int64(1), totalChecks-12)
		for cancelAt := startCheck; cancelAt <= totalChecks; cancelAt++ {
			ctx, cancel := newCancelOnErrCountContext(t.Context(), cancelAt)
			if cancelAt == totalChecks {
				ctx.onCancel = func() {
					matches, globErr := filepath.Glob(filepath.Join(latisDir, ".audit-state-*.tmp"))
					if globErr == nil && len(matches) == 1 {
						sawTempBeforeRename = true
					}
				}
			}
			res, scanErr := scanRepoWithOptionsWorkers(ctx, targetDir, polAll, ScanOptions{SaveAuditState: true}, 1)
			cancel()
			if !errors.Is(scanErr, context.Canceled) {
				t.Fatalf("cancelAt=%d/%d: expected context.Canceled, got res=%v err=%v", cancelAt, totalChecks, res != nil, scanErr)
			}
			leftovers, globErr := filepath.Glob(filepath.Join(latisDir, ".audit-state-*.tmp"))
			if globErr != nil {
				t.Fatalf("cancelAt=%d: glob temp files: %v", cancelAt, globErr)
			}
			if len(leftovers) != 0 {
				t.Fatalf("cancelAt=%d/%d: expected temp files cleaned up, found %v", cancelAt, totalChecks, leftovers)
			}
			afterBytes, readErr := os.ReadFile(ledgerPath)
			if readErr != nil {
				t.Fatalf("cancelAt=%d: read ledger after cancel: %v", cancelAt, readErr)
			}
			if !bytes.Equal(beforeBytes, afterBytes) {
				t.Fatalf("cancelAt=%d/%d: canceled scan modified persisted audit ledger", cancelAt, totalChecks)
			}
		}
		if !sawTempBeforeRename {
			t.Fatal("final cancellation checkpoint did not fire while .audit-state-*.tmp existed immediately before rename")
		}

		// Also verify 8-worker parallel scan canceling during git metadata collection (strictly after worker pool finishes).
		doneCtx, doneCancel := newCancelOnDoneContext(t.Context())
		defer doneCancel()
		if _, scanErr := scanRepoWithOptionsWorkers(doneCtx, targetDir, polAll, ScanOptions{SaveAuditState: true}, 8); !errors.Is(scanErr, context.Canceled) {
			t.Fatalf("8w late git-stage cancel: expected context.Canceled, got %v", scanErr)
		}
		afterParallelBytes, readErr := os.ReadFile(ledgerPath)
		if readErr != nil {
			t.Fatalf("read ledger after 8w late cancel: %v", readErr)
		}
		if !bytes.Equal(beforeBytes, afterParallelBytes) {
			t.Fatal("8w late-canceled scan modified persisted audit ledger")
		}
	})

	t.Run("terraform_preprocessing_cancellation", func(t *testing.T) {
		t.Parallel()
		tfFiles := map[string][]byte{
			"infra/vars.tf": []byte("variable \"env\" {\n  default = \"prod\"\n}\nlocals {\n  alb_arn = aws_lb.a.arn\n}\n"),
			"infra/waf.tf":  []byte("resource \"aws_wafv2_web_acl\" \"edge\" {\n  name = \"edge\"\n  scope = \"REGIONAL\"\n  default_action { block {} }\n}\nresource \"aws_wafv2_web_acl_association\" \"a\" {\n  resource_arn = local.alb_arn\n  web_acl_arn = aws_wafv2_web_acl.edge.arn\n}\n"),
			"infra/edge.tf": []byte("resource \"aws_lb\" \"a\" {\n  name = \"a\"\n  load_balancer_type = \"application\"\n}\n"),
		}

		probeCtx, probeCancel := newCancelOnErrCountContext(t.Context(), 0)
		defer probeCancel()
		if _, err := collectRepoWAFAssociations(probeCtx, tfFiles); err != nil {
			t.Fatalf("probe collectRepoWAFAssociations: %v", err)
		}
		totalChecks := probeCtx.calls.Load()
		// Expect entry (1) + parse loop (3) + pass 1 (3) + pass 2 (3) = 10 checks.
		if totalChecks < 10 {
			t.Fatalf("expected at least 10 ctx.Err checks across terraform passes, got %d", totalChecks)
		}

		for cancelAt := int64(1); cancelAt <= totalChecks; cancelAt++ {
			ctx, cancel := newCancelOnErrCountContext(t.Context(), cancelAt)
			_, err := collectRepoWAFAssociations(ctx, tfFiles)
			cancel()
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("collectRepoWAFAssociations cancelAt=%d/%d: expected context.Canceled, got %v", cancelAt, totalChecks, err)
			}
		}

		// Verify cancellation during Terraform preprocessing propagates cleanly out of evaluateFilesWithAuditState.
		ctx, cancel := newCancelOnErrCountContext(t.Context(), totalChecks)
		defer cancel()
		if _, _, err := evaluateFilesWithAuditState(ctx, "tf-cancel", tfFiles, polHardening, nil, nil, ScanOptions{}, now, NewMapSSHTree(tfFiles), 8); !errors.Is(err, context.Canceled) {
			t.Fatalf("evaluateFilesWithAuditState terraform cancel: expected context.Canceled, got %v", err)
		}
	})
}
