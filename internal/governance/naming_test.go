package governance_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

const reviewRoundBaselineRelPath = "internal/governance/testdata/review_round_names.baseline"

var allowedDomainAcronyms = map[string]bool{
	"b2b":      true,
	"b2c":      true,
	"c2c":      true,
	"cbom17":   true,
	"crc32":    true,
	"ec2":      true,
	"f5":       true,
	"jsonrpc2": true,
	"m2m":      true,
	"rc4":      true,
	"rpc2":     true,
	"utf16":    true,
	"utf32":    true,
	"utf7":     true,
	"utf8":     true,
	"w3c":      true,
}

func TestNoReviewRoundNames(t *testing.T) {
	t.Parallel()

	root := findRepoRoot(t)
	baselinePath := filepath.Join(root, filepath.FromSlash(reviewRoundBaselineRelPath))
	violations, stale, err := checkReviewRoundNames(root, baselinePath)
	if err != nil {
		t.Fatalf("review-round name check failed: %v", err)
	}
	for _, msg := range violations {
		t.Error(msg)
	}
	for _, msg := range stale {
		t.Error(msg)
	}
}

func TestReviewRoundNameChecker(t *testing.T) {
	t.Parallel()

	t.Run("accepts behavioural names and domain tokens", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/behaviour_test.go": `package example_test

import "testing"

func helperLoop4() {}

func TestLoopbackSelfTest(t *testing.T) {}
func TestAuditLedgerRoundTrip(t *testing.T) {}
func TestBackground2Worker(t *testing.T) {}
func TestWorkaround2Fallback(t *testing.T) {}
func TestSurround2Delimiter(t *testing.T) {}
func TestProbeTLSTLS12Downgrade(t *testing.T) {}
func TestOpenAPIV3Schema(t *testing.T) {}
func TestSchemaV2Validation(t *testing.T) {}
func TestX509V3Extensions(t *testing.T) {}
func TestProxyProtocolV2(t *testing.T) {}
func TestOAuthV2Flow(t *testing.T) {}
func TestP12CertificateParsing(t *testing.T) {}
func TestWAFV2Association(t *testing.T) {}
func TestAWSS3BucketPolicy(t *testing.T) {}
func TestScanS3Bucket(t *testing.T) {}
func TestDiscoverK8sIngress(t *testing.T) {}
func TestEnvoyL7RateLimit(t *testing.T) {}
func TestHTTP2Cleartext(t *testing.T) {}
func TestNISTP256Curve(t *testing.T) {}
func TestX509Certificate(t *testing.T) {}
func TestMigrateStackedBranchesWave1ToWave2(t *testing.T) {}
func TestHardeningPillar1_EdgeWAF(t *testing.T) {}
func TestCLITrack2AVerify(t *testing.T) {}
`,
			"internal/example/openapi_v3_test.go": "package example_test\n",
			"internal/example/waf_v2_test.go":     "package example_test\n",
			"internal/example/p12_test.go":        "package example_test\n",
			"internal/example/topic_track1b_test.go": `package example_test

import "testing"

func TestTopicTrack1b_ParamCaseSensitivity(t *testing.T) {}
`,
			"baseline.txt": "# reviewed baseline\n",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected no violations, got %v", violations)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}
	})

	t.Run("rejects review markers and finding IDs with fix guidance", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/fleet/resume_round2_test.go": `package fleet_test

import "testing"

func TestFleetResumeCleanName(t *testing.T) {}
`,
			"internal/fleet/resume_loop12_test.go": `package fleet_test

import "testing"

func TestFleetW1MergedPRReopens(t *testing.T) {}
func TestFleetW5AndV5Residual(t *testing.T) {}
func TestHardeningRemediationTrack1b_B3(t *testing.T) {}
func TestHardeningFixRound3_Blocking(t *testing.T) {}
func TestProbeNit5_TargetOrder(t *testing.T) {}
func TestScannerBlocking19_Timeout(t *testing.T) {}
func TestDiffGateFinding4_Allowlist(t *testing.T) {}
`,
			"internal/fleet/fleet_b3_test.go": `package fleet_test

import "testing"

func TestFleetLoop_4_SplitToken(t *testing.T) {}
func TestPRLOOP4Uppercase(t *testing.T) {}
func TestPRROUND2Uppercase(t *testing.T) {}
func TestTLSROUND2Uppercase(t *testing.T) {}
func TestFleetRound2bSuffix(t *testing.T) {}
`,
			"internal/fleet/hardeningloop4_test.go":  "package fleet_test\n",
			"internal/fleet/hardeninground2_test.go": "package fleet_test\n",
			"internal/fleet/schemaround2_test.go":    "package fleet_test\n",
			"internal/fleet/round2fix_test.go":       "package fleet_test\n",
			"baseline.txt":                           "",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}

		expected := []string{
			"internal/fleet/fleet_b3_test.go:",
			"internal/fleet/hardeningloop4_test.go:",
			"internal/fleet/hardeninground2_test.go:",
			"internal/fleet/resume_loop12_test.go:",
			"internal/fleet/resume_round2_test.go:",
			"internal/fleet/round2fix_test.go:",
			"internal/fleet/schemaround2_test.go:",
			"TestFleetLoop_4_SplitToken",
			"TestPRLOOP4Uppercase",
			"TestPRROUND2Uppercase",
			"TestTLSROUND2Uppercase",
			"TestFleetRound2bSuffix",
			"TestFleetW1MergedPRReopens",
			"TestFleetW5AndV5Residual",
			"TestHardeningRemediationTrack1b_B3",
			"TestHardeningFixRound3_Blocking",
			"TestProbeNit5_TargetOrder",
			"TestScannerBlocking19_Timeout",
			"TestDiffGateFinding4_Allowlist",
		}
		if len(violations) != len(expected) {
			t.Fatalf("expected %d violations, got %d:\n%s", len(expected), len(violations), strings.Join(violations, "\n"))
		}
		joined := strings.Join(violations, "\n")
		for _, want := range expected {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		for _, msg := range violations {
			if !strings.Contains(msg, "add the case as a table row in <topic>_test.go and name the test after the behaviour") {
				t.Errorf("violation missing fix guidance: %s", msg)
			}
		}
	})

	t.Run("baseline passes exact entries and fails on stale or new entries", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/fleet/resume_round2_test.go": `package fleet_test

import "testing"

func TestFleetW1Example(t *testing.T) {
	t.Run("b1_subtest_case", func(t *testing.T) {})
}
`,
			"exact.baseline": strings.Join([]string{
				"# comment",
				"file:internal/fleet/resume_round2_test.go",
				"func:internal/fleet/resume_round2_test.go:TestFleetW1Example",
				`subtest:internal/fleet/resume_round2_test.go:TestFleetW1Example:"b1_subtest_case"`,
			}, "\n") + "\n",
			"stale.baseline": strings.Join([]string{
				"file:internal/fleet/resume_round2_test.go",
				"func:internal/fleet/resume_round2_test.go:TestFleetW1Example",
				`subtest:internal/fleet/resume_round2_test.go:TestFleetW1Example:"b1_subtest_case"`,
				"func:internal/fleet/resume_round2_test.go:TestFleetW2Gone",
				`subtest:internal/fleet/resume_round2_test.go:TestFleetW1Example:"b2_gone"`,
			}, "\n") + "\n",
		})

		violations, stale, err := checkReviewRoundNames(dir, filepath.Join(dir, "exact.baseline"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 || len(stale) != 0 {
			t.Fatalf("expected clean baseline pass, got violations=%v stale=%v", violations, stale)
		}

		violations, stale, err = checkReviewRoundNames(dir, filepath.Join(dir, "stale.baseline"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected no new violations, got %v", violations)
		}
		staleJoined := strings.Join(stale, "\n")
		if len(stale) != 2 || !strings.Contains(staleJoined, "TestFleetW2Gone") || !strings.Contains(staleJoined, "b2_gone") || !strings.Contains(staleJoined, "delete it") {
			t.Fatalf("expected stale entries instructing deletion, got %v", stale)
		}
	})

	t.Run("fails loudly on missing unreadable or malformed baseline", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/ok_test.go": "package example_test\n",
		})

		if _, _, err := checkReviewRoundNames(dir, filepath.Join(dir, "does_not_exist.baseline")); err == nil {
			t.Error("expected error for missing baseline file")
		}
		if _, _, err := checkReviewRoundNames(dir, dir); err == nil {
			t.Error("expected error for unreadable directory baseline")
		}

		malformedCases := []struct {
			name    string
			content string
		}{
			{name: "unknown_prefix", content: "other:internal/example/ok_test.go\n"},
			{name: "missing_func_name", content: "func:internal/example/ok_test.go\n"},
			{name: "non_test_file_path", content: "file:internal/example/ok.go\n"},
			{name: "non_test_func_name", content: "func:internal/example/ok_test.go:helperFn\n"},
			{name: "malformed_subtest_unquoted", content: "subtest:internal/example/ok_test.go:TestOk:b1_case\n"},
			{name: "malformed_subtest_missing_name", content: "subtest:internal/example/ok_test.go:TestOk\n"},
			{name: "malformed_subtest_bad_ident", content: "subtest:internal/example/ok_test.go:123bad:\"b1_case\"\n"},
			{name: "path_traversal", content: "file:../outside_test.go\n"},
			{name: "duplicate_entry", content: "file:internal/example/ok_test.go\nfile:internal/example/ok_test.go\n"},
			{name: "leading_space", content: " file:internal/example/ok_test.go\n"},
		}
		for _, tc := range malformedCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				writeFixtureTree(t, dir, map[string]string{tc.name + ".baseline": tc.content})
				path := filepath.Join(dir, tc.name+".baseline")
				if _, _, err := checkReviewRoundNames(dir, path); err == nil {
					t.Errorf("expected malformed baseline %q to fail", tc.name)
				}
			})
		}
	})

	t.Run("rejects subtest markers embedded keywords split suffixes and unicode safely", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/subtests_test.go": `package example_test

import "testing"

func TestBehaviouralSubtests(t *testing.T) {
	t.Run("rejects weak RSA keys", func(t *testing.T) {})
	t.Run("b1_tf_locals", func(t *testing.T) {})
	t.Run("nit5_timeout", func(t *testing.T) {})
	t.Run("loop4_case", func(t *testing.T) {})
}

var runSubtestHelper = func(t *testing.T) {
	t.Run("b3_var_subtest", func(t *testing.T) {})
}
`,
			"internal/example/embedded_test.go": `package example_test

import "testing"

func TestPRNIT4Uppercase(t *testing.T) {}
func TestTLSBLOCKING2Uppercase(t *testing.T) {}
func TestAPIFINDING4Uppercase(t *testing.T) {}
func TestPRLOOP_4SplitEmbedded(t *testing.T) {}
func TestAPIROUND_2SplitEmbedded(t *testing.T) {}
func TestPRNIT_4SplitEmbedded(t *testing.T) {}
func TestTLSBLOCKING_2SplitEmbedded(t *testing.T) {}
func TestAPIFINDING_4SplitEmbedded(t *testing.T) {}
func TestExposureBlocking19Timeout(t *testing.T) {}
func TestExposureBlocking_19Timeout(t *testing.T) {}
func TestSignatureBlocking2FailClosed(t *testing.T) {}
func TestGatewayFinding4Check(t *testing.T) {}
func TestȺloop_4SplitUnicode(t *testing.T) {}
func TestM2MB3FindingAfterAcronym(t *testing.T) {}
func TestF5W1FindingAfterAcronym(t *testing.T) {}
func TestHTTP2B3Fix(t *testing.T) {}
func TestTLS13B3Check(t *testing.T) {}
func TestFleetW1B3Retry(t *testing.T) {}
func TestFleetF50Finding(t *testing.T) {}
func TestFleetRound_2bSuffix(t *testing.T) {}
func TestFleetW1aResidual(t *testing.T) {}
func TestAPIB3Fix(t *testing.T) {}
func TestTLSF4Handshake(t *testing.T) {}
func TestȺloop4(t *testing.T) {}
func TestFleetM2Residual(t *testing.T) {}
func TestFleetM2Mock(t *testing.T) {}
func TestFleetB2Check(t *testing.T) {}
func TestFleetW3Check(t *testing.T) {}
func TestFleetF4Check(t *testing.T) {}
`,
			"internal/example/hardeningnit4_test.go":       "package example_test\n",
			"internal/example/hardeningnit5_test.go":       "package example_test\n",
			"internal/example/hardeningblocking4_test.go":  "package example_test\n",
			"internal/example/hardeningfinding4_test.go":   "package example_test\n",
			"internal/example/hardeningloop_4_test.go":     "package example_test\n",
			"internal/example/exposureblocking19_test.go":  "package example_test\n",
			"internal/example/exposureblocking_19_test.go": "package example_test\n",
			"internal/example/gatewayfinding4_test.go":     "package example_test\n",
			"internal/example/fleet_round_2b_test.go":      "package example_test\n",
			"internal/example/resume_round_2b_test.go":     "package example_test\n",
			"internal/example/fleet_w1a_test.go":           "package example_test\n",
			"baseline.txt":                                 "",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}

		expected := []string{
			"b1_tf_locals",
			"nit5_timeout",
			"loop4_case",
			"b3_var_subtest",
			"TestPRNIT4Uppercase",
			"TestTLSBLOCKING2Uppercase",
			"TestAPIFINDING4Uppercase",
			"TestPRLOOP_4SplitEmbedded",
			"TestAPIROUND_2SplitEmbedded",
			"TestPRNIT_4SplitEmbedded",
			"TestTLSBLOCKING_2SplitEmbedded",
			"TestAPIFINDING_4SplitEmbedded",
			"TestExposureBlocking19Timeout",
			"TestExposureBlocking_19Timeout",
			"TestSignatureBlocking2FailClosed",
			"TestGatewayFinding4Check",
			"TestȺloop_4SplitUnicode",
			"TestM2MB3FindingAfterAcronym",
			"TestF5W1FindingAfterAcronym",
			"TestHTTP2B3Fix",
			"TestTLS13B3Check",
			"TestFleetW1B3Retry",
			"TestFleetF50Finding",
			"TestFleetRound_2bSuffix",
			"TestFleetW1aResidual",
			"TestAPIB3Fix",
			"TestTLSF4Handshake",
			"TestȺloop4",
			"TestFleetM2Residual",
			"TestFleetM2Mock",
			"TestFleetB2Check",
			"TestFleetW3Check",
			"TestFleetF4Check",
			"internal/example/hardeningnit4_test.go:",
			"internal/example/hardeningnit5_test.go:",
			"internal/example/hardeningblocking4_test.go:",
			"internal/example/hardeningfinding4_test.go:",
			"internal/example/hardeningloop_4_test.go:",
			"internal/example/exposureblocking19_test.go:",
			"internal/example/exposureblocking_19_test.go:",
			"internal/example/gatewayfinding4_test.go:",
			"internal/example/fleet_round_2b_test.go:",
			"internal/example/resume_round_2b_test.go:",
			"internal/example/fleet_w1a_test.go:",
		}
		joined := strings.Join(violations, "\n")
		for _, want := range expected {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		if len(violations) != len(expected) {
			t.Fatalf("expected %d violations, got %d:\n%s", len(expected), len(violations), joined)
		}
	})

	t.Run("accepts domain acronyms ordinary words and ignores non-go-package directories", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/domain_test.go": `package example_test

import "testing"

func TestM2MTokenExchange(t *testing.T) {}
func TestM2MJWTValidation(t *testing.T) {}
func TestOAuthM2MGrant(t *testing.T) {}
func TestB2BAuth(t *testing.T) {}
func TestB2BAPIKey(t *testing.T) {}
func TestB2CFlow(t *testing.T) {}
func TestB2COAuthFlow(t *testing.T) {}
func TestW3CTraceContext(t *testing.T) {}
func TestW3CXMLSignature(t *testing.T) {}
func TestF5LoadBalancer(t *testing.T) {}
func TestEC2Metadata(t *testing.T) {}
func TestRC4Reject(t *testing.T) {}
func TestCRC32Checksum(t *testing.T) {}
func TestMCPJSONRPC2Conformance(t *testing.T) {}
func TestGoldenCBOM17(t *testing.T) {}
func TestUTF7Reject(t *testing.T) {}
func TestUTF16LEDecode(t *testing.T) {}
func TestInit2Setup(t *testing.T) {}
func TestInit_2Setup(t *testing.T) {}
func TestReinit1State(t *testing.T) {}
func TestUnit2Parser(t *testing.T) {}
func TestUnits_2Parser(t *testing.T) {}
func TestSubunit3Check(t *testing.T) {}
func TestBackground_2Worker(t *testing.T) {}
func TestWorkaround_2Fallback(t *testing.T) {}
func TestNonblocking2IO(t *testing.T) {}
func TestNonblocking_2IO(t *testing.T) {}
func TestNonBlocking2IO(t *testing.T) {}
func TestNonBlocking_2IO(t *testing.T) {}
func TestPathfinding2Graph(t *testing.T) {}
func TestPathfinding_2Graph(t *testing.T) {}
func TestPathFinding2Graph(t *testing.T) {}
func TestPathFinding_2Graph(t *testing.T) {}
func TestFactfinding1Query(t *testing.T) {}
`,
			"internal/example/f5_load_balancer_test.go": "package example_test\n",
			"internal/example/m2m_test.go":              "package example_test\n",
			"internal/example/b2b_test.go":              "package example_test\n",
			"internal/example/w3c_test.go":              "package example_test\n",
			"internal/example/init2_test.go":            "package example_test\n",
			"internal/example/unit2_test.go":            "package example_test\n",
			"_fixtures/bad_loop4_test.go":               "package fixtures_test\n\nimport \"testing\"\n\nfunc TestBadLoop4(t *testing.T) {}\n",
			".hidden/bad_round2_test.go":                "package hidden_test\n\nimport \"testing\"\n\nfunc TestBadRound2(t *testing.T) {}\n",
			"internal/example/_ignored_loop5_test.go":   "package example_test\n\nimport \"testing\"\n\nfunc TestIgnoredLoop5(t *testing.T) {}\n",
			"internal/example/.dot_round3_test.go":      "package example_test\n\nimport \"testing\"\n\nfunc TestDotRound3(t *testing.T) {}\n",
			"baseline.txt":                              "",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected no violations, got:\n%s", strings.Join(violations, "\n"))
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}
	})

	t.Run("rejects standalone unnumbered markers with rename guidance", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/sessions_review_fixes_test.go": "package example_test\n",
			"internal/example/foo_review_test.go":            "package example_test\n",
			"internal/example/bar_fixes_test.go":             "package example_test\n",
			"internal/example/session_review2_test.go":       "package example_test\n",
			"internal/example/edge_fixes3_test.go":           "package example_test\n",
			"internal/example/behaviour_test.go": `package example_test

import "testing"

func TestReviewFixesSession(t *testing.T) {}
func TestAdversarialReviewRegression(t *testing.T) {}
func TestFixesEdgeCase(t *testing.T) {}
func TestHTTP2Review(t *testing.T) {}
func TestPRFixes(t *testing.T) {}
func TestReview2Session(t *testing.T) {}
func TestFixes2EdgeCase(t *testing.T) {}
func TestSubtestStandaloneCases(t *testing.T) {
	t.Run("session_review_fixes", func(t *testing.T) {})
	t.Run("adversarial_review", func(t *testing.T) {})
	t.Run("pr_fixes", func(t *testing.T) {})
}
`,
			"baseline.txt": "",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}

		expected := []string{
			"internal/example/sessions_review_fixes_test.go:",
			"internal/example/foo_review_test.go:",
			"internal/example/bar_fixes_test.go:",
			"internal/example/session_review2_test.go:",
			"internal/example/edge_fixes3_test.go:",
			"TestReviewFixesSession",
			"TestAdversarialReviewRegression",
			"TestFixesEdgeCase",
			"TestHTTP2Review",
			"TestPRFixes",
			"TestReview2Session",
			"TestFixes2EdgeCase",
			"session_review_fixes",
			"adversarial_review",
			"pr_fixes",
		}
		joined := strings.Join(violations, "\n")
		for _, want := range expected {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		if len(violations) != len(expected) {
			t.Fatalf("expected %d violations, got %d:\n%s", len(expected), len(violations), joined)
		}
		for _, msg := range violations {
			if !strings.Contains(msg, "add the case as a table row in <topic>_test.go and name the test after the behaviour") {
				t.Errorf("violation missing rename guidance: %s", msg)
			}
		}
	})

	t.Run("accepts compound superstring words containing marker substrings", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/preview_test.go":   "package example_test\n",
			"internal/example/overview_test.go":  "package example_test\n",
			"internal/example/interview_test.go": "package example_test\n",
			"internal/example/prefixes_test.go":  "package example_test\n",
			"internal/example/suffixes_test.go":  "package example_test\n",
			"internal/example/fixtures_test.go":  "package example_test\n",
			"internal/example/superstrings_test.go": `package example_test

import "testing"

func TestPrefixMatching(t *testing.T) {}
func TestPreviewRender(t *testing.T) {}
func TestFixtureLoader(t *testing.T) {}
func TestPrefixesAndSuffixes(t *testing.T) {}
func TestOverviewSummary(t *testing.T) {}
func TestInterviewPrompt(t *testing.T) {}
func TestPreview2Render(t *testing.T) {}
func TestPrefixes2Match(t *testing.T) {}
func TestRoundtripLoopbackBackgroundWorkaroundSurround(t *testing.T) {
	t.Run("preview_render", func(t *testing.T) {})
	t.Run("prefixes_and_suffixes", func(t *testing.T) {})
	t.Run("fixtures_roundtrip_loopback", func(t *testing.T) {})
}
`,
			"baseline.txt": "",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(violations) != 0 {
			t.Fatalf("expected no violations, got:\n%s", strings.Join(violations, "\n"))
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}
	})

	t.Run("accepts documented domain bigrams and behavioural migration assertions", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/review_required_test.go": "package example_test\n",
			"internal/example/pqc_review_test.go":      "package example_test\n",
			"internal/example/domain_bigrams_test.go": `package example_test

import "testing"

func TestStepReviewRequired(t *testing.T) {
	t.Run("malformed_base_policy_repair_stays_review_required_with_manual_merge_guidance", func(t *testing.T) {})
}
func TestPQCReviewSkill(t *testing.T) {
	t.Run("pqc-review", func(t *testing.T) {})
}
func TestMigrateLegitimateFixesPassAcrossRuleClasses(t *testing.T) {}
func TestMigratePolicyAllowedSSHHostKeyFixes(t *testing.T) {}
func TestVerifyRemediationFixesRSAKey(t *testing.T) {
	t.Run("legitimate_fixes_pass", func(t *testing.T) {})
}
`,
			"internal/example/pqc_review_fixes_test.go": "package example_test\n",
			"internal/example/bar_fixes_test.go":        "package example_test\n",
			"internal/example/process_cases_test.go": `package example_test

import "testing"

func TestFixesBar(t *testing.T) {}
func TestPostReviewCleanup(t *testing.T) {}
func TestPRReviewGate(t *testing.T) {}
func TestReview1Sweep(t *testing.T) {}
func TestMigrateFixes2Sweep(t *testing.T) {}
func TestProcessSubtests(t *testing.T) {
	t.Run("review_fixes", func(t *testing.T) {})
	t.Run("review_fix", func(t *testing.T) {})
	t.Run("review_loop", func(t *testing.T) {})
	t.Run("review_round", func(t *testing.T) {})
	t.Run("review_finding", func(t *testing.T) {})
	t.Run("post_review", func(t *testing.T) {})
	t.Run("pr_review", func(t *testing.T) {})
	t.Run("pr_fixes", func(t *testing.T) {})
	t.Run("fixes_edge_case", func(t *testing.T) {})
}
`,
			"baseline.txt": "",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}

		expected := []string{
			"internal/example/pqc_review_fixes_test.go:",
			"internal/example/bar_fixes_test.go:",
			"TestFixesBar",
			"TestPostReviewCleanup",
			"TestPRReviewGate",
			"TestReview1Sweep",
			"TestMigrateFixes2Sweep",
			`"review_fixes"`,
			`"review_fix"`,
			`"review_loop"`,
			`"review_round"`,
			`"review_finding"`,
			`"post_review"`,
			`"pr_review"`,
			`"pr_fixes"`,
			`"fixes_edge_case"`,
		}
		joined := strings.Join(violations, "\n")
		for _, want := range expected {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		if len(violations) != len(expected) {
			t.Fatalf("expected %d violations, got %d:\n%s", len(expected), len(violations), joined)
		}
	})

	t.Run("rejects concatenated and uppercase suffix evasions while accepting safe prefixes", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/reviewfixes_test.go":         "package example_test\n",
			"internal/example/sessionsreviewfixes_test.go": "package example_test\n",
			"internal/example/hardeningreview2_test.go":    "package example_test\n",
			"internal/example/edgefixes3_test.go":          "package example_test\n",
			"internal/example/preview2_test.go":            "package example_test\n",
			"internal/example/prefixes2_test.go":           "package example_test\n",
			"internal/example/suffixes2_test.go":           "package example_test\n",
			"internal/example/evasions_test.go": `package example_test

import "testing"

func TestPRREVIEW(t *testing.T) {}
func TestPRREVIEW_2(t *testing.T) {}
func TestPRFIXES(t *testing.T) {}
func TestPRFIXES2(t *testing.T) {}
func TestPreview2Render(t *testing.T) {}
func TestPrefixes2Match(t *testing.T) {}
func TestSuffixes2Trim(t *testing.T) {}
func TestInfixesAndAffixes(t *testing.T) {}
func TestPostfixesParse(t *testing.T) {}
func TestConcatSubtests(t *testing.T) {
	t.Run("reviewfixes", func(t *testing.T) {})
	t.Run("preview2", func(t *testing.T) {})
	t.Run("prefixes2", func(t *testing.T) {})
	t.Run("suffixes2", func(t *testing.T) {})
}
`,
			"baseline.txt": "",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}

		expected := []string{
			"internal/example/reviewfixes_test.go:",
			"internal/example/sessionsreviewfixes_test.go:",
			"internal/example/hardeningreview2_test.go:",
			"internal/example/edgefixes3_test.go:",
			"TestPRREVIEW ",
			"TestPRREVIEW_2 ",
			"TestPRFIXES ",
			"TestPRFIXES2 ",
			`"reviewfixes"`,
		}
		joined := strings.Join(violations, "\n")
		for _, want := range expected {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		if len(violations) != len(expected) {
			t.Fatalf("expected %d violations, got %d:\n%s", len(expected), len(violations), joined)
		}
	})

	t.Run("checks constant string concatenation in subtests and benchmark fuzz example declarations", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		writeFixtureTree(t, dir, map[string]string{
			"internal/example/decls_and_concat_test.go": `package example_test

import "testing"

func BenchmarkReviewFixes(b *testing.B) {}
func BenchmarkFixesEdgeCase(b *testing.B) {}
func BenchmarkPreviewRender(b *testing.B) {}
func FuzzReviewFixes(f *testing.F) {}
func FuzzRound2(f *testing.F) {}
func FuzzPrefixParsing(f *testing.F) {}
func ExampleReviewFixes() {}
func ExampleLoop4() {}
func ExamplePQCReview() {}
func TestConstConcatSubtests(t *testing.T) {
	dynamicName := "case"
	t.Run("review"+"_fixes", func(t *testing.T) {})
	t.Run(("re"+"view")+"_loop", func(t *testing.T) {})
	t.Run("review"+"_required", func(t *testing.T) {})
	t.Run("valid_"+dynamicName, func(t *testing.T) {})
}
`,
			"baseline.txt": "",
		})
		baseline := filepath.Join(dir, "baseline.txt")

		violations, stale, err := checkReviewRoundNames(dir, baseline)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(stale) != 0 {
			t.Fatalf("expected no stale entries, got %v", stale)
		}

		expected := []string{
			"BenchmarkReviewFixes",
			"BenchmarkFixesEdgeCase",
			"FuzzReviewFixes",
			"FuzzRound2",
			"ExampleReviewFixes",
			"ExampleLoop4",
			`"review_fixes"`,
			`"review_loop"`,
		}
		joined := strings.Join(violations, "\n")
		for _, want := range expected {
			if !strings.Contains(joined, want) {
				t.Errorf("expected violation mentioning %q, got:\n%s", want, joined)
			}
		}
		if len(violations) != len(expected) {
			t.Fatalf("expected %d violations, got %d:\n%s", len(expected), len(violations), joined)
		}
	})

	t.Run("baseline headers and AGENTS.md do not claim tooling-enforced shrink-only", func(t *testing.T) {
		t.Parallel()

		root := findRepoRoot(t)
		for _, rel := range []string{
			reviewRoundBaselineRelPath,
			duplicateBodiesBaselineRelPath,
			"AGENTS.md",
		} {
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			if strings.Contains(strings.ToLower(string(data)), "shrink-only") {
				t.Errorf("%s claims shrink-only enforcement; state instead that baseline additions appear as reviewed diff lines", rel)
			}
		}
	})
}

func checkReviewRoundNames(root, baselinePath string) ([]string, []string, error) {
	baseline, err := loadReviewRoundBaseline(baselinePath)
	if err != nil {
		return nil, nil, err
	}

	fset := token.NewFileSet()
	observed := make(map[string]bool)
	var violations []string

	err = walkRepoGoFiles(root, true, func(relPath, absPath string) error {
		if marker, bad := reviewRoundMarker(filepath.Base(relPath), true); bad {
			key := "file:" + relPath
			observed[key] = true
			if !baseline[key] {
				violations = append(violations, fmt.Sprintf(
					"%s: test file name carries review marker %q; add the case as a table row in <topic>_test.go and name the test after the behaviour",
					relPath, marker,
				))
			}
		}

		f, parseErr := parser.ParseFile(fset, absPath, nil, 0)
		if parseErr != nil {
			return fmt.Errorf("%s: parse AST: %w", relPath, parseErr)
		}

		inspectSubtests := func(enclosing string, node ast.Node) {
			ast.Inspect(node, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Run" {
					return true
				}
				subName, ok := evalConstStringExpr(call.Args[0])
				if !ok {
					return true
				}
				marker, bad := reviewRoundMarker(subName, false)
				if !bad {
					return true
				}
				key := "subtest:" + relPath + ":" + enclosing + ":" + strconv.Quote(subName)
				observed[key] = true
				if !baseline[key] {
					line := fset.Position(call.Pos()).Line
					violations = append(violations, fmt.Sprintf(
						"%s:%d: subtest %q in %s carries review marker %q; add the case as a table row in <topic>_test.go and name the test after the behaviour",
						relPath, line, subName, enclosing, marker,
					))
				}
				return true
			})
		}

		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && isGoTestDeclName(d.Name.Name) {
					if marker, bad := reviewRoundMarker(d.Name.Name, false); bad {
						key := "func:" + relPath + ":" + d.Name.Name
						observed[key] = true
						if !baseline[key] {
							line := fset.Position(d.Pos()).Line
							violations = append(violations, fmt.Sprintf(
								"%s:%d: test function %s carries review marker %q; add the case as a table row in <topic>_test.go and name the test after the behaviour",
								relPath, line, d.Name.Name, marker,
							))
						}
					}
				}
				if d.Body != nil {
					inspectSubtests(d.Name.Name, d.Body)
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if i < len(vs.Values) {
							inspectSubtests(name.Name, vs.Values[i])
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	displayBaseline := baselineDisplayPath(root, baselinePath)
	var stale []string
	for _, entry := range sortedKeys(baseline) {
		if !observed[entry] {
			stale = append(stale, fmt.Sprintf(
				"stale baseline entry %q in %s no longer matches any violation; delete it from the baseline",
				entry, displayBaseline,
			))
		}
	}

	return violations, stale, nil
}

func loadReviewRoundBaseline(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read review-round baseline %s: %w", path, err)
	}

	entries := make(map[string]bool)
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.TrimSpace(line) != line {
			return nil, fmt.Errorf("%s:%d: malformed baseline line has surrounding whitespace %q", path, lineNo, line)
		}

		kind, rest, hasColon := strings.Cut(line, ":")
		if !hasColon {
			return nil, fmt.Errorf("%s:%d: unknown baseline entry prefix in %q", path, lineNo, line)
		}
		switch kind {
		case "file":
			if !isValidBaselineRelPath(rest, true) {
				return nil, fmt.Errorf("%s:%d: malformed file baseline entry %q", path, lineNo, line)
			}
		case "func":
			relPath, funcName, ok := strings.Cut(rest, ":")
			if !ok || !isValidBaselineRelPath(relPath, true) || !isGoTestDeclName(funcName) || !token.IsIdentifier(funcName) {
				return nil, fmt.Errorf("%s:%d: malformed func baseline entry %q", path, lineNo, line)
			}
		case "subtest":
			parts := strings.SplitN(rest, ":", 3)
			if len(parts) != 3 || !isValidBaselineRelPath(parts[0], true) || !token.IsIdentifier(parts[1]) {
				return nil, fmt.Errorf("%s:%d: malformed subtest baseline entry %q", path, lineNo, line)
			}
			unquoted, unquoteErr := strconv.Unquote(parts[2])
			if unquoteErr != nil || strconv.Quote(unquoted) != parts[2] {
				return nil, fmt.Errorf("%s:%d: malformed subtest name in baseline entry %q", path, lineNo, line)
			}
		default:
			return nil, fmt.Errorf("%s:%d: unknown baseline entry prefix in %q", path, lineNo, line)
		}

		if entries[line] {
			return nil, fmt.Errorf("%s:%d: duplicate baseline entry %q", path, lineNo, line)
		}
		entries[line] = true
	}

	return entries, nil
}

func reviewRoundMarker(name string, isFile bool) (string, bool) {
	stem := name
	if isFile {
		if !strings.HasSuffix(stem, "_test.go") {
			return "", false
		}
		stem = strings.TrimSuffix(stem, "_test.go")
	}

	tokens := splitNameTokens(stem)
	for i, tok := range tokens {
		low := strings.ToLower(tok.text)
		if marker, ok := standaloneReviewMarker(tokens, i, isFile); ok {
			return marker, true
		}
		if kw, ok := reviewKeywordWithDigitsPrefix(low); ok {
			if !tok.joinedPrev || i == 0 || !isSafeCamelCasePrefix(kw, strings.ToLower(tokens[i-1].text)) {
				return tok.text, true
			}
		}
		if marker, ok := embeddedReviewMarker(tok.text); ok {
			return marker, true
		}
		if kw, prefixEmpty, ok := trailingReviewKeyword(tok.text); ok {
			lowKW := strings.ToLower(kw)
			if i+1 < len(tokens) {
				nextRunes := []rune(tokens[i+1].text)
				if len(nextRunes) > 0 && isASCIIDigitRune(nextRunes[0]) {
					if !prefixEmpty || !tok.joinedPrev || i == 0 || !isSafeCamelCasePrefix(lowKW, strings.ToLower(tokens[i-1].text)) {
						return kw + "_" + tokens[i+1].text, true
					}
				}
			}
			if !prefixEmpty && standaloneReviewKeywords[lowKW] {
				return kw, true
			}
		}
		if marker, ok := findingIDMarker(tok.text); ok {
			return marker, true
		}
	}
	return "", false
}

var standaloneReviewKeywords = map[string]bool{
	"review": true,
	"fixes":  true,
}

var reviewProcessFollowers = map[string]bool{
	"blocking": true,
	"finding":  true,
	"findings": true,
	"fix":      true,
	"fixes":    true,
	"loop":     true,
	"nit":      true,
	"nits":     true,
	"round":    true,
}

var reviewFixesQualifiers = map[string]bool{
	"adversarial": true,
	"audit":       true,
	"blocking":    true,
	"finding":     true,
	"findings":    true,
	"followup":    true,
	"loop":        true,
	"nit":         true,
	"nits":        true,
	"post":        true,
	"pr":          true,
	"review":      true,
	"round":       true,
}

func standaloneReviewMarker(tokens []nameToken, i int, isFile bool) (string, bool) {
	switch strings.ToLower(tokens[i].text) {
	case "review":
		if isAllowedReviewDomainBigram(tokens, i) {
			return "", false
		}
		return tokens[i].text, true
	case "fixes":
		if isReviewProcessFixesToken(tokens, i, isFile) {
			return tokens[i].text, true
		}
		return "", false
	default:
		return "", false
	}
}

func isAllowedReviewDomainBigram(tokens []nameToken, i int) bool {
	if i+1 < len(tokens) && strings.ToLower(tokens[i+1].text) == "required" {
		return true
	}
	if i > 0 && strings.ToLower(tokens[i-1].text) == "pqc" {
		if i+1 < len(tokens) && reviewProcessFollowers[strings.ToLower(tokens[i+1].text)] {
			return false
		}
		return true
	}
	return false
}

func isReviewProcessFixesToken(tokens []nameToken, i int, isFile bool) bool {
	if isFile {
		return true
	}
	if i == 0 || (i == 1 && isGoTestDeclToken(tokens[0].text)) {
		return true
	}
	if i > 0 && reviewFixesQualifiers[strings.ToLower(tokens[i-1].text)] {
		return true
	}
	if i+1 < len(tokens) && reviewFixesQualifiers[strings.ToLower(tokens[i+1].text)] {
		return true
	}
	return false
}

func isGoTestDeclName(name string) bool {
	for _, prefix := range []string{"Test", "Benchmark", "Fuzz", "Example"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func isGoTestDeclToken(tok string) bool {
	switch tok {
	case "Test", "Benchmark", "Fuzz", "Example":
		return true
	default:
		return false
	}
}

func evalConstStringExpr(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return s, true
	case *ast.ParenExpr:
		return evalConstStringExpr(e.X)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		left, ok := evalConstStringExpr(e.X)
		if !ok {
			return "", false
		}
		right, ok := evalConstStringExpr(e.Y)
		if !ok {
			return "", false
		}
		return left + right, true
	default:
		return "", false
	}
}

var reviewKeywords = [][]rune{
	[]rune("loop"),
	[]rune("round"),
	[]rune("nits"),
	[]rune("nit"),
	[]rune("blocking"),
	[]rune("finding"),
	[]rune("review"),
	[]rune("fixes"),
}

func trailingReviewKeyword(tok string) (string, bool, bool) {
	origRunes := []rune(tok)
	lowRunes := make([]rune, len(origRunes))
	for i, r := range origRunes {
		lowRunes[i] = unicode.ToLower(r)
	}
	for _, kw := range reviewKeywords {
		if len(lowRunes) < len(kw) {
			continue
		}
		pos := len(lowRunes) - len(kw)
		match := true
		for j := range kw {
			if lowRunes[pos+j] != kw[j] {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		if isSafeKeywordPrefix(string(kw), string(lowRunes[:pos])) {
			continue
		}
		return string(origRunes[pos:]), pos == 0, true
	}
	return "", false, false
}

func embeddedReviewMarker(tok string) (string, bool) {
	origRunes := []rune(tok)
	lowRunes := make([]rune, len(origRunes))
	for i, r := range origRunes {
		lowRunes[i] = unicode.ToLower(r)
	}
	for _, kw := range reviewKeywords {
		kwStr := string(kw)
		for pos := 1; pos+len(kw) < len(lowRunes); pos++ {
			match := true
			for j := range kw {
				if lowRunes[pos+j] != kw[j] {
					match = false
					break
				}
			}
			if !match {
				continue
			}
			after := pos + len(kw)
			if !isASCIIDigitRune(lowRunes[after]) {
				continue
			}
			if isSafeKeywordPrefix(kwStr, string(lowRunes[:pos])) {
				continue
			}
			end := after
			for end < len(lowRunes) && isASCIIDigitRune(lowRunes[end]) {
				end++
			}
			return string(origRunes[pos:end]), true
		}
	}
	return "", false
}

func isSafeCamelCasePrefix(kw, prev string) bool {
	switch kw {
	case "blocking":
		switch prev {
		case "non", "un", "re", "ad":
			return true
		}
	case "finding":
		switch prev {
		case "path", "fact", "fault", "way", "root", "key":
			return true
		}
	}
	return false
}

func isSafeKeywordPrefix(kw, prefix string) bool {
	if prefix == "" {
		return false
	}
	switch kw {
	case "round":
		switch prefix {
		case "a", "ag", "g":
			return true
		}
		for _, stem := range []string{"backg", "foreg", "playg", "underg", "worka", "turna", "wrapa", "sur"} {
			if strings.HasSuffix(prefix, stem) {
				return true
			}
		}
	case "nit", "nits":
		switch prefix {
		case "i", "u":
			return true
		}
		for _, stem := range []string{"rei", "uni", "prei", "subu"} {
			if strings.HasSuffix(prefix, stem) {
				return true
			}
		}
	case "blocking", "finding":
		return isSafeCamelCasePrefix(kw, prefix)
	case "review":
		return prefix == "p"
	case "fixes":
		switch prefix {
		case "pre", "suf", "in", "post", "af":
			return true
		}
	}
	return false
}

type nameToken struct {
	text       string
	joinedPrev bool
}

func splitNameTokens(s string) []nameToken {
	var tokens []nameToken
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, part := range parts {
		runes := []rune(part)
		if len(runes) == 0 {
			continue
		}
		start := 0
		partStartIdx := len(tokens)
		for i := 1; i < len(runes); i++ {
			prev := runes[i-1]
			cur := runes[i]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			nextIsDigit := i+1 < len(runes) && isASCIIDigitRune(runes[i+1])
			nextStartsTitleWord := i+2 < len(runes) && unicode.IsUpper(runes[i+1]) && unicode.IsLower(runes[i+2])
			completesAllowedAcronym := !nextIsLower && isASCIIDigitRune(prev) && unicode.IsUpper(cur) &&
				hasAllowedDomainAcronym(strings.ToLower(string(runes[start:i+1])))
			afterAllowedAcronym := unicode.IsUpper(cur) &&
				hasAllowedDomainAcronym(strings.ToLower(string(runes[start:i])))
			digitToNewWord := !completesAllowedAcronym && isASCIIDigitRune(prev) && unicode.IsUpper(cur) &&
				(nextIsLower || nextIsDigit || (i+1 < len(runes) && unicode.IsUpper(runes[i+1]) && !nextStartsTitleWord))
			boundary := (unicode.IsLower(prev) && unicode.IsUpper(cur)) ||
				afterAllowedAcronym ||
				digitToNewWord ||
				(unicode.IsUpper(prev) && unicode.IsUpper(cur) && nextIsLower)
			if boundary {
				tokens = append(tokens, nameToken{
					text:       string(runes[start:i]),
					joinedPrev: len(tokens) > partStartIdx,
				})
				start = i
			}
		}
		tokens = append(tokens, nameToken{
			text:       string(runes[start:]),
			joinedPrev: len(tokens) > partStartIdx,
		})
	}
	return tokens
}

func reviewKeywordWithDigitsPrefix(low string) (string, bool) {
	for _, prefix := range []string{"loop", "round", "nits", "nit", "blocking", "finding", "review", "fixes"} {
		if strings.HasPrefix(low, prefix) && len(low) > len(prefix) && isASCIIDigitRune(rune(low[len(prefix)])) {
			return prefix, true
		}
	}
	return "", false
}

func hasAllowedDomainAcronym(low string) bool {
	if allowedDomainAcronyms[low] {
		return true
	}
	for acr := range allowedDomainAcronyms {
		if strings.HasSuffix(low, acr) {
			return true
		}
	}
	return false
}

func isFindingIDRunes(rs []rune) bool {
	if len(rs) < 2 || len(rs) > 4 {
		return false
	}
	switch unicode.ToUpper(rs[0]) {
	case 'B', 'C', 'F', 'M', 'N', 'W':
	default:
		return false
	}
	digits := 0
	i := 1
	for i < len(rs) && isASCIIDigitRune(rs[i]) {
		digits++
		i++
	}
	if digits < 1 || digits > 2 {
		return false
	}
	if i == len(rs) {
		return true
	}
	return i == len(rs)-1 && isASCIILetterRune(rs[i])
}

func findingIDMarker(tok string) (string, bool) {
	low := strings.ToLower(tok)
	if hasAllowedDomainAcronym(low) {
		return "", false
	}
	rs := []rune(tok)
	if isFindingIDRunes(rs) {
		return tok, true
	}
	for split := 2; split <= len(rs)-2; split++ {
		allUpper := true
		for j := 0; j < split; j++ {
			if !isASCIIUpperRune(rs[j]) {
				allUpper = false
				break
			}
		}
		if !allUpper {
			break
		}
		if isASCIIUpperRune(rs[split]) && isFindingIDRunes(rs[split:]) {
			return string(rs[split:]), true
		}
	}
	return "", false
}

func isASCIIUpperRune(r rune) bool  { return r >= 'A' && r <= 'Z' }
func isASCIIDigitRune(r rune) bool  { return r >= '0' && r <= '9' }
func isASCIILetterRune(r rune) bool { return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') }

func isValidBaselineRelPath(rel string, requireTestSuffix bool) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\ \t\r\n:") {
		return false
	}
	if filepath.ToSlash(filepath.Clean(rel)) != rel {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	if requireTestSuffix {
		return strings.HasSuffix(rel, "_test.go")
	}
	return strings.HasSuffix(rel, ".go")
}

func walkRepoGoFiles(root string, testsOnly bool, fn func(relPath, absPath string) error) error {
	type fileEntry struct {
		relPath string
		absPath string
	}
	var files []fileEntry
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if path != root && d.IsDir() {
			if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
				name == "vendor" || name == "testdata" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		if testsOnly && !strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, fileEntry{
			relPath: filepath.ToSlash(rel),
			absPath: path,
		})
		return nil
	})
	if err != nil {
		return fmt.Errorf("walk %s: %w", root, err)
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].relPath < files[j].relPath
	})
	for _, entry := range files {
		if err := fn(entry.relPath, entry.absPath); err != nil {
			return err
		}
	}
	return nil
}

func baselineDisplayPath(root, baselinePath string) string {
	if rel, err := filepath.Rel(root, baselinePath); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(baselinePath)
}

func writeFixtureTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		absPath := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(absPath), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(absPath), err)
		}
		if err := os.WriteFile(absPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", absPath, err)
		}
	}
}
