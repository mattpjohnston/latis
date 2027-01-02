package gitutil_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestRedactHelperOutputCredentialsAndReadability(t *testing.T) {
	t.Parallel()

	ghToken := "ghp" + "_SyntheticTokenValue0123456789abcdef"
	ghPat := "github_" + "pat_11ABCDEFG0123456789_xyz987654321"
	openAIKey := "sk" + "-proj-SyntheticOpenAIKey0123456789"
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	jwtTok := "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	pemKey := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n-----END PRIVATE KEY-----"

	cases := []struct {
		name           string
		input          string
		mustNotContain []string
		mustContain    []string
	}{
		{
			name: "api_key_header_signed_url_and_github_token",
			input: "Post https://uploads.example.invalid/asset?key=signed-secret-123&exp=1700: dial tcp: connection refused\n" +
				"X-API-Key: header-secret-987\n" +
				"failed authenticating with " + ghToken,
			mustNotContain: []string{"signed-secret-123", "header-secret-987", ghToken},
			mustContain:    []string{"https://uploads.example.invalid/asset?key=[REDACTED]&exp=1700", "connection refused", "X-API-Key: [REDACTED]", "[REDACTED]"},
		},
		{
			name:           "signed_url_key_last_param_before_colon",
			input:          "Get https://storage.example.invalid/obj?key=tail-secret-456: dial tcp: connection refused",
			mustNotContain: []string{"tail-secret-456"},
			mustContain:    []string{"https://storage.example.invalid/obj?key=[REDACTED]: dial tcp: connection refused"},
		},
		{
			name:           "bare_request_path_and_json_escaped_query",
			input:          `GET /upload?api_key=bare-secret-1&other=ok HTTP/1.1 {"url":"https://s3.example.invalid/f?X-Amz-Signature=sigsecret99\u0026X-Amz-Expires=300"} <a href="https://api.example.invalid/x?a=1&amp;key=htmlsecret88&amp;b=2">`,
			mustNotContain: []string{"bare-secret-1", "sigsecret99", "htmlsecret88"},
			mustContain:    []string{"api_key=[REDACTED]&other=ok", `X-Amz-Signature=[REDACTED]\u0026X-Amz-Expires=300`, `&amp;key=[REDACTED]&amp;b=2`},
		},
		{
			name: "url_userinfo_and_scp_credentials",
			input: "fatal: unable to access 'https://x-access-token:ghs_secret999@github.com/org/repo.git/': Could not resolve host\n" +
				"remote https://onlytokenvalue@github.com/org/repo.git and https://user:p@ss%1@github.com/org/repo.git and git:scpsecret42@github.com:org/repo.git",
			mustNotContain: []string{"ghs_secret999", "onlytokenvalue", "p@ss%1", "scpsecret42"},
			mustContain:    []string{"https://[REDACTED]@github.com/org/repo.git/", "https://[REDACTED]@github.com/org/repo.git", "git:[REDACTED]@github.com:org/repo.git", "Could not resolve host"},
		},
		{
			name:           "url_fragment_oauth_token",
			input:          "redirect https://app.example.invalid/cb#access_token=fragsecret77&state=abc",
			mustNotContain: []string{"fragsecret77"},
			mustContain:    []string{"#access_token=[REDACTED]&state=abc"},
		},
		{
			name: "authorization_headers_cookie_json_and_go_map",
			input: "Authorization: Bearer bearer-secret-1\n" +
				"Proxy-Authorization: Basic dXNlcjpwYXNz\n" +
				`X-API-Key: "quoted-hdr-5"` + "\n" +
				"X-Hub-Signature: 'sig-hdr-6'\n" +
				"Cookie: sid=cook-secret-2; theme=dark\n" +
				`{"x-api-key": "json-key-3", "message": "Bad credentials"}` + "\n" +
				"map[X-Auth-Token:[map-token-4] Content-Type:[application/json]]",
			mustNotContain: []string{"bearer-secret-1", "dXNlcjpwYXNz", "quoted-hdr-5", "sig-hdr-6", "cook-secret-2", "json-key-3", "map-token-4"},
			mustContain:    []string{"Authorization: Bearer [REDACTED]", "Proxy-Authorization: Basic [REDACTED]", `X-API-Key: "[REDACTED]"`, "X-Hub-Signature: '[REDACTED]'", "Cookie: [REDACTED]", `"x-api-key": "[REDACTED]"`, `"message": "Bad credentials"`, "X-Auth-Token:[[REDACTED]]", "Content-Type:[application/json]"},
		},
		{
			name:           "env_assignments_and_known_tokens",
			input:          "GH_TOKEN=env-secret-1 password=\"pass secret\" " + ghPat + " " + openAIKey + " " + awsKey + " " + jwtTok,
			mustNotContain: []string{"env-secret-1", "pass secret", ghPat, openAIKey, awsKey, jwtTok},
			mustContain:    []string{"GH_TOKEN=[REDACTED]", `password="[REDACTED]"`},
		},
		{
			name:           "pem_private_key",
			input:          "failed loading key:\n" + pemKey + "\nconnection refused",
			mustNotContain: []string{"MIIEvQIBADAN"},
			mustContain:    []string{"[REDACTED]", "connection refused"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := gitutil.RedactHelperOutput(tc.input)
			for _, secret := range tc.mustNotContain {
				if strings.Contains(got, secret) {
					t.Errorf("RedactHelperOutput leaked %q:\n%s", secret, got)
				}
			}
			for _, want := range tc.mustContain {
				if !strings.Contains(got, want) {
					t.Errorf("RedactHelperOutput lost expected text %q:\n%s", want, got)
				}
			}
			if again := gitutil.RedactHelperOutput(got); again != got {
				t.Errorf("RedactHelperOutput is not idempotent:\nfirst:  %q\nsecond: %q", got, again)
			}
		})
	}

	ordinary := []string{
		"dial tcp 127.0.0.1:443: connect: connection refused",
		"simulated gh auth failure",
		`a pull request for branch "pqc/w2-tls-proxy" into branch "main" already exists: https://github.com/org/repo/pull/42`,
		"HTTP 401: Bad credentials",
		"GraphQL: Resource not accessible by integration (createPullRequest)",
		"ssh://git@github.com/org/repo.git",
		"status=404 key=svc-a",
	}
	for _, msg := range ordinary {
		if got := gitutil.RedactHelperOutput(msg); got != msg {
			t.Errorf("ordinary error altered:\nwant: %q\ngot:  %q", msg, got)
		}
	}
}

func TestRunGHRedactsStderrAndStdoutFallbackAndStripsGHRepo(t *testing.T) {
	binDir := t.TempDir()
	workDir := t.TempDir()
	token := "ghp" + "_RunGHFallbackSecret0123456789"
	script := "#!/bin/sh\n" +
		"if [ -n \"${GH_REPO:-}\" ]; then echo \"unexpected GH_REPO=$GH_REPO\" >&2; exit 2; fi\n" +
		"if [ \"$1\" = \"stdout-fail\" ]; then\n" +
		"  echo \"Get https://api.example.invalid/x?key=out-secret-1: connection refused token=" + token + "\"\n" +
		"  exit 1\n" +
		"fi\n" +
		"if [ \"$1\" = \"stderr-fail\" ]; then\n" +
		"  printf 'X-API-Key: hdr-secret-2\\nconnection refused\\n' >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"echo 'https://github.com/example/repo/pull/7'\n"
	if err := testutil.WriteExecutableFile(filepath.Join(binDir, "gh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GH_REPO", "evil/override")

	out, err := gitutil.RunGH(t.Context(), workDir, "ok")
	if err != nil {
		t.Fatalf("RunGH(ok): %v", err)
	}
	if strings.TrimSpace(string(out)) != "https://github.com/example/repo/pull/7" {
		t.Fatalf("RunGH(ok) stdout = %q", string(out))
	}

	_, err = gitutil.RunGH(t.Context(), workDir, "stderr-fail")
	if err == nil {
		t.Fatal("expected stderr-fail error")
	}
	if strings.Contains(err.Error(), "hdr-secret-2") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("RunGH(stderr-fail) err = %q", err.Error())
	}

	_, err = gitutil.RunGH(t.Context(), workDir, "stdout-fail")
	if err == nil {
		t.Fatal("expected stdout-fail error")
	}
	if strings.Contains(err.Error(), "out-secret-1") || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("RunGH(stdout-fail) err = %q", err.Error())
	}
}
