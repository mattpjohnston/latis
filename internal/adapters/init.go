package adapters

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/skills"
)

// ValidTargets enumerates supported peer platform adapters.
var ValidTargets = []string{
	"all",
	"agentskills",
	"codex",
	"claude",
	"agy",
	"copilot",
	"github-actions",
	"gitlab",
	"grok-build",
}

// Init generates thin, zero-duplication adapter files for the chosen target(s).
func Init(repoRoot string, target string) ([]string, error) {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		t = "all"
	}

	written := []string{}
	seen := map[string]bool{}
	write := func(rel string, data []byte) error {
		if seen[rel] {
			return nil
		}
		seen[rel] = true
		dst := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
		written = append(written, rel)
		return nil
	}

	writeCanonicalSkills := func(prefix string) error {
		return fs.WalkDir(skills.FS, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, "SKILL.md") {
				return err
			}
			b, err := skills.FS.ReadFile(path)
			if err != nil {
				return err
			}
			return write(prefix+"/"+path, b)
		})
	}

	targets := []string{t}
	if t == "all" {
		targets = []string{"agentskills", "codex", "claude", "copilot", "github-actions", "gitlab", "grok-build"}
	}

	for _, cur := range targets {
		switch cur {
		case "agentskills", "agy":
			// Native agentskills.io discovery for Antigravity (AGY), Codex, Claude Code/Cowork, OpenCode, Pi, Copilot.
			if err := writeCanonicalSkills(".agents/skills"); err != nil {
				return written, err
			}
		case "codex":
			if err := writeCanonicalSkills(".agents/skills"); err != nil {
				return written, err
			}
			if err := write(".codex/pqc-review.md", []byte(codexReviewSnippet)); err != nil {
				return written, err
			}
		case "claude":
			if err := writeCanonicalSkills(".claude/skills"); err != nil {
				return written, err
			}
			if err := write(".claude/agents/pqc-reviewer.md", []byte(claudeReviewerAgent)); err != nil {
				return written, err
			}
		case "copilot":
			if err := writeCanonicalSkills(".github/skills"); err != nil {
				return written, err
			}
			if err := write(".github/instructions/pqc-crypto.instructions.md", []byte(copilotInstructions)); err != nil {
				return written, err
			}
			if err := write(".github/agents/pqc-auditor.agent.md", []byte(copilotAuditorAgent)); err != nil {
				return written, err
			}
			if err := write(".github/agents/pqc-reviewer.agent.md", []byte(copilotReviewerAgent)); err != nil {
				return written, err
			}
			if err := write(".github/agents/pqc-remediator.agent.md", []byte(copilotRemediatorAgent)); err != nil {
				return written, err
			}
			if err := write(".github/workflows/copilot-setup-steps.yml", []byte(copilotSetupWorkflow)); err != nil {
				return written, err
			}
		case "github-actions":
			if err := write(".github/workflows/latis-pqc-gate.yml", []byte(githubActionsGate)); err != nil {
				return written, err
			}
		case "gitlab":
			if err := write(".gitlab/latis-pqc-gate.yml", []byte(gitlabCIGate)); err != nil {
				return written, err
			}
		case "grok-build":
			if err := write(".grok_build/SECURITY_REVIEW.md", []byte(grokBuildSecurityReview)); err != nil {
				return written, err
			}
		default:
			return written, fmt.Errorf("unknown adapter target %q (valid: %s)", cur, strings.Join(ValidTargets, ", "))
		}
	}

	return written, nil
}

const codexReviewSnippet = `# Codex PQC Review Instructions (Latis)

Include or reference this file from your repository ` + "`AGENTS.md`" + `.

When reviewing pull requests (` + "`@codex review`" + ` or ` + "`@codex security review`" + `):
1. Run ` + "`latis diff . --range origin/main..HEAD --fail-on-compat`" + ` if the ` + "`latis`" + ` binary is installed.
2. Flag TLS 1.3 hybrid KEX removal (` + "`X25519MLKEM768`" + `), OpenSSH hybrid KEX removal (` + "`mlkem768x25519-sha256`" + `), new classical public-key crypto (RSA < 3072, P-256/ES256, Ed25519), and cross-file runtime mismatches (OpenSSL < 3.5 or Go < 1.24).
3. Follow ` + "`.agents/skills/pqc-review/SKILL.md`" + ` for semantic/indirection checks.
`

const claudeReviewerAgent = `---
name: pqc-reviewer
description: Read-only post-quantum cryptography PR reviewer backed by Latis deterministic SARIF.
tools: Read, Grep, Glob, Bash
---

You are a read-only post-quantum cryptography security reviewer. Do not modify files.
1. Run ` + "`latis diff . --range origin/main..HEAD --sarif latis-pr.sarif --fail-on-compat`" + ` when available.
2. Follow ` + "`.claude/skills/pqc-review/SKILL.md`" + ` to catch semantic indirection (numeric TLS versions/groups, computed OIDs, cross-file wrappers) and runtime mismatches.
3. Return concise findings with file:line, severity, and minimal remediation.
`

const copilotInstructions = `---
applyTo: "**/*.{conf,go,py,js,ts,java,kt,rs,tf,pem,crt,yaml,yml}"
---

# Post-Quantum Cryptography Rules (Latis)

- Never downgrade TLS 1.3 hybrid key exchange (` + "`X25519MLKEM768`" + `) or OpenSSH ` + "`mlkem768x25519-sha256`" + `.
- Do not introduce new RSA < 3072, P-256 (` + "`ES256`" + `), or classical-only key exchange on production paths.
- Before enabling PQC configs, verify paired Dockerfiles/manifests meet OpenSSL >= 3.5, Go >= 1.24, Node >= 24.7 + ` + "`jose >= 6.1.0`" + `, and ` + "`rustls >= 0.23.27`" + ` (` + "`aws-lc-rs`" + `).
- Run ` + "`latis diff`" + ` and ` + "`latis verify`" + ` locally before proposing PRs.
`

const copilotAuditorAgent = `---
name: pqc-auditor
description: Read-only PQC readiness auditor using Latis CBOM/SARIF and semantic indirection checks.
tools: ['read', 'search']
handoffs:
  - label: Start PQC Remediation
    agent: pqc-remediator
    prompt: Implement Wave 1 from the approved PQC migration plan and verify with latis.
---

Follow ` + "`.github/skills/pqc-audit/SKILL.md`" + `. Produce a dependency-ordered Wave 1-4 migration plan without editing files.
`

const copilotReviewerAgent = `---
name: pqc-reviewer
description: Read-only semantic PR reviewer complementing the deterministic Latis GitHub Action.
tools: ['read', 'search']
---

Follow ` + "`.github/skills/pqc-review/SKILL.md`" + `. Flag semantic bypasses, numeric TLS/curve constants, and cross-file OpenSSL/Go mismatches.
`

const copilotRemediatorAgent = `---
name: pqc-remediator
description: Scoped PQC remediation agent that verifies changes with the local latis CLI before opening PRs.
---

Follow ` + "`.github/skills/pqc-remediate/SKILL.md`" + `. Always run ` + "`latis diff`" + ` and ` + "`latis verify`" + ` before declaring done.
`

//nolint:gosec // static workflow template, contains no credentials
const copilotSetupWorkflow = `name: Copilot Setup Steps
on:
  workflow_dispatch:

env:
  LATIS_REPO: mattpjohnston/latis
  LATIS_VERSION: 0.1.0-rc.1

jobs:
  copilot-setup-steps:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install pinned Latis release binary with SHA-256 verification (zero external MCP)
        env:
          GH_TOKEN: ${{ secrets.LATIS_DOWNLOAD_TOKEN || github.token }}
        run: |
          set -euo pipefail
          ARCHIVE="latis_${LATIS_VERSION}_linux_amd64.tar.gz"
          gh release download "v${LATIS_VERSION}" -R "${LATIS_REPO}" -p "${ARCHIVE}" -p "checksums.txt" --clobber
          grep "  ${ARCHIVE}\$" checksums.txt | sha256sum -c -
          tar -xzf "${ARCHIVE}" latis
          sudo install -m 0755 latis /usr/local/bin/latis
          rm -f "${ARCHIVE}" checksums.txt latis
          latis version
`

const githubActionsGate = `name: Latis PQC PR Gate
on:
  pull_request:
    branches: [main, master]

permissions:
  contents: read
  pull-requests: write
  security-events: write

env:
  LATIS_REPO: mattpjohnston/latis
  LATIS_VERSION: 0.1.0-rc.1

jobs:
  pqc-diff-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Install pinned Latis release binary with SHA-256 verification
        env:
          GH_TOKEN: ${{ secrets.LATIS_DOWNLOAD_TOKEN || github.token }}
        run: |
          set -euo pipefail
          ARCHIVE="latis_${LATIS_VERSION}_linux_amd64.tar.gz"
          gh release download "v${LATIS_VERSION}" -R "${LATIS_REPO}" -p "${ARCHIVE}" -p "checksums.txt" --clobber
          grep "  ${ARCHIVE}\$" checksums.txt | sha256sum -c -
          tar -xzf "${ARCHIVE}" latis
          sudo install -m 0755 latis /usr/local/bin/latis
          rm -f "${ARCHIVE}" checksums.txt latis
          latis version

      - name: Run deterministic PQC posture-delta gate
        id: latis
        continue-on-error: true
        run: |
          latis diff . \
            --range "origin/${{ github.base_ref }}..HEAD" \
            --sarif latis-pr.sarif \
            --pr-comment latis-pr-comment.md \
            --fail-on-compat

      - name: Upload SARIF (public repos or GHAS-licensed private repos)
        if: always() && hashFiles('latis-pr.sarif') != ''
        continue-on-error: true
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: latis-pr.sarif

      - name: Post zero-GHAS PR comment (works on all private repos)
        if: always() && github.event.pull_request.head.repo.full_name == github.repository && hashFiles('latis-pr-comment.md') != ''
        uses: actions/github-script@v7
        with:
          script: |
            const fs = require('fs');
            const body = fs.readFileSync('latis-pr-comment.md', 'utf8');
            const { data: comments } = await github.rest.issues.listComments({
              owner: context.repo.owner,
              repo: context.repo.repo,
              issue_number: context.issue.number,
            });
            const existing = comments.find(c => c.body && c.body.includes('<!-- latis-pqc-gate -->'));
            if (existing) {
              await github.rest.issues.updateComment({
                owner: context.repo.owner,
                repo: context.repo.repo,
                comment_id: existing.id,
                body,
              });
            } else {
              await github.rest.issues.createComment({
                owner: context.repo.owner,
                repo: context.repo.repo,
                issue_number: context.issue.number,
                body,
              });
            }

      - name: Enforce blocking check
        if: steps.latis.outcome == 'failure'
        run: exit 1
`

const gitlabCIGate = `latis-pqc-gate:
  image: alpine:3.22
  stage: test
  variables:
    LATIS_REPO: mattpjohnston/latis
    LATIS_VERSION: 0.1.0-rc.1
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  script:
    - apk add --no-cache git curl tar
    - ARCHIVE="latis_${LATIS_VERSION}_linux_amd64.tar.gz"
    - BASE_URL="https://github.com/${LATIS_REPO}/releases/download/v${LATIS_VERSION}"
    - curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${ARCHIVE}"
    - curl -fsSL "${BASE_URL}/checksums.txt" -o checksums.txt
    - grep "  ${ARCHIVE}\$" checksums.txt | sha256sum -c -
    - tar -xzf "${ARCHIVE}" latis
    - install -m 0755 latis /usr/local/bin/latis
    - git fetch origin "$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
    - latis diff . --range "origin/${CI_MERGE_REQUEST_TARGET_BRANCH_NAME}..HEAD" --sarif latis-mr.sarif --fail-on-compat
  artifacts:
    when: always
    paths:
      - latis-mr.sarif
`

const grokBuildSecurityReview = `# Grok Build Security Review — Post-Quantum Policy (Latis)

In addition to standard application security checks, enforce the Latis PQC policy:
1. Run ` + "`latis diff . --range origin/main..HEAD --fail-on-compat`" + ` when available.
2. Flag any PR that removes ` + "`X25519MLKEM768`" + ` or ` + "`mlkem768x25519-sha256`" + `, lowers TLS minimum version below 1.3, introduces new RSA < 3072 / P-256 (` + "`ES256`" + `) / Ed25519 on production signing paths, or introduces cross-file OpenSSL < 3.5 / Go < 1.24 runtime mismatches.
3. Do not dismiss newly added quantum-vulnerable signing helpers solely because no HTTP handler calls them yet.
`
