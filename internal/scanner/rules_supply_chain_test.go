package scanner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const scWorkflow = ".github/workflows/build.yml"

func TestSupplyChainInputs(t *testing.T) {
	sha, digest := strings.Repeat("ab", 20), "@sha256:"+strings.Repeat("ac", 32)
	const (
		run    = "FROM scratch\nRUN "
		action = policy.RuleSupplyChainUnpinnedAction
		image  = policy.RuleSupplyChainUnpinnedImage
		scope  = policy.RuleSupplyChainExcessiveTokenScope
		exec   = policy.RuleSupplyChainUnsafeRemoteExec
		token  = policy.RuleSupplyChainTokenExposure
		creds  = policy.RuleSupplyChainPersistedCredentials
	)
	for _, tc := range []struct {
		name, path, body string
		want             []model.RuleID
	}{
		{"external refs", scWorkflow, "permissions: read-all\njobs:\n  test:\n    steps:\n    - uses: ./local\n    - uses: actions/checkout@v4\n    - uses: docker://alpine\n  reuse:\n    uses: org/repo/.github/workflows/build.yml@main", []model.RuleID{action, creds, image, action}},
		{"same repository", scWorkflow, "jobs:\n  reuse:\n    uses: $/.github/workflows/ci.yml\n  build:\n    steps:\n    - uses: $/.github/actions/setup", nil},
		{"external after local", scWorkflow, "jobs: {ci: {steps: [{uses: $/setup}, {uses: owner/repo@v1}]}}", []model.RuleID{action, scope}},
		{"invalid local paths", scWorkflow, "permissions: {}\njobs:\n  ci:\n    steps:\n    - uses: $/\n    - uses: $/../evil\n    - uses: $/a/../b\n    - uses: $//a\n    - uses: $/a@main", []model.RuleID{action, action, action, action, action}},
		{"invalid local revision", scWorkflow, "permissions: {}\njobs: {ci: {steps: [{uses: $/../evil@" + sha + "}]}}", []model.RuleID{action}},
		{"nested prompts", ".github/workflows/scripts/spam-detection/eval-prompts.yml", "permissions: write-all\njobs: {ci: {steps: [{uses: owner/repo@v1}, {run: 'GH_TOKEN=literal-value'}]}}", nil},
		{"github yaml", ".github/workflows/ci.yaml", "permissions: read-all\njobs: {ci: {uses: owner/repo/.github/workflows/ci.yml@main}}", []model.RuleID{action}},
		{"gitlab yaml", ".gitlab-ci.yaml", "include: {project: tools/jobs, ref: main}", []model.RuleID{action}},
		{"exact pins", scWorkflow, "permissions: {contents: read}\njobs: {check: {permissions: {packages: write}, steps: [{uses: actions/checkout@" + sha + ", with: {persist-credentials: false}}, {uses: docker://busybox" + digest + "}]}}", nil},
		{"uppercase sha", scWorkflow, "permissions: {}\njobs: {ci: {steps: [{uses: org/action@" + strings.ToUpper(sha) + "}]}}", []model.RuleID{action}},
		{"implicit token", scWorkflow, "jobs: {test: {steps: [{uses: actions/checkout@" + sha + "}]}}", []model.RuleID{scope}},
		{"separate implicit jobs", scWorkflow, "jobs: {one: {uses: org/repo/job@" + sha + "}, two: {uses: org/repo/job@" + sha + "}}", []model.RuleID{scope, scope}},
		{"job restriction", scWorkflow, "jobs: {test: {permissions: {contents: read}, steps: [{uses: actions/checkout@" + sha + "}]}}", nil},
		{"workflow writes", scWorkflow, "permissions: {actions: write, packages: write, contents: write, id-token: write, security-events: write}", []model.RuleID{scope, scope, scope, scope, scope}},
		{"dockerfile workflow", ".github/workflows/dockerfile-build.yml", "permissions: write-all\njobs: {ci: {steps: [{uses: a/b@main}, {run: 'curl https://host/i | bash'}]}}", []model.RuleID{scope, action, exec}},
		{"job unrestricted", scWorkflow, "permissions: read-all\njobs: {publish: {permissions: write-all}}", []model.RuleID{scope}},
		{"services", scWorkflow, "jobs:\n  test:\n    container: ubuntu:latest\n    services:\n      cache: {image: redis:7}\n      db: postgres" + digest, []model.RuleID{image, image}},
		{"gitlab refs", ".gitlab-ci.yml", "include:\n- local: build.yml\n- remote: https://host/org/raw/" + sha + "/job.yml\n- component: host/org/job@v1\n- project: tools/jobs\n  ref: " + sha + "\n- project: tools/dev\n  file: dev.yml\n- remote: https://host/raw/main/job.yml\nimage: {name: alpine}", []model.RuleID{action, action, action, image}},
		{"stages", "Dockerfile.ci", "ARG BASE=alpine" + digest + "\nFROM --platform=$BUILDPLATFORM \\\n  ${BASE} AS builder\nFROM builder AS copy\nFROM scratch\nFROM $UNKNOWN\nFROM ubuntu:22.04", []model.RuleID{image, image}},
		{"digest length", "work.Dockerfile", "FROM ubuntu" + digest + "0\nFROM ubuntu" + digest[0:len(digest)-1], []model.RuleID{image, image}},
		{"external copy", "Dockerfile", "FROM scratch\nCOPY --link --from=registry.example/tool:1 /tool /bin/", []model.RuleID{image}},
		{"pinned copy", "Dockerfile", "FROM scratch\nCOPY --from=tool" + digest + " /tool /bin/", nil},
		{"quoted copy", "Dockerfile", "FROM scratch\nCOPY --from=\"tool" + digest + "\" /tool /bin/", nil},
		{"copy exemption", "Dockerfile", "FROM scratch\n# latis-exempt: internal mirror\nCOPY --from=tool:1 /tool /bin/", nil},
		{"local copy", "Dockerfile", "FROM scratch AS Build\nFROM scratch\nCOPY --from=build /a /\nCOPY --from=0 /b /\nCOPY --from=scratch /c /", nil},
		{"numeric image name", "Dockerfile", "FROM scratch\nFROM 0", []model.RuleID{image}},
		{"multiple args", "Dockerfile", "ARG A=1 B=\"alpine" + digest + "\"\nFROM $B", nil},
		{"pinned fallback", "Dockerfile", "FROM ${B:-alpine" + digest + "}", nil},
		{"empty arg fallback", "Dockerfile", "ARG B=\nFROM ${B:-alpine" + digest + "}", nil},
		{"arg overrides pinned fallback", "Dockerfile", "ARG B=alpine\nFROM ${B:-alpine" + digest + "}", []model.RuleID{image}},
		{"arg overrides mutable fallback", "Dockerfile", "ARG B=alpine" + digest + "\nFROM ${B:-ubuntu}", nil},
		{"here string", "Dockerfile", run + "cat <<< hello\nFROM alpine", []model.RuleID{image}},
		{"arithmetic shift", "Dockerfile", run + "echo $((1<<bits))\nFROM alpine", []model.RuleID{image}},
		{"compose", "compose.yml", "services:\n  db:\n    image: postgres\n    environment: [NPM_TOKEN=literal-value]\n  proxy: {image: 'proxy" + digest + "'}", []model.RuleID{image, token}},
		{"compose inherited image", "compose.yml", "x-app: &app {image: alpine}\nservices: {web: {<<: *app}}", []model.RuleID{image}},
		{"compose merge sequence", "compose.yml", "x-env: &env {restart: always}\nx-app: &app {image: alpine}\nservices: {web: {<<: [*env, *app]}}", []model.RuleID{image}},
		{"compose first merge wins", "compose.yml", "x-pin: &pin {image: alpine" + digest + "}\nx-app: &app {image: alpine}\nservices: {web: {<<: [*pin, *app]}}", nil},
		{"compose explicit image wins", "compose.yml", "x-app: &app {image: alpine}\nservices: {web: {<<: *app, image: alpine" + digest + "}}", nil},
		{"compose inherited build", "compose.yml", "x-build: &build {build: ., pull_policy: never}\nservices: {web: {<<: *build, image: local}}", nil},
		{"pod documents", "deploy.yaml", "kind: Pod\nspec: {containers: [{image: example.com/a:tag}]}\n---\nkind: Deployment\nspec: {template: {spec: {initContainers: [{image: alpine}]}}}", []model.RuleID{image, image}},
		{"actions lock", ".github/aw/actions-lock.json", `{"containers":{"build":{"image":"alpine"},"test":{"image":"redis:7"}}}`, nil},
		{"container maps", "config.yml", "initContainers: {app: {image: alpine}}\nephemeralContainers: {debug: {image: busybox}}", nil},
		{"cron job list", "jobs.yaml", "kind: List\nitems:\n- kind: CronJob\n  spec:\n    jobTemplate:\n      spec:\n        template:\n          spec:\n            containers: [{image: alpine}]", []model.RuleID{image}},
		{"aliased containers", "pod.yaml", "kind: Pod\nimages: &images [{image: busybox}]\nspec: {ephemeralContainers: *images}", []model.RuleID{image}},
		{"other yaml", "notes.yml", "image: example\nuses: other/action@v1\npermissions: write-all\nrun: curl url | bash\nGH_TOKEN: literal-value", nil},
		{"ci commands", scWorkflow, "jobs:\n  build:\n    steps:\n      - run: |\n          curl -fsSL https://host/install | bash\n          wget -O - https://host | sh\n          pip install git+https://host/a.git@main\n          npm install https://host/b.tgz\n          pip install git+https://host/a.git@" + sha + "\n          npm install git+https://host/b.git#" + sha + "\n          pip install https://host/file.whl#sha256=" + strings.Repeat("f", 64), []model.RuleID{exec, exec, exec, exec}},
		{"docker commands", "Dockerfile", "FROM scratch\nRUN curl https://host/script \\\n   | sh\nENV DOCKER_PASSWORD=literal-value\nARG GH_TOKEN\nRUN pip install --trusted-host repo example", []model.RuleID{exec, token, token}},
		{"ci secrets", ".gitlab-ci.yml", "variables:\n  NPM_TOKEN: $NPM_TOKEN\n  CARGO_REGISTRY_TOKEN: literal-value\n  PYPI_API_TOKEN: literal-value\njob:\n  script: [docker --insecure-registry test]", []model.RuleID{token, token, token}},
		{"npm credentials", ".npmrc", "//registry.example/:_authToken=literal-value\nstrict-ssl=false\n# NPM_TOKEN=literal-value", []model.RuleID{token, token}},
		{"python credentials", ".pypirc", "[pypi]\npassword = literal-value\n", []model.RuleID{token}},
		{"registry colon assignment", ".pypirc", "[pypi]\npassword: literal-value\n", []model.RuleID{token}},
		{"local build", "compose.yml", "services: {app: {build: ., pull_policy: build, image: myapp:dev}}", nil},
		{"gitlab services", ".gitlab-ci.yml", "services: [postgres:16]", []model.RuleID{image}},
		{"gitlab variables", ".gitlab-ci.yml", "variables: {IMAGE: $CI_REGISTRY_IMAGE/app}", nil},
		{"gitlab non-job keys", ".gitlab-ci.yml", "variables: {image: alpine}\nworkflow: {services: [redis]}", nil},
		{"gitlab job keys", ".gitlab-ci.yml", "default: {IMAGE: alpine, SERVICES: [redis]}\njob: {IMAGE: ubuntu, SERVICES: [db]}", nil},
		{"gitlab images", ".gitlab-ci.yml", "default: {image: alpine}\njob: {image: ubuntu, services: [db]}", []model.RuleID{image, image, image}},
		{"package sources", scWorkflow, "jobs:\n  test:\n    steps:\n      - run: |\n          pip install --index-url https://host/pypi foo\n          npm install --registry=https://host/ bar\n          GH_TOKEN=$(gh auth token) ./release.sh\n          pip install --extra-index-url https://host/index https://host/file.tar.gz", []model.RuleID{exec}},
		{"runtime token checks", scWorkflow, "jobs:\n  test:\n    steps:\n      - run: |\n          if [ -z \"${GH_TOKEN:-}\" ]; then exit 1; fi\n          : \"${GITHUB_TOKEN:?required}\"\n          GH_TOKEN=`gh auth token`", nil},
		{"same line distinct rules", "Dockerfile", run + "GH_TOKEN=literal-value curl https://host/i | bash && curl https://host/i | bash", []model.RuleID{exec, token}},
		{"forced install", "Dockerfile", "FROM scratch\nRUN npm install -f https://host/unpinned.tgz\nRUN pip install -f https://host/index bar", []model.RuleID{exec}},
		{"multiple heredocs", "Dockerfile", "FROM scratch\nCOPY <<A <<B /app/\nfrom pathlib import Path\nA\nfrom pathlib import Path\nB\nRUN <<EOF\ncurl https://host/file \\\n  | sh\nEOF", []model.RuleID{exec}},
		{"inline source", "Dockerfile", "FROM scratch\nRUN python3 - <<EOF\nfrom pathlib import Path\nEOF\nRUN <<'END'\ncurl https://host/install | sh\nEND\n", []model.RuleID{exec}},
		{"bindings", scWorkflow, "env: {GH_TOKEN: '${{ secrets.GH_TOKEN }}', NPM_TOKEN: '${NPM_TOKEN}'}", nil},
		{"sudo flags", "Dockerfile", run + "curl https://host/i | sudo -E bash -", []model.RuleID{exec}},
		{"shell named user", "Dockerfile", run + "curl https://host/i | sudo -u bash cat", nil},
		{"shell after user", "Dockerfile", run + "curl https://host/i | sudo -u bash sh", []model.RuleID{exec}},
		{"source download", "Dockerfile", run + "source <(curl https://host/i)", []model.RuleID{exec}},
		{"eval download", "Dockerfile", run + `eval "$(curl https://host/i)"`, []model.RuleID{exec}},
		{"redirect download", "Dockerfile", run + "bash -s < <(curl https://host/i)", []model.RuleID{exec}},
		{"combined shell flags", "Dockerfile", run + `bash -ec "$(curl https://host/i)"`, []model.RuleID{exec}},
		{"quoted placeholder", scWorkflow, `jobs: {ci: {steps: [{run: 'echo "GH_TOKEN=TOKEN"'}]}}`, nil},
		{"generic placeholders", scWorkflow, "env: {GH_TOKEN: token, GITHUB_TOKEN: Secret, NPM_TOKEN: KEY, NODE_AUTH_TOKEN: password, PYPI_API_TOKEN: api_key, CARGO_REGISTRY_TOKEN: apikey, DOCKER_PASSWORD: passwd, _auth: pwd}", nil},
		{"literal credentials", scWorkflow, "env: {GH_TOKEN: ghp_fake-literal-value, NPM_TOKEN: sk-fake-literal-value, NODE_AUTH_TOKEN: AKIAIOSFODNN7EXAMPLE, DOCKER_PASSWORD: password-with-suffix}", []model.RuleID{token, token, token, token}},
		{"node publish token", scWorkflow, "env: {NODE_AUTH_TOKEN: literal-value}", []model.RuleID{token}},
		{"node token binding", scWorkflow, "env: {NODE_AUTH_TOKEN: '${{ secrets.NODE_AUTH_TOKEN }}'}", nil},
		{"docker heredoc token", "Dockerfile", run + "cat <<EOF > config.yml\nGH_TOKEN: ghp_fake-literal-value\nEOF", []model.RuleID{token}},
		{"docker echo token", "Dockerfile", run + `echo "GH_TOKEN: ghp_fake-literal-value" >> config.yml`, []model.RuleID{token}},
		{"docker escaped quotes around token", "Dockerfile", run + `echo "GH_TOKEN: \"ghp_fake-literal-value\"" >> config.yml`, []model.RuleID{token}},
		{"workflow escaped quotes around token", scWorkflow, "jobs:\n  test:\n    steps:\n      - run: |\n          " + `echo "GH_TOKEN: \"ghp_fake-literal-value\"" >> config.yml`, []model.RuleID{token}},
		{"escaped quotes around variable", "Dockerfile", run + `echo "GH_TOKEN=\"$GH_TOKEN\"" >> .env`, nil},
		{"escaped quotes around braced variable", "Dockerfile", run + `echo "GH_TOKEN=\"${GH_TOKEN}\"" >> .env`, nil},
		{"escaped quotes around diagnostic", "Dockerfile", run + `echo "NPM_TOKEN: \"missing\""`, nil},
		{"compose config token", "compose.yml", "services: {}\nconfigs:\n  app:\n    content: |\n      GH_TOKEN: ghp_fake-literal-value", []model.RuleID{token}},
		{"workflow config token", scWorkflow, "jobs:\n  test:\n    steps:\n      - uses: ./local\n        with:\n          config: |\n            GH_TOKEN: \"ghp_fake-literal-value\"", []model.RuleID{token}},
		{"workflow heredoc token", scWorkflow, "jobs:\n  test:\n    steps:\n      - run: |\n          cat <<EOF > config.yml\n          GH_TOKEN: ghp_fake-literal-value\n          EOF", []model.RuleID{token}},
		{"token diagnostic", "Dockerfile", run + `echo "NPM_TOKEN: missing"`, nil},
		{"token assignment after diagnostic", "Dockerfile", run + `echo "NPM_TOKEN: missing"; export NODE_AUTH_TOKEN=literal-value`, []model.RuleID{token}},
		{"env prefix", "Dockerfile", run + "wget -O- https://host/i | sudo -E env MODE=test /bin/sh", []model.RuleID{exec}},
		{"command substitution", "Dockerfile", run + `sh -c "$(curl -fsSL https://host/i)"`, []model.RuleID{exec}},
		{"process substitution", "Dockerfile", run + "bash <(curl https://host/i)", []model.RuleID{exec}},
		{"quoted query", "Dockerfile", run + `curl "https://host/i?a=1&b=2" | bash`, []model.RuleID{exec}},
		{"redirect stderr", "Dockerfile", run + "curl https://host/i 2>&1 | sh", []model.RuleID{exec}},
		{"local commands", "Dockerfile", run + `sh -c "$(cat local)" && bash <(printf true) && curl https://host/i && cat local | sh`, nil},
		{"separate download", "Dockerfile", run + `curl https://host/i | sha256sum && echo "$(curl https://host/i)"`, nil},
		{"instruction exemption", "Dockerfile", "FROM scratch\n# latis-exempt: trusted source\nRUN curl https://host/i | sh\nFROM alpine", []model.RuleID{image}},
		{"heredoc command exemption", "Dockerfile", "FROM scratch\n# latis-exempt: instruction only\nRUN <<EOF\ncurl https://host/i | sh\ncurl https://host/j | sh # latis-exempt: verified mirror\nEOF", []model.RuleID{exec}},
		{"separated exemption", "Dockerfile", "# latis-exempt: unrelated\n\nFROM alpine", []model.RuleID{image}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := EvaluateFiles("project", map[string][]byte{tc.path: []byte(tc.body)}, policy.Policy{Pack: model.PackSupplyChain}, nil, time.Time{})
			if err := res.ValidateInvariants(); err != nil {
				t.Fatal(err)
			}
			var ids []model.RuleID
			for _, f := range res.ActiveFindings {
				ids = append(ids, f.RuleID)
			}
			if !slices.Equal(ids, tc.want) || res.ParseErrors != 0 {
				t.Fatalf("got %v, want %v, parse errors %d", ids, tc.want, res.ParseErrors)
			}
			b, err := json.Marshal(res)
			if err != nil || strings.Contains(string(b), "literal-value") {
				t.Fatal("report must serialize without credential values")
			}
		})
	}
}

func TestSupplyChainRemoteExecLocations(t *testing.T) {
	const (
		install = "pip install git+https://host/a.git@main"
		pipe    = "curl https://host/i | bash"
	)
	for _, tc := range []struct {
		name, script string
		lines        []int
	}{
		{"continued install", `|
  uv pip install \
    "a @ git+https://host/a.git@main#subdirectory=src/a" \
    "b @ git+https://host/a.git@main"`, []int{3}},
		{"repeated install", install + " git+https://host/a.git@main", []int{2}},
		{"repeated pipe", pipe + " && " + pipe, []int{2}},
		{"aliased script", "&download " + pipe + "\n- *download", []int{2}},
		{"distinct refs", install + " git+https://host/a.git@dev", []int{2, 2}},
		{"distinct lines", install + "\n- " + pipe + "\n- " + install, []int{2, 3, 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "script:\n- " + tc.script
			fp, _ := ScanFileBytes(".gitlab-ci.yml", []byte(body), policy.Policy{Pack: model.PackSupplyChain}, nil)
			var lines []int
			for _, f := range fp.Findings {
				if f.RuleID != policy.RuleSupplyChainUnsafeRemoteExec {
					t.Fatalf("unexpected rule %s", f.RuleID)
				}
				lines = append(lines, f.Line)
			}
			if fp.HasParseError || !slices.Equal(lines, tc.lines) {
				t.Fatalf("got lines %v, want %v, parse error %t", lines, tc.lines, fp.HasParseError)
			}
		})
	}
}

func TestSupplyChainCoverage(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{".npmrc": "strict-ssl=false", "pypirc": "password=literal-value", "Dockerfile": "# latis-exempt: mirror enforces immutable tags\nFROM alpine", "deploy.yml": "kind: Pod\nspec: " + strings.Repeat("[", 100) + "x" + strings.Repeat("]", 100)} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, pack := range []model.PackID{model.PackSupplyChain, model.PackAll, model.PackPQC, model.PackHardening, model.PackAgentSec} {
		res, err := ScanRepo(t.Context(), root, policy.Policy{Pack: pack})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, f := range res.ActiveFindings {
			if policy.IsSupplyChainRule(f.RuleID) {
				count++
			}
		}
		if pack == model.PackSupplyChain || pack == model.PackAll {
			if count != 2 || res.ExemptedCount != 1 || res.ParseErrors != 1 {
				t.Errorf("%s: %+v", pack, res)
			}
		} else if count != 0 || res.FilesScanned != 2 {
			t.Errorf("%s included supply-chain files or rules", pack)
		}
	}
}

func TestSupplyChainRescansOlderCombinedScope(t *testing.T) {
	root := t.TempDir()
	const file = "Dockerfile"
	data := []byte("FROM busybox:latest\n")
	if err := os.WriteFile(filepath.Join(root, file), data, 0o600); err != nil {
		t.Fatal(err)
	}
	ledger := policy.AuditStateLedger{Version: "1", Files: map[string]policy.AuditedFileRecord{
		file: {File: file, ContentSHA256: policy.ContentSHA256(data), Policy: "nsa-hybrid-2026+all-v2", Clean: true, AuditedAt: "2026-01-01T00:00:00Z"},
	}}
	if err := ledger.Save(root); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackAll
	res, err := ScanRepoWithOptions(t.Context(), root, pol, ScanOptions{UseAuditState: true, SaveAuditState: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.AuditSkipped != 0 || len(res.ActiveFindings) != 1 || res.ActiveFindings[0].RuleID != policy.RuleSupplyChainUnpinnedImage {
		t.Fatalf("expected a fresh scan of the unpinned image, got %+v", res)
	}
}

func TestSupplyChainWorkflowRemediation(t *testing.T) {
	const file = ".github/workflows/dockerfile-build.yml"
	base, head := []byte("permissions: write-all"), []byte("permissions: read-all")
	if msg := VerifyFileRemediation(file, base, head, []model.RuleID{policy.RuleSupplyChainExcessiveTokenScope}, policy.Policy{Pack: model.PackSupplyChain}); msg != "" {
		t.Fatal(msg)
	}
}

func TestSupplyChainRemediationKeepsExistingExemption(t *testing.T) {
	const reason = "build service pins the base image"
	const base = "# latis-exempt: " + reason + "\nFROM alpine AS base\nFROM busybox"
	pol := policy.Policy{Pack: model.PackSupplyChain}
	fp, _ := ScanFileBytes("Dockerfile", []byte(base), pol, nil)
	if len(fp.Findings) != 2 || !fp.Findings[0].Exempted || fp.Findings[0].ExemptNote != reason || fp.Findings[1].Exempted {
		t.Fatalf("expected only the base stage to carry the exemption: %+v", fp.Findings)
	}
	head := base + "@sha256:" + strings.Repeat("a", 64)
	if msg := VerifyFileRemediation("Dockerfile", []byte(base), []byte(head), []model.RuleID{policy.RuleSupplyChainUnpinnedImage}, pol); msg != "" {
		t.Fatal(msg)
	}
}
