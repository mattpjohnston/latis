package scanner

import (
	"bytes"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	scCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
	scDigest = regexp.MustCompile(`@sha256:[0-9a-fA-F]{64}$`)
)

type remoteExecLocation struct {
	line int
	key  string
}

type supplyChainScan struct {
	fp         *model.FilePosture
	exempts    *fileExemptionCache
	dockerLine int
	seenExec   map[remoteExecLocation]bool
}

func (s supplyChainScan) emit(rule model.RuleID, line int, key, msg, remedy string) {
	exempt, note := s.exempts.lookup(line)
	// Docker treats trailing comments on FROM and COPY as arguments.
	if !exempt && line > 1 && line == s.dockerLine && strings.HasPrefix(strings.TrimSpace(s.exempts.lines[line-2]), "#") {
		exempt, note = s.exempts.lookup(line - 1)
	}
	// Never include source lines, URLs or literal credentials in reports.
	s.fp.Findings = append(s.fp.Findings, model.Finding{
		RuleID: rule, File: s.fp.File, Line: line, Fingerprint: policy.Fingerprint(rule, s.fp.File, key),
		Severity: model.SeverityError, Posture: model.PostureNonCompliant, IsTest: isTestPath(s.fp.File),
		Exempted: exempt, ExemptNote: note, Message: msg, Remediation: remedy,
	})
}

func isRegistryConfig(base string) bool {
	return base == ".npmrc" || base == ".pypirc" || base == "pypirc"
}

func isSupplyDockerfile(base string) bool {
	return strings.HasPrefix(base, "dockerfile") || strings.HasSuffix(base, ".dockerfile")
}

func scanSupplyChain(data []byte, lines []string, fp *model.FilePosture) {
	file := strings.ToLower(path.Clean(fp.File))
	base := path.Base(file)
	s := supplyChainScan{fp: fp, exempts: newFileExemptionCache(lines), seenExec: make(map[remoteExecLocation]bool)}
	switch {
	case isSupplyDockerfile(base) && !isCIWorkflowPath(file):
		s.dockerfile(lines)
		return
	case isRegistryConfig(base):
		for i, line := range lines {
			if !strings.HasPrefix(strings.TrimSpace(line), ";") {
				s.credentials(line, i+1, base != ".npmrc")
			}
		}
		return
	case path.Ext(base) != ".yml" && path.Ext(base) != ".yaml" && path.Ext(base) != ".json":
		return
	}
	ci := isCIWorkflowPath(file)
	if !ci && !bytes.Contains(data, []byte("image")) && !bytes.Contains(data, []byte("services")) && !bytes.Contains(data, []byte("kind:")) && !strings.Contains(base, "compose") {
		return
	}
	docs, err := parseHardeningStructuredDocs(file, data)
	if err != nil {
		fp.HasParseError = true
		return
	}
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || isYAMLNullScalar(root) {
			continue
		}
		budget := supplyYAMLBudget{nodes: maxScannerYAMLNodeVisits, bytes: 4 * MaxFileBytes}
		if !budget.accepts(root, 0) {
			fp.HasParseError = true
			continue
		}
		if yamlNodeHasDuplicateKeys(root) {
			fp.HasParseError = true
		}
		switch {
		case ci && strings.HasPrefix(file, ".github/"):
			s.github(root)
		case ci:
			s.gitlab(root)
		case yamlMappingValue(root, "services") != nil:
			for _, pair := range agentMappingEntries(yamlMappingValue(root, "services")) {
				// A service configured to build locally may name the output image.
				pull := yamlScalarText(composeValue(pair[1], "pull_policy"))
				if (pull == "build" || pull == "never") && composeValue(pair[1], "build") != nil {
					continue
				}
				s.imageNode(pair[0].Value, composeValue(pair[1], "image"))
			}
		default:
			s.podImages(root)
			continue
		}
		s.configValues(root)
	}
}

// Explicit keys override merges. Earlier maps in a merge sequence win.
// The document budget above already bounds alias expansion and rejects cycles.
func composeValue(n *yaml.Node, key string) *yaml.Node {
	n = resolveYAMLAlias(n)
	if v := yamlMappingValue(n, key); v != nil {
		return v
	}
	for _, pair := range agentMappingEntries(n) {
		if !isYAMLMergeKeyNode(pair[0]) {
			continue
		}
		merged := pair[1]
		if merged.Kind != yaml.SequenceNode {
			return composeValue(merged, key)
		}
		for _, item := range merged.Content {
			if v := composeValue(item, key); v != nil {
				return v
			}
		}
	}
	return nil
}

// Limit both expansion count and expanded text. A single large script
// referenced by many aliases can otherwise cost much more than the input.
type supplyYAMLBudget struct{ nodes, bytes int }

func (b *supplyYAMLBudget) accepts(n *yaml.Node, depth int) bool {
	n = resolveYAMLAlias(n)
	b.nodes--
	b.bytes -= len(n.Value)
	if depth > 64 || b.nodes < 0 || b.bytes < 0 {
		return false
	}
	for _, child := range n.Content {
		if !b.accepts(child, depth+1) {
			return false
		}
	}
	return true
}

func (s supplyChainScan) imageNode(context string, n *yaml.Node) {
	if n == nil {
		return
	}
	if n.Kind == yaml.MappingNode {
		name := yamlMappingValue(n, "image")
		if name == nil {
			name = yamlMappingValue(n, "name")
		}
		n = name
	}
	if ref := yamlScalarText(n); ref != "" {
		s.image(context, ref, n.Line)
	}
}

func (s supplyChainScan) image(context, ref string, line int) {
	if !scDigest.MatchString(ref) {
		s.emit(policy.RuleSupplyChainUnpinnedImage, line, context+":"+ref, "Container image lacks an immutable SHA-256 digest.", "Pin the reviewed image to its registry digest (@sha256:<64 hex digits>).")
	}
}

func (s supplyChainScan) podImages(n *yaml.Node) {
	n = resolveYAMLAlias(n)
	if n.Kind == yaml.SequenceNode {
		for _, item := range n.Content {
			s.podImages(item)
		}
		return
	}
	for _, pair := range agentMappingEntries(n) {
		switch pair[0].Value {
		case "spec", "template", "jobTemplate", "items":
			s.podImages(pair[1])
		case "containers", "initContainers", "ephemeralContainers":
			containers := resolveYAMLAlias(pair[1])
			if containers.Kind != yaml.SequenceNode {
				continue
			}
			for _, item := range containers.Content {
				c := resolveYAMLAlias(item)
				s.imageNode(pair[0].Value+":"+yamlScalarText(yamlMappingValue(c, "name")), yamlMappingValue(c, "image"))
			}
		}
	}
}

func (s supplyChainScan) action(context, ref string, line int, pinned bool) {
	if !pinned {
		s.emit(policy.RuleSupplyChainUnpinnedAction, line, context+":"+ref, "External CI dependency lacks an immutable commit pin.", "Pin the action, workflow or include to a reviewed 40-character lowercase commit SHA.")
	}
}

func (s supplyChainScan) permissions(job string, line int, n *yaml.Node) bool {
	scope := model.TokenPermissions{JobLine: line, Reads: make(map[string]int), Explicit: n != nil && !isYAMLNullScalar(n), Writes: make(map[string]int)}
	if strings.EqualFold(yamlScalarText(n), "read-all") {
		scope.Reads["*"] = n.Line
	}
	if strings.EqualFold(yamlScalarText(n), "write-all") {
		scope.Writes["*"] = n.Line
		s.emit(policy.RuleSupplyChainExcessiveTokenScope, n.Line, job+":*", "Workflow token grants write-all.", "Grant only the permissions required by each job.")
	}
	for _, p := range agentMappingEntries(n) {
		if strings.EqualFold(yamlScalarText(p[1]), "read") {
			scope.Reads[p[0].Value] = p[1].Line
		}
		if strings.EqualFold(yamlScalarText(p[1]), "write") {
			scope.Writes[p[0].Value] = p[1].Line
			if job == "" {
				const remedy = "Set read-only defaults and limit writes to jobs that need them. For new job grants, commit a time-bounded waiver for the " +
					string(policy.RuleGateSupplyChainRegression) + " regression fingerprint in .latis/feedback.json on the base branch."
				s.emit(policy.RuleSupplyChainExcessiveTokenScope, p[1].Line, ":"+p[0].Value, "Workflow grants write access to the default token.", remedy)
			}
		}
	}
	s.fp.WorkflowPermissions[job] = scope
	return scope.Explicit
}

func (s supplyChainScan) github(root *yaml.Node) {
	s.fp.WorkflowPermissions = make(map[string]model.TokenPermissions)
	explicit := s.permissions("", root.Line, yamlMappingValue(root, "permissions"))
	for _, pair := range agentMappingEntries(yamlMappingValue(root, "jobs")) {
		id, job := pair[0].Value, pair[1]
		restricted := s.permissions(id, pair[0].Line, yamlMappingValue(job, "permissions"))
		s.imageNode(id+":container", yamlMappingValue(job, "container"))
		for _, svc := range agentMappingEntries(yamlMappingValue(job, "services")) {
			s.imageNode(id+":"+svc[0].Value, svc[1])
		}
		jobScope := s.fp.WorkflowPermissions[id]
		checkUse := func(step *yaml.Node) {
			n := yamlMappingValue(step, "uses")
			ref := yamlScalarText(n)
			if ref == "" || strings.HasPrefix(ref, "./") {
				return
			}
			local, self := strings.CutPrefix(ref, "$/")
			if self && local != "." && fs.ValidPath(local) && !strings.ContainsAny(local, "@\\:$ \t\r\n") {
				return
			}
			key := id + ":" + yamlScalarText(yamlMappingValue(step, "id"))
			if strings.HasPrefix(ref, "docker://") {
				s.image(key, strings.TrimPrefix(ref, "docker://"), n.Line)
			} else {
				_, rev, _ := strings.Cut(ref, "@")
				s.action(key, ref, n.Line, !self && scCommit.MatchString(rev))
			}
			if !explicit && !restricted && !jobScope.UnscopedAction {
				s.emit(policy.RuleSupplyChainExcessiveTokenScope, n.Line, id+":implicit", "External CI code runs with unspecified token permissions.", "Declare permissions at workflow or job scope, for example permissions: { contents: read }.")
				jobScope.UnscopedAction = true
				s.fp.WorkflowPermissions[id] = jobScope
			}
		}
		checkUse(job)
		if steps := yamlMappingValue(job, "steps"); steps != nil {
			for _, step := range steps.Content {
				checkUse(resolveYAMLAlias(step))
			}
		}
	}
}

func (s supplyChainScan) gitlab(root *yaml.Node) {
	for _, p := range agentMappingEntries(root) {
		key, n := p[0].Value, p[1]
		switch key {
		case "include", "remote":
			s.include(n)
		case "component":
			s.component(n)
		case "image":
			s.imageNode(key, n)
		case "services":
			s.gitlabServices("", n)
		case "variables", "stages", "types", "workflow", "cache", "artifacts", "before_script", "after_script", "spec":
			continue
		default:
			for _, image := range yamlMappingValuesExact(n, "image") {
				s.imageNode(key, image)
			}
			for _, services := range yamlMappingValuesExact(n, "services") {
				s.gitlabServices(key, services)
			}
		}
	}
}

func (s supplyChainScan) gitlabServices(job string, services *yaml.Node) {
	if services != nil {
		for _, item := range services.Content {
			s.imageNode(job+":service", resolveYAMLAlias(item))
		}
	}
}

func (s supplyChainScan) component(n *yaml.Node) {
	_, rev, _ := strings.Cut(n.Value, "@")
	s.action("component", n.Value, n.Line, scCommit.MatchString(rev))
}

func (s supplyChainScan) include(n *yaml.Node) {
	n = resolveYAMLAlias(n)
	if n.Kind == yaml.SequenceNode {
		for _, item := range n.Content {
			s.include(item)
		}
		return
	}
	if project := yamlMappingValue(n, "project"); project != nil {
		rev := yamlScalarText(yamlMappingValue(n, "ref"))
		s.action("project", project.Value+"@"+rev, project.Line, scCommit.MatchString(rev))
		return
	}
	if component := yamlMappingValue(n, "component"); component != nil {
		s.component(component)
		return
	}
	remote := yamlMappingValue(n, "remote")
	if remote != nil {
		n = remote
	}
	ref := yamlScalarText(n)
	if remote != nil || strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
		url, _, _ := strings.Cut(ref, "?")
		_, rev, _ := strings.Cut(url, "@")
		pinned := scCommit.MatchString(rev)
		for part := range strings.SplitSeq(url, "/") {
			pinned = pinned || scCommit.MatchString(part)
		}
		s.action("remote", ref, n.Line, pinned)
	}
}

const (
	// Quoted arguments and file descriptor redirections can contain shell separators.
	scDownload = `\b(?:curl|wget)\s+(?:[^;|&'"]|'[^']*'|"[^"]*"|[<>]&|&>)*?`
	scShell    = `(?:/(?:usr/)?bin/)?(?:ba)?sh\b`
	// The generic flag must not match a bare -u, which consumes the next word.
	scShellPrefix = `(?:(?:sudo|env|-u\s*[^\s;|&]+|-[^u\s;|&][^\s;|&]*|[a-zA-Z_]\w*=[^\s;|&]*)\s+)*`
	scCmdSub      = `(?:eval|` + scShell + `\s+-[a-zA-Z]*c[a-zA-Z]*)\s+"?\$`
	scProcessSub  = `(?:source|` + scShell + `(?:\s+-[a-zA-Z]+)*)\s+(?:<\s+)?<`
)

var (
	scToken      = regexp.MustCompile(`(?i)^(NPM_TOKEN|NODE_AUTH_TOKEN|PYPI_API_TOKEN|CARGO_REGISTRY_TOKEN|DOCKER_PASSWORD|GH_TOKEN|GITHUB_TOKEN|_authToken|_auth)$`)
	scAssignment = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_${])([a-z_][a-z0-9_]*)\s*([:=])\s*(?:\\?["'])?([^\s"']+)`)
	scInsecure   = regexp.MustCompile(`(?i)\bstrict-ssl\s*[:=]\s*false\b|--(?:insecure-registry|trusted-host)\b`)
	scPipe       = regexp.MustCompile(scDownload + `\|\s*` + scShellPrefix + scShell)
	scShellSub   = regexp.MustCompile(`\b(?:` + scCmdSub + `|` + scProcessSub + `)\(\s*` + scDownload + `\)`)
	scInstall    = regexp.MustCompile(`\b(?:pip[0-9.]*|npm)\s+(?:install|i)\s+([^;&|\n]+)`)
	scRemote     = regexp.MustCompile(`(?:git\+)?(?:https?|git|ssh)://[^\s'"]+`)
	scURLPin     = regexp.MustCompile(`(?:[@#/][0-9a-f]{40}(?:$|[/#])|#sha256=[0-9a-fA-F]{64}$)`)
	scHeredoc    = regexp.MustCompile(`(?:^|[^<])<<-?\s*['"]?([a-zA-Z_][a-zA-Z_0-9]*)['"]?(?:\s|$)`)
	scBuildArg   = regexp.MustCompile(`\$(?:[a-zA-Z_]\w*|\{[a-zA-Z_]\w*(?::-[^{}]*)?\})`)
)

func (s supplyChainScan) credential(key, value string, line int, pypi bool) {
	if (scToken.MatchString(key) || pypi && strings.EqualFold(key, "password")) && !isTemplateOrPlaceholder(value) && !strings.HasPrefix(value, "$(") && !strings.HasPrefix(value, "`") {
		s.emit(policy.RuleSupplyChainTokenExposure, line, key, "Configuration embeds a plaintext registry or CI credential.", "Rotate the exposed credential and reference a secret store or environment variable.")
	}
}

func (s supplyChainScan) credentials(text string, line int, pypi bool) {
	if strings.HasPrefix(strings.TrimSpace(text), "#") {
		return
	}
	for _, m := range scAssignment.FindAllStringSubmatch(text, -1) {
		val := strings.TrimSuffix(m[3], "\\")
		// Require a known secret prefix for colons in free text to avoid matching diagnostics.
		if m[2] == "=" || isRegistryConfig(strings.ToLower(path.Base(s.fp.File))) || hasKnownSecretPrefix(val) {
			s.credential(m[1], val, line, pypi)
		}
	}
	for _, flag := range scInsecure.FindAllString(text, -1) {
		s.emit(policy.RuleSupplyChainTokenExposure, line, flag, "Registry verification is disabled.", "Remove the insecure override and configure a trusted registry certificate.")
	}
}

func (s supplyChainScan) configValues(n *yaml.Node) {
	n = resolveYAMLAlias(n)
	switch n.Kind {
	case yaml.MappingNode:
		for _, p := range agentMappingEntries(n) {
			key, v := p[0].Value, p[1]
			s.credential(key, yamlScalarText(v), v.Line, false)
			switch key {
			case "strict-ssl":
				s.credentials("strict-ssl="+v.Value, v.Line, false)
			case "run", "script", "before_script", "after_script":
				s.script(v)
			default:
				s.configValues(v)
			}
		}
	case yaml.SequenceNode:
		for _, v := range n.Content {
			s.configValues(v)
		}
	case yaml.ScalarNode:
		s.credentials(n.Value, n.Line, false)
	case yaml.DocumentNode, yaml.AliasNode:
		return
	}
}

func (s supplyChainScan) script(n *yaml.Node) {
	n = resolveYAMLAlias(n)
	if n.Kind == yaml.SequenceNode {
		for _, item := range n.Content {
			s.script(item)
		}
		return
	}
	line := n.Line
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		line++
	}
	s.commands(n.Value, line)
}

func (s supplyChainScan) commands(text string, line int) {
	var pending strings.Builder
	start := line
	for part := range strings.SplitSeq(text, "\n") {
		if pending.Len() == 0 {
			start = line
		}
		line++
		if prefix, continued := strings.CutSuffix(part, "\\"); continued {
			pending.WriteString(prefix)
			continue
		}
		pending.WriteString(part)
		s.command(pending.String(), start)
		pending.Reset()
	}
}

func (s supplyChainScan) command(cmd string, line int) {
	if strings.HasPrefix(strings.TrimSpace(cmd), "#") {
		return
	}
	s.credentials(cmd, line, false)
	const remedy = "Download the artifact separately and verify its digest before execution, or pin the dependency to a full commit SHA."
	emit := func(key, message string) {
		// Pip can install several packages from one mutable Git revision.
		// Keep the first URL's fingerprint for existing feedback and diff baselines.
		source := key
		if strings.HasPrefix(key, "git+") {
			source, _, _ = strings.Cut(key, "#subdirectory=")
		}
		loc := remoteExecLocation{line, source}
		if !s.seenExec[loc] {
			s.seenExec[loc] = true
			s.emit(policy.RuleSupplyChainUnsafeRemoteExec, line, key, message, remedy)
		}
	}
	for _, pipe := range scPipe.FindAllString(cmd, -1) {
		emit(pipe, "A downloaded script is piped directly to a shell.")
	}
	for _, sub := range scShellSub.FindAllString(cmd, -1) {
		emit(sub, "A shell executes a downloaded script directly.")
	}
	for _, install := range scInstall.FindAllStringSubmatch(cmd, -1) {
		npm := strings.HasPrefix(install[0], "npm")
		skipValue := false
		for arg := range strings.FieldsSeq(install[1]) {
			if skipValue {
				skipValue = false
				continue
			}
			switch arg {
			case "-i", "--index", "--index-url", "--extra-index-url", "--find-links", "-f", "--trusted-host":
				skipValue = !npm
				continue
			case "--registry":
				skipValue = npm
				continue
			case "--proxy":
				skipValue = true
				continue
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			if url := scRemote.FindString(arg); url != "" && !scURLPin.MatchString(url) {
				emit(url, "Remote package install lacks a commit or hash pin.")
			}
		}
	}
}

func dockerCopyImage(value string, stageIndex int, stages map[string]bool) string {
	for _, flag := range tokenizeShellWords(value) {
		if !strings.HasPrefix(flag, "--") {
			break
		}
		name, ref, _ := strings.Cut(flag, "=")
		if !strings.EqualFold(name, "--from") {
			continue
		}
		if index, err := strconv.Atoi(ref); err == nil && index >= 0 && index < stageIndex {
			return ""
		}
		if stages[strings.ToLower(ref)] {
			return ""
		}
		return ref
	}
	return ""
}

func (s supplyChainScan) dockerfile(lines []string) {
	stageIndex := -1
	args := map[string]string{}
	stages := map[string]bool{"scratch": true}
	var stage string
	var buf strings.Builder
	var heredocs []string
	var bodyStart int
	var runScript bool
	for i, raw := range lines {
		part := strings.TrimSpace(raw)
		if len(heredocs) > 0 {
			if part == heredocs[0] {
				if runScript {
					s.commands(strings.Join(lines[bodyStart:i], "\n"), bodyStart+1)
				}
				heredocs = heredocs[1:]
				bodyStart = i + 1
			}
			continue
		}
		if part == "" || strings.HasPrefix(part, "#") {
			continue
		}
		if buf.Len() == 0 {
			s.dockerLine = i + 1
		}
		if prefix, ok := strings.CutSuffix(part, "\\"); ok {
			buf.WriteString(prefix)
			continue
		}
		buf.WriteString(part)
		line := s.dockerLine
		instruction := buf.String()
		buf.Reset()
		fields := strings.Fields(instruction)
		if len(fields) < 2 {
			continue
		}
		value := strings.TrimSpace(instruction[len(fields[0]):])
		op := strings.ToUpper(fields[0])
		switch op {
		case "ARG", "ENV":
			s.credentials(value, line, false)
			if op == "ENV" && !strings.Contains(fields[1], "=") && len(fields) > 2 {
				s.credential(fields[1], fields[2], line, false)
			}
			if stageIndex < 0 && op == "ARG" {
				for _, arg := range tokenizeShellWords(value) {
					if key, def, ok := strings.Cut(arg, "="); ok {
						args[key] = expandBuildArg(def, args)
					}
				}
			}
		case "RUN", "COPY", "ADD":
			runScript = op == "RUN"
			// Restart at the next word so adjacent markers can share a separator.
			for rest := value; rest != ""; {
				m := scHeredoc.FindStringSubmatchIndex(rest)
				if m == nil {
					break
				}
				heredocs = append(heredocs, rest[m[2]:m[3]])
				rest = rest[m[1]:]
			}
			bodyStart = i + 1
			if runScript {
				s.command(value, line)
			} else if op == "COPY" {
				if ref := dockerCopyImage(value, stageIndex, stages); ref != "" {
					s.image("copy:"+stage, ref, line)
				}
			}
		case "FROM":
			stageIndex++
			fields = fields[1:]
			for len(fields) > 0 && strings.HasPrefix(fields[0], "--") {
				fields = fields[1:]
			}
			if len(fields) == 0 {
				s.fp.HasParseError = true
				continue
			}
			image := expandBuildArg(fields[0], args)
			stage = ""
			if len(fields) >= 3 && strings.EqualFold(fields[1], "as") {
				stage = strings.ToLower(fields[2])
			}
			if !stages[strings.ToLower(image)] {
				s.image(stage, image, line)
			}
			if stage != "" {
				stages[stage] = true
			}
		}
	}
	if len(heredocs) > 0 || buf.Len() > 0 {
		s.fp.HasParseError = true
	}
}

// Resolve defaults without consulting the process environment. Bound expansion
// so repeated references in a chain of ARG instructions cannot amplify the file.
func expandBuildArg(value string, args map[string]string) string {
	remaining := 4096
	expanded := scBuildArg.ReplaceAllStringFunc(value, func(match string) string {
		key, fallback, hasFallback := strings.Cut(strings.Trim(match, "${}"), ":-")
		replacement, ok := args[key]
		if hasFallback && replacement == "" {
			replacement, ok = fallback, true
		}
		if !ok {
			return match
		}
		remaining -= len(replacement)
		if remaining < 0 {
			return ""
		}
		return replacement
	})
	if remaining < 0 {
		return value
	}
	return expanded
}
