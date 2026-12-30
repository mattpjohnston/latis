package scanner

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	scCommit    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	scDigest    = regexp.MustCompile(`@sha256:[0-9a-fA-F]{64}$`)
	scLockPin   = regexp.MustCompile(`^[^/@:]+/[^/@:]+@[^:]+$`)
	scLockHost  = regexp.MustCompile(`^(?:github\.com|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ghe\.com)$`)
	scGitHubRef = regexp.MustCompile(`^github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s#'"]+)?(?:#[^\s'"]*)?$`)
	scGitHubPin = regexp.MustCompile(`#[0-9a-f]{40}$`)
)

const (
	actionsLockPath          = ".github/workflows/actions.lock"
	actionsLockSchemaVersion = "v0.0.3"
)

// IsActionsLockPath reports whether rel is GitHub's enforced workflow lockfile path.
func IsActionsLockPath(rel string) bool {
	return path.Clean(strings.TrimPrefix(filepath.ToSlash(rel), "./")) == actionsLockPath
}

type actionsLockIndex struct {
	present    bool
	valid      bool
	workflows  map[string]map[string]bool
	pins       map[string]string
	conflicted map[string]bool
}

func (a *actionsLockIndex) isPinned(workflowPath, actionRef string) bool {
	if a == nil || !a.valid || len(a.pins) == 0 || len(a.workflows) == 0 {
		return false
	}
	repo, ver, ok := strings.Cut(actionRef, "@")
	if !ok {
		return false
	}
	if a.conflicted[strings.ToLower(repo)+"@"+ver] || a.pins[actionRef] == "" {
		return false
	}
	normWF := path.Clean(strings.TrimPrefix(filepath.ToSlash(workflowPath), "./"))
	return a.workflows[normWF][actionRef]
}

func loadActionsLockFromFiles(files map[string][]byte) *actionsLockIndex {
	data, ok := files[actionsLockPath]
	if !ok {
		data, ok = files["./"+actionsLockPath]
	}
	if !ok {
		return &actionsLockIndex{}
	}
	if idx, valid := parseActionsLock(data); valid {
		return idx
	}
	return &actionsLockIndex{present: true}
}

func loadActionsLockFromTree(tree SSHFileTree) *actionsLockIndex {
	if tree == nil {
		return &actionsLockIndex{}
	}
	if cached, ok := tree.(*cachedActionsLockTree); ok {
		return cached.cachedActionsLock()
	}
	var (
		data      []byte
		isSymlink bool
		err       error
	)
	if bounded, ok := tree.(boundedSSHFileTree); ok {
		data, isSymlink, _, err = bounded.ReadEntryBounded(actionsLockPath, MaxFileBytes)
	} else {
		data, isSymlink, _, err = tree.ReadEntry(actionsLockPath)
	}
	if err != nil {
		if errors.Is(err, errTreeEntryTooLarge) || errors.Is(err, gitutil.ErrTooLarge) {
			return &actionsLockIndex{present: true}
		}
		return &actionsLockIndex{}
	}
	if isSymlink {
		return &actionsLockIndex{}
	}
	if len(data) > MaxFileBytes {
		return &actionsLockIndex{present: true}
	}
	if idx, valid := parseActionsLock(data); valid {
		return idx
	}
	return &actionsLockIndex{present: true}
}

func parseActionsLock(data []byte) (*actionsLockIndex, bool) {
	if len(data) > MaxFileBytes {
		return nil, false
	}
	docs, err := parseHardeningStructuredDocs("actions.lock", stripUTF8BOM(data))
	if err != nil || len(docs) != 1 {
		return nil, false
	}
	root := unwrapYAMLDocument(docs[0])
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, false
	}
	budget := supplyYAMLBudget{nodes: maxScannerYAMLNodeVisits, bytes: 4 * MaxFileBytes}
	if !budget.accepts(root, 0) || yamlNodeHasDuplicateKeys(root) {
		return nil, false
	}
	var verNode, wfNode, depsNode *yaml.Node
	for _, pair := range agentMappingEntries(root) {
		switch pair[0].Value {
		case "version":
			verNode = pair[1]
		case "workflows":
			wfNode = pair[1]
		case "dependencies":
			depsNode = pair[1]
		default:
			return nil, false
		}
	}
	if verNode == nil || verNode.Kind != yaml.ScalarNode || verNode.ShortTag() != "!!str" || verNode.Value != actionsLockSchemaVersion ||
		wfNode == nil || wfNode.Kind != yaml.MappingNode || depsNode == nil || depsNode.Kind != yaml.MappingNode {
		return nil, false
	}

	idx := &actionsLockIndex{
		present:    true,
		valid:      true,
		workflows:  make(map[string]map[string]bool),
		pins:       make(map[string]string),
		conflicted: make(map[string]bool),
	}
	for _, pair := range agentMappingEntries(wfNode) {
		if pair[1] == nil || pair[1].Kind != yaml.SequenceNode {
			return nil, false
		}
		wfPath := path.Clean(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pair[0].Value)), "./"))
		refs := make(map[string]bool, len(pair[1].Content))
		for _, item := range pair[1].Content {
			item = resolveYAMLAlias(item)
			if item == nil || item.Kind != yaml.ScalarNode || item.ShortTag() != "!!str" || !scLockPin.MatchString(item.Value) {
				return nil, false
			}
			refs[item.Value] = true
		}
		idx.workflows[wfPath] = refs
	}

	seenCanon := make(map[string]bool)
	for _, pair := range agentMappingEntries(depsNode) {
		if pair[0] == nil || pair[0].Kind != yaml.ScalarNode || pair[0].ShortTag() != "!!str" {
			return nil, false
		}
		key, val := pair[0].Value, pair[1]
		if !scLockPin.MatchString(key) || strings.HasPrefix(key, "./") || strings.HasPrefix(key, "../") || strings.HasPrefix(key, "$/") ||
			val == nil || val.Kind != yaml.MappingNode {
			return nil, false
		}
		repo, ver, ok := strings.Cut(key, "@")
		if !ok {
			return nil, false
		}
		canon := strings.ToLower(repo) + "@" + ver
		if seenCanon[canon] {
			idx.conflicted[canon] = true
			delete(idx.pins, key)
			continue
		}
		seenCanon[canon] = true

		var (
			hasRef, hasCommit, ownerOK, repoOK bool
			refVal, commitVal                  string
		)
		for _, dp := range agentMappingEntries(val) {
			fk, fv := dp[0].Value, dp[1]
			switch fk {
			case "ref":
				if fv == nil || fv.Kind != yaml.ScalarNode || fv.ShortTag() != "!!str" || fv.Value == "" {
					return nil, false
				}
				hasRef, refVal = true, fv.Value
			case "commit":
				if fv == nil || fv.Kind != yaml.ScalarNode || fv.ShortTag() != "!!str" {
					return nil, false
				}
				hasCommit, commitVal = true, fv.Value
			case "owner_id":
				if fv == nil || fv.Kind != yaml.ScalarNode || fv.ShortTag() != "!!int" {
					return nil, false
				}
				if v, parseErr := strconv.ParseInt(fv.Value, 10, 64); parseErr != nil || v <= 0 {
					return nil, false
				}
				ownerOK = true
			case "repo_id":
				if fv == nil || fv.Kind != yaml.ScalarNode || fv.ShortTag() != "!!int" {
					return nil, false
				}
				if v, parseErr := strconv.ParseInt(fv.Value, 10, 64); parseErr != nil || v <= 0 {
					return nil, false
				}
				repoOK = true
			case "hostname":
				if fv == nil || fv.Kind != yaml.ScalarNode || fv.ShortTag() != "!!str" || !scLockHost.MatchString(fv.Value) {
					return nil, false
				}
			case "uses":
				if fv == nil || fv.Kind != yaml.SequenceNode {
					return nil, false
				}
				for _, u := range fv.Content {
					u = resolveYAMLAlias(u)
					if u == nil || u.Kind != yaml.ScalarNode || u.ShortTag() != "!!str" || !scLockPin.MatchString(u.Value) {
						return nil, false
					}
				}
			default:
				return nil, false
			}
		}
		if !hasRef || !hasCommit || !ownerOK || !repoOK {
			return nil, false
		}
		resolved, hasAlgo := strings.CutPrefix(commitVal, "sha1-")
		if !hasAlgo || !scCommit.MatchString(resolved) {
			return nil, false
		}
		if refVal != ver {
			continue
		}
		idx.pins[key] = resolved
	}
	return idx, true
}

type remoteExecLocation struct {
	line int
	key  string
}

type supplyChainScan struct {
	fp          *model.FilePosture
	exempts     *fileExemptionCache
	dockerLine  int
	seenExec    map[remoteExecLocation]bool
	actionsLock *actionsLockIndex
}

func (s supplyChainScan) emit(rule model.RuleID, line int, key, msg, remedy string) {
	s.emitSeverity(rule, model.SeverityError, line, key, msg, remedy)
}

func (s supplyChainScan) emitSeverity(rule model.RuleID, sev model.Severity, line int, key, msg, remedy string) {
	exempt, note := s.exempts.lookup(line)
	// Docker treats trailing comments on FROM and COPY as arguments.
	if !exempt && line > 1 && line == s.dockerLine && strings.HasPrefix(strings.TrimSpace(s.exempts.lines[line-2]), "#") {
		exempt, note = s.exempts.lookup(line - 1)
	}
	// Never include source lines, URLs or literal credentials in reports.
	s.fp.Findings = append(s.fp.Findings, model.Finding{
		RuleID: rule, File: s.fp.File, Line: line, Fingerprint: policy.Fingerprint(rule, s.fp.File, key),
		Severity: sev, Posture: model.PostureNonCompliant, IsTest: isTestPath(s.fp.File),
		Exempted: exempt, ExemptNote: note, Message: msg, Remediation: remedy,
	})
}

func isRegistryConfig(base string) bool {
	return base == ".npmrc" || base == ".pypirc" || base == "pypirc"
}

func isSupplyDockerfile(base string) bool {
	return strings.HasPrefix(base, "dockerfile") || strings.HasSuffix(base, ".dockerfile")
}

func scanSupplyChain(data []byte, lines []string, fp *model.FilePosture, lock *actionsLockIndex) {
	file := strings.ToLower(path.Clean(fp.File))
	base := path.Base(file)
	s := supplyChainScan{fp: fp, exempts: newFileExemptionCache(lines), seenExec: make(map[remoteExecLocation]bool), actionsLock: lock}
	switch {
	case IsActionsLockPath(file):
		if lock != nil && lock.present {
			if !lock.valid {
				fp.HasParseError = true
			}
			return
		}
		if _, ok := parseActionsLock(data); !ok {
			fp.HasParseError = true
		}
		return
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
	preCommit := base == ".pre-commit-config.yaml" || base == ".pre-commit-config.yml"
	if !ci && !preCommit && !bytes.Contains(data, []byte("image")) && !bytes.Contains(data, []byte("services")) && !bytes.Contains(data, []byte("kind:")) && !strings.Contains(base, "compose") {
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
		case preCommit:
			s.preCommit(root)
			continue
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

func (s supplyChainScan) preCommit(root *yaml.Node) {
	repos := resolveYAMLAlias(yamlMappingValue(root, "repos"))
	if repos == nil || repos.Kind != yaml.SequenceNode {
		return
	}
	for _, item := range repos.Content {
		entry := resolveYAMLAlias(item)
		if entry == nil || entry.Kind != yaml.MappingNode {
			continue
		}
		repoNode := yamlMappingValue(entry, "repo")
		repo := strings.TrimSpace(yamlScalarText(repoNode))
		if repo == "" || strings.EqualFold(repo, "local") || strings.EqualFold(repo, "meta") {
			continue
		}
		revNode := yamlMappingValue(entry, "rev")
		rev := strings.TrimSpace(yamlScalarText(revNode))
		if scCommit.MatchString(rev) {
			continue
		}
		line := entry.Line
		if revNode != nil && revNode.Line > 0 {
			line = revNode.Line
		} else if repoNode != nil && repoNode.Line > 0 {
			line = repoNode.Line
		}
		s.emit(policy.RuleSupplyChainUnpinnedAction, line, "pre-commit:"+repo+"@"+rev,
			"Pre-commit hook repository lacks an immutable commit pin.",
			"Pin the pre-commit rev: to a reviewed 40-character lowercase commit SHA.")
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
	wfHasWrite := len(s.fp.WorkflowPermissions[""].Writes) > 0
	for _, pair := range agentMappingEntries(yamlMappingValue(root, "jobs")) {
		id, job := pair[0].Value, pair[1]
		restricted := s.permissions(id, pair[0].Line, yamlMappingValue(job, "permissions"))
		s.imageNode(id+":container", yamlMappingValue(job, "container"))
		for _, svc := range agentMappingEntries(yamlMappingValue(job, "services")) {
			s.imageNode(id+":"+svc[0].Value, svc[1])
		}
		jobScope := s.fp.WorkflowPermissions[id]
		jobHasWrite := len(jobScope.Writes) > 0 || (!restricted && wfHasWrite)
		steps := yamlMappingValue(job, "steps")
		jobHasExternalStep := false
		if steps != nil {
			for _, rawStep := range steps.Content {
				r := strings.TrimSpace(yamlScalarText(yamlMappingValue(resolveYAMLAlias(rawStep), "uses")))
				if r == "" || strings.HasPrefix(r, "./") || strings.HasPrefix(r, "$/") {
					continue
				}
				if strings.HasPrefix(r, "docker://") {
					jobHasExternalStep = true
					break
				}
				repo, _, _ := strings.Cut(strings.ToLower(r), "@")
				owner, _, hasSlash := strings.Cut(repo, "/")
				if repo == "actions/upload-artifact" || (repo != "actions/checkout" && hasSlash && owner != "actions" && owner != "github") {
					jobHasExternalStep = true
					break
				}
			}
		}
		checkUse := func(step *yaml.Node, isReusableWorkflow bool) {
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
				pinned := !self && (scCommit.MatchString(rev) || (!isReusableWorkflow && s.actionsLock.isPinned(s.fp.File, ref)))
				s.action(key, ref, n.Line, pinned)
			}
			if !isReusableWorkflow && isCheckoutActionRef(ref) {
				with := yamlMappingValue(step, "with")
				pc := yamlMappingValue(with, "persist-credentials")
				disablesPersist := false
				if pc != nil {
					if b, ok := yamlPlainBoolScalar(pc); ok {
						disablesPersist = !b
					} else {
						disablesPersist = strings.EqualFold(strings.TrimSpace(yamlScalarText(pc)), "false")
					}
				}
				if !disablesPersist && (jobHasWrite || jobHasExternalStep || yamlScalarText(yamlMappingValue(with, "token")) != "") {
					s.emitSeverity(policy.RuleSupplyChainPersistedCredentials, model.SeverityWarning, n.Line, key+":persist-credentials",
						"actions/checkout persists workflow Git credentials without persist-credentials: false.",
						"Set with.persist-credentials: false on actions/checkout unless a later step must push commits.")
				}
			}
			if !explicit && !restricted && !jobScope.UnscopedAction {
				s.emit(policy.RuleSupplyChainExcessiveTokenScope, n.Line, id+":implicit", "External CI code runs with unspecified token permissions.", "Declare permissions at workflow or job scope, for example permissions: { contents: read }.")
				jobScope.UnscopedAction = true
				s.fp.WorkflowPermissions[id] = jobScope
			}
		}
		checkUse(job, true)
		if steps != nil {
			for _, rawStep := range steps.Content {
				step := resolveYAMLAlias(rawStep)
				checkUse(step, false)
				if hits := findUntrustedGHARunExprs(step, s.exempts.lines); len(hits) > 0 {
					key := id + ":" + yamlScalarText(yamlMappingValue(step, "id"))
					for _, hit := range hits {
						s.emit(policy.RuleSupplyChainTemplateInjection, hit.line, key+":tmpl:"+hit.expr,
							"Untrusted GitHub Actions expression ("+hit.expr+") is interpolated directly in a run script.",
							"Bind the expression in a step env: variable and reference the quoted environment variable in run:.")
					}
				}
			}
		}
	}
}

func isCheckoutActionRef(ref string) bool {
	repo, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(ref)), "@")
	return repo == "actions/checkout"
}

type untrustedGHAHit struct {
	line int
	expr string
}

type ghaExprTokKind uint8

const (
	ghaTokIdent ghaExprTokKind = iota
	ghaTokStr
	ghaTokNum
	ghaTokOp
	ghaTokPunct
	ghaTokOther
)

type ghaExprTok struct {
	kind ghaExprTokKind
	val  string
}

type ghaExprSpan struct {
	start int
	inner string
}

// extractGHAExpressions locates `${{ ... }}` spans without terminating on `}}`
// inside single-quoted GitHub Actions string literals (including `”` escapes).
func extractGHAExpressions(text string) []ghaExprSpan {
	var spans []ghaExprSpan
	for i := 0; i+3 <= len(text); {
		rel := strings.Index(text[i:], "${{")
		if rel < 0 {
			break
		}
		start := i + rel
		j := start + 3
		inSingle := false
		closed := false
		for j < len(text) {
			if inSingle {
				if text[j] == '\'' {
					if j+1 < len(text) && text[j+1] == '\'' {
						j += 2
						continue
					}
					inSingle = false
				}
				j++
				continue
			}
			if text[j] == '\'' {
				inSingle = true
				j++
				continue
			}
			if text[j] == '}' && j+1 < len(text) && text[j+1] == '}' {
				spans = append(spans, ghaExprSpan{start: start, inner: text[start+3 : j]})
				i = j + 2
				closed = true
				break
			}
			j++
		}
		if !closed {
			break
		}
	}
	return spans
}

func isUntrustedGHAContextPath(p string) bool {
	switch p {
	case "github.head_ref",
		"github.event.issue.title", "github.event.issue.body",
		"github.event.pull_request.title", "github.event.pull_request.body",
		"github.event.pull_request.head.ref", "github.event.pull_request.head.label",
		"github.event.comment.body",
		"github.event.review.body", "github.event.review_comment.body",
		"github.event.head_commit.message", "github.event.commits.*.message",
		"github.event.discussion.title", "github.event.discussion.body":
		return true
	default:
		return false
	}
}

func findUntrustedGHARunExprs(step *yaml.Node, srcLines []string) []untrustedGHAHit {
	var keyNode, n *yaml.Node
	for _, pair := range agentMappingEntries(step) {
		if pair[0] != nil && pair[0].Value == "run" {
			keyNode, n = pair[0], pair[1]
			break
		}
	}
	if n == nil || n.Kind != yaml.ScalarNode || !strings.Contains(n.Value, "${{") {
		return nil
	}
	text, startLine := n.Value, n.Line
	if n.Style&yaml.LiteralStyle != 0 {
		startLine++
	} else if n.Style&yaml.FoldedStyle != 0 {
		startLine++
		if n.Line >= 1 && n.Line < len(srcLines) {
			blockIndent := -1
			header := strings.TrimSuffix(srcLines[n.Line-1], "\r")
			if n.Column >= 1 && n.Column <= len(header) && header[n.Column-1] == '>' {
				for k := n.Column; k < len(header); k++ {
					ch := header[k]
					if ch >= '1' && ch <= '9' {
						parentIndent := 0
						if keyNode != nil && keyNode.Column >= 1 {
							parentIndent = keyNode.Column - 1
						}
						blockIndent = parentIndent + int(ch-'0')
					} else if ch != '-' && ch != '+' {
						break
					}
				}
			}
			end := n.Line
			for i := n.Line; i < len(srcLines); i++ {
				raw := strings.TrimSuffix(srcLines[i], "\r")
				trimmed := strings.TrimLeft(raw, " ")
				if trimmed == "" {
					end = i + 1
					continue
				}
				indent := len(raw) - len(trimmed)
				if blockIndent < 0 {
					if indent == 0 {
						break
					}
					blockIndent = indent
				} else if indent < blockIndent {
					break
				}
				end = i + 1
			}
			if blockIndent > 0 && end > n.Line {
				text = strings.ReplaceAll(strings.Join(srcLines[n.Line:end], "\n"), "\r", "")
			}
		}
	}
	var hits []untrustedGHAHit
	for _, span := range extractGHAExpressions(text) {
		toks, _ := tokenizeGHAExpr(span.inner)
		if norm := matchingGHAContextPathTokens(toks, isUntrustedGHAContextPath); norm != "" {
			hits = append(hits, untrustedGHAHit{
				line: startLine + strings.Count(text[:span.start], "\n"),
				expr: norm,
			})
		}
	}
	return hits
}

func tokenizeGHAExpr(expr string) ([]ghaExprTok, bool) {
	var toks []ghaExprTok
	allValid := true
	for i := 0; i < len(expr); {
		ch := expr[i]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			i++
			continue
		}
		if ch == '\'' {
			i++
			start := i
			hasEsc := false
			closed := false
			for i < len(expr) {
				if expr[i] == '\'' {
					if i+1 < len(expr) && expr[i+1] == '\'' {
						hasEsc = true
						i += 2
						continue
					}
					closed = true
					break
				}
				i++
			}
			if !closed {
				return toks, false
			}
			val := expr[start:i]
			if hasEsc {
				val = strings.ReplaceAll(val, "''", "'")
			}
			i++
			toks = append(toks, ghaExprTok{kind: ghaTokStr, val: val})
			continue
		}
		if i+1 < len(expr) && ((ch == '&' && expr[i+1] == '&') || (ch == '|' && expr[i+1] == '|') ||
			(expr[i+1] == '=' && strings.IndexByte("=!<>", ch) >= 0)) {
			toks = append(toks, ghaExprTok{kind: ghaTokOp, val: expr[i : i+2]})
			i += 2
			continue
		}
		if strings.IndexByte("!<>", ch) >= 0 {
			toks = append(toks, ghaExprTok{kind: ghaTokOp, val: expr[i : i+1]})
			i++
			continue
		}
		if strings.IndexByte(".[](),*", ch) >= 0 {
			toks = append(toks, ghaExprTok{kind: ghaTokPunct, val: expr[i : i+1]})
			i++
			continue
		}
		if (ch >= '0' && ch <= '9') || (ch == '-' && i+1 < len(expr) && expr[i+1] >= '0' && expr[i+1] <= '9') {
			start := i
			if ch == '-' {
				i++
			}
			if expr[i] == '0' && i+2 < len(expr) && (expr[i+1] == 'x' || expr[i+1] == 'X') && isASCIIHexDigit(expr[i+2]) {
				i += 2
				for i < len(expr) && isASCIIHexDigit(expr[i]) {
					i++
				}
			} else {
				for i < len(expr) && expr[i] >= '0' && expr[i] <= '9' {
					i++
				}
				if i+1 < len(expr) && expr[i] == '.' && expr[i+1] >= '0' && expr[i+1] <= '9' {
					i++
					for i < len(expr) && expr[i] >= '0' && expr[i] <= '9' {
						i++
					}
				}
				if i < len(expr) && (expr[i] == 'e' || expr[i] == 'E') {
					exp := i + 1
					if exp < len(expr) && (expr[exp] == '+' || expr[exp] == '-') {
						exp++
					}
					if exp < len(expr) && expr[exp] >= '0' && expr[exp] <= '9' {
						i = exp
						for i < len(expr) && expr[i] >= '0' && expr[i] <= '9' {
							i++
						}
					}
				}
			}
			toks = append(toks, ghaExprTok{kind: ghaTokNum, val: expr[start:i]})
			continue
		}
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' {
			start := i
			for i < len(expr) && ((expr[i] >= 'a' && expr[i] <= 'z') || (expr[i] >= 'A' && expr[i] <= 'Z') ||
				(expr[i] >= '0' && expr[i] <= '9') || expr[i] == '_' || expr[i] == '-') {
				i++
			}
			toks = append(toks, ghaExprTok{kind: ghaTokIdent, val: expr[start:i]})
			continue
		}
		allValid = false
		toks = append(toks, ghaExprTok{kind: ghaTokOther, val: expr[i : i+1]})
		i++
	}
	return toks, allValid
}

func readGHAContextPath(toks []ghaExprTok, start int) (string, int) {
	if start >= len(toks) || toks[start].kind != ghaTokIdent {
		return "", start
	}
	var sb strings.Builder
	sb.WriteString(strings.ToLower(toks[start].val))
	j := start + 1
	for j < len(toks) {
		if toks[j].kind == ghaTokPunct && toks[j].val == "." && j+1 < len(toks) && (toks[j+1].kind == ghaTokIdent || (toks[j+1].kind == ghaTokPunct && toks[j+1].val == "*")) {
			sb.WriteByte('.')
			sb.WriteString(strings.ToLower(toks[j+1].val))
			j += 2
			continue
		}
		if toks[j].kind == ghaTokPunct && toks[j].val == "[" && j+2 < len(toks) && toks[j+2].kind == ghaTokPunct && toks[j+2].val == "]" {
			switch toks[j+1].kind {
			case ghaTokStr:
				sb.WriteByte('.')
				sb.WriteString(strings.ToLower(toks[j+1].val))
			case ghaTokNum:
				sb.WriteString(".*")
			case ghaTokPunct:
				if toks[j+1].val != "*" {
					return sb.String(), j
				}
				sb.WriteString(".*")
			default:
				return sb.String(), j
			}
			j += 3
			continue
		}
		break
	}
	return sb.String(), j
}

func findGHATokDepth0(toks []ghaExprTok, opA, opB string) (int, bool) {
	depth := 0
	for i, t := range toks {
		if t.kind == ghaTokPunct {
			switch t.val {
			case "(", "[":
				depth++
			case ")", "]":
				depth--
				if depth < 0 {
					return -1, false
				}
			}
			continue
		}
		if depth == 0 && t.kind == ghaTokOp && (t.val == opA || (opB != "" && t.val == opB)) {
			return i, true
		}
	}
	return -1, depth == 0
}

func ghaTokGroupSpansAll(toks []ghaExprTok, openIdx int) bool {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		if toks[i].kind != ghaTokPunct {
			continue
		}
		switch toks[i].val {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i == len(toks)-1
			}
		}
	}
	return false
}

func matchingGHAContextPathTokens(toks []ghaExprTok, match func(string) bool) string {
	for len(toks) >= 2 && toks[0].kind == ghaTokPunct && toks[0].val == "(" && ghaTokGroupSpansAll(toks, 0) {
		toks = toks[1 : len(toks)-1]
	}
	if len(toks) == 0 {
		return ""
	}
	// Short-circuit logical operators return one of their operands in GitHub Actions,
	// so each side must be checked independently before checking unary `!` or comparisons.
	if idx, ok := findGHATokDepth0(toks, "||", "&&"); ok && idx >= 0 {
		if p := matchingGHAContextPathTokens(toks[:idx], match); p != "" {
			return p
		}
		return matchingGHAContextPathTokens(toks[idx+1:], match)
	}
	if toks[0].kind == ghaTokOp && toks[0].val == "!" {
		return ""
	}
	for _, pair := range [3][2]string{{"==", "!="}, {"<", "<="}, {">", ">="}} {
		if idx, ok := findGHATokDepth0(toks, pair[0], pair[1]); ok && idx >= 0 {
			return ""
		}
	}
	if len(toks) >= 3 && toks[0].kind == ghaTokIdent && toks[1].kind == ghaTokPunct && toks[1].val == "(" && ghaTokGroupSpansAll(toks, 1) {
		switch strings.ToLower(toks[0].val) {
		case "contains", "startswith", "endswith", "success", "always", "failure", "cancelled":
			return ""
		}
		args := toks[2 : len(toks)-1]
		depth, start := 0, 0
		for i := 0; i <= len(args); i++ {
			if i < len(args) && args[i].kind == ghaTokPunct {
				switch args[i].val {
				case "(", "[":
					depth++
				case ")", "]":
					depth--
				}
			}
			if i == len(args) || (depth == 0 && args[i].kind == ghaTokPunct && args[i].val == ",") {
				if p := matchingGHAContextPathTokens(args[start:i], match); p != "" {
					return p
				}
				start = i + 1
			}
		}
		return ""
	}
	for i := 0; i < len(toks); i++ {
		if toks[i].kind != ghaTokIdent {
			continue
		}
		norm, end := readGHAContextPath(toks, i)
		if match(norm) {
			return norm
		}
		i = end - 1
	}
	return ""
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
				if v.Kind == yaml.MappingNode {
					s.configValues(v)
				} else {
					s.script(v)
				}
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

func stripShellExecPrefixes(words []string) []string {
	for len(words) > 0 {
		w := words[0]
		if strings.IndexByte(w, '=') > 0 && w[0] != '-' {
			words = words[1:]
			continue
		}
		base := path.Base(w)
		if w == "command" || w == "exec" || w == "then" || w == "do" || w == "else" || w == "!" ||
			base == "nohup" || base == "time" {
			words = words[1:]
			continue
		}
		if base != "sudo" && base != "env" {
			return words
		}
		words = words[1:]
		for len(words) > 0 && (strings.HasPrefix(words[0], "-") || (base == "env" && strings.IndexByte(words[0], '=') > 0)) {
			if words[0] == "--" {
				words = words[1:]
				break
			}
			if (words[0] == "-u" || words[0] == "-g" || words[0] == "-C" || words[0] == "-S") && len(words) > 1 {
				words = words[2:]
				continue
			}
			words = words[1:]
		}
	}
	return words
}

func (s supplyChainScan) command(cmd string, line int) {
	if strings.HasPrefix(strings.TrimSpace(cmd), "#") {
		return
	}
	cleanCmd := stripShellInlineComment(cmd)
	if cleanCmd == "" {
		return
	}
	s.credentials(cleanCmd, line, false)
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
	for _, pipe := range scPipe.FindAllString(cleanCmd, -1) {
		emit(pipe, "A downloaded script is piped directly to a shell.")
	}
	for _, sub := range scShellSub.FindAllString(cleanCmd, -1) {
		emit(sub, "A shell executes a downloaded script directly.")
	}
	for _, install := range scInstall.FindAllStringSubmatch(cleanCmd, -1) {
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
			trimmedArg := strings.Trim(arg, `"'`)
			if url := scRemote.FindString(trimmedArg); url != "" && !scURLPin.MatchString(url) {
				emit(url, "Remote package install lacks a commit or hash pin.")
			}
		}
	}
	for _, seg := range splitShellSegments(cleanCmd) {
		words := stripShellExecPrefixes(tokenizeShellWords(strings.Trim(seg.text, "() \t")))
		if len(words) < 2 {
			continue
		}
		var runnerArgs []string
		isNpmInstall := false
		switch path.Base(words[0]) {
		case "npx", "pnpx", "bunx":
			runnerArgs = words[1:]
		case "pnpm":
			if words[1] == "dlx" {
				runnerArgs = words[2:]
			}
		case "bun":
			if words[1] == "x" {
				runnerArgs = words[2:]
			}
		case "npm":
			if words[1] == "install" || words[1] == "i" {
				isNpmInstall, runnerArgs = true, words[2:]
			}
		}
		var expectPkg, skipNext, endFlags bool
		for _, tok := range runnerArgs {
			if skipNext {
				skipNext = false
				continue
			}
			spec := ""
			switch {
			case expectPkg:
				expectPkg, spec = false, tok
			case !endFlags && strings.HasPrefix(tok, "-"):
				switch tok {
				case "--":
					endFlags = true
				case "-p", "--package":
					expectPkg = !isNpmInstall
				case "-c", "--call":
					if !isNpmInstall {
						spec = "\x00"
					}
				case "--registry", "--cache", "--userconfig", "--shell", "--prefix", "--proxy":
					skipNext = true
				default:
					if !isNpmInstall {
						if v, ok := strings.CutPrefix(tok, "--package="); ok {
							spec = v
						} else if v, ok := strings.CutPrefix(tok, "-p="); ok {
							spec = v
						}
					}
				}
			default:
				spec = tok
				if !isNpmInstall {
					endFlags = true
				}
			}
			if spec == "\x00" {
				break
			}
			if spec != "" && scGitHubRef.MatchString(spec) && !scGitHubPin.MatchString(spec) {
				emit(spec, "Unpinned remote GitHub package executed via package runner.")
			}
			if endFlags && spec != "" && tok == spec {
				break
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
