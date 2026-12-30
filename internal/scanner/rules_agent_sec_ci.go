package scanner

import (
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reAgentCLICommand    = regexp.MustCompile(`(?i)(?:^|[\s;&|()])(?:claude|codex|copilot|opencode|agy|gemini|aider)(?:[\s]|$)`)
	reAgentCISecretName  = regexp.MustCompile(`(?i)(?:ANTHROPIC|OPENAI|CLAUDE|CODEX|GEMINI|OPENROUTER|COPILOT)`)
	reGHAPRShellCheckout = regexp.MustCompile(`(?i)(?:\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*(?:refs/pull/|pull/[^\s]+/head))`)
)

type workflowPermSummary struct {
	writeAll     bool
	writeScopes  []string
	readOnlyOnly bool
	line         int
}

type untrustedTriggerInfo struct {
	name string
	line int
}

func parseGHAPermissions(n *yaml.Node) workflowPermSummary {
	if n == nil {
		return workflowPermSummary{}
	}
	s := workflowPermSummary{line: n.Line}
	switch n.Kind {
	case yaml.ScalarNode:
		switch strings.ToLower(strings.TrimSpace(n.Value)) {
		case "write-all":
			s.writeAll = true
			s.writeScopes = []string{"write-all"}
		case "read-all":
			s.readOnlyOnly = true
		}
	case yaml.MappingNode:
		allSafe := true
		for _, pair := range agentMappingEntries(n) {
			if pair[0] == nil || pair[1] == nil || pair[1].Kind != yaml.ScalarNode {
				continue
			}
			access := strings.ToLower(strings.TrimSpace(pair[1].Value))
			if access == "write" {
				s.writeScopes = append(s.writeScopes, pair[0].Value+":write")
				allSafe = false
			} else if access != "read" && access != "none" {
				allSafe = false
			}
		}
		s.readOnlyOnly = allSafe && len(s.writeScopes) == 0
	default:
	}
	return s
}

func extractGHAUntrustedTriggers(root *yaml.Node) []untrustedTriggerInfo {
	onNode := yamlMappingValue(root, "on")
	if onNode == nil {
		return nil
	}
	var out []untrustedTriggerInfo
	seen := map[string]bool{}
	add := func(raw string, line int) {
		lv := strings.ToLower(strings.TrimSpace(raw))
		if (lv == "pull_request_target" || lv == "issue_comment") && !seen[lv] {
			seen[lv] = true
			out = append(out, untrustedTriggerInfo{name: lv, line: line})
		}
	}
	for _, item := range yamlScalarList(onNode) {
		add(item.Value, item.Line)
	}
	for _, pair := range agentMappingEntries(onNode) {
		if pair[0] != nil {
			add(pair[0].Value, pair[0].Line)
		}
	}
	return out
}

func mergeCIEnvMap(parent map[string]*yaml.Node, envNode *yaml.Node) map[string]*yaml.Node {
	entries := agentMappingEntries(envNode)
	if len(entries) == 0 {
		return parent
	}
	out := make(map[string]*yaml.Node, len(parent)+len(entries))
	for k, v := range parent {
		out[k] = v
	}
	for _, p := range entries {
		if p[0] != nil && p[1] != nil {
			out[p[0].Value] = p[1]
		}
	}
	return out
}

func extractGHASecretRefs(text string) []string {
	if !strings.Contains(text, "${{") {
		return nil
	}
	var refs []string
	for _, span := range extractGHAExpressions(text) {
		toks, _ := tokenizeGHAExpr(span.inner)
		for i := 0; i < len(toks); i++ {
			if toks[i].kind != ghaTokIdent || !strings.EqualFold(toks[i].val, "secrets") {
				continue
			}
			p, end := readGHAContextPath(toks, i)
			if name, ok := strings.CutPrefix(p, "secrets."); ok && name != "" {
				refs = append(refs, name)
			} else if p == "secrets" {
				refs = append(refs, "*")
			}
			i = end - 1
		}
	}
	return refs
}

func secretBindingIsAI(key string, refs []string) bool {
	if len(refs) == 0 {
		return false
	}
	if reAgentCISecretName.MatchString(key) {
		return true
	}
	for _, r := range refs {
		if reAgentCISecretName.MatchString(r) {
			return true
		}
	}
	return false
}

func inspectCIEnvSecrets(env map[string]*yaml.Node) (hasCustom, hasAI bool, aiLine int) {
	for k, v := range env {
		if nodeContainsCustomSecretRef(v, 0) {
			hasCustom = true
		}
		if v != nil && v.Kind == yaml.ScalarNode && secretBindingIsAI(k, extractGHASecretRefs(v.Value)) {
			hasAI = true
			if aiLine == 0 || (v.Line > 0 && v.Line < aiLine) {
				aiLine = v.Line
			}
		}
	}
	return hasCustom, hasAI, aiLine
}

func (e *agentSecEmitter) scanGitHubActionsWorkflow(root *yaml.Node) {
	untrustedTriggers := extractGHAUntrustedTriggers(root)
	topPerm := parseGHAPermissions(yamlMappingValue(root, "permissions"))
	wfEnvNode := yamlMappingValue(root, "env")
	e.scanSecretMapping("gha:env", wfEnvNode)
	wfEnv := mergeCIEnvMap(nil, wfEnvNode)

	jobsNode := yamlMappingValue(root, "jobs")
	if jobsNode == nil || jobsNode.Kind != yaml.MappingNode {
		for _, trig := range untrustedTriggers {
			if trig.name == "issue_comment" && (topPerm.writeAll || len(topPerm.writeScopes) > 0) {
				e.emit(policy.RuleAgentSecCITrigger, "gha-trigger-write:"+trig.name, trig.line,
					"GitHub Actions workflow triggers on untrusted "+trig.name+" with write permissions ("+strings.Join(topPerm.writeScopes, ", ")+")")
				break
			}
		}
		return
	}

	for _, jobPair := range agentMappingEntries(jobsNode) {
		if jobPair[0] == nil || jobPair[1] == nil || jobPair[1].Kind != yaml.MappingNode {
			continue
		}
		jobName, jobNode := jobPair[0].Value, jobPair[1]
		effPerm := topPerm
		if jobPermNode := yamlMappingValue(jobNode, "permissions"); jobPermNode != nil {
			effPerm = parseGHAPermissions(jobPermNode)
		}
		jobEnvNode := yamlMappingValue(jobNode, "env")
		e.scanSecretMapping("gha:job:"+jobName+":env", jobEnvNode)
		jobEffEnv := mergeCIEnvMap(wfEnv, jobEnvNode)
		jobIf := yamlScalarText(yamlMappingValue(jobNode, "if"))

		var (
			jobHasSecret         bool
			jobHasAgentStep      bool
			jobAgentSecretOnly   bool
			jobAgentWithSecret   bool
			jobChecksOutPRHead   bool
			jobUsesUntrustedData bool
			agentLine            = jobPair[0].Line
			checkoutLine         = jobPair[0].Line
			untrustedDataLine    = jobPair[0].Line
		)
		stepsNode := yamlMappingValue(jobNode, "steps")
		if stepsNode == nil || stepsNode.Kind != yaml.SequenceNode || len(stepsNode.Content) == 0 {
			jobHasSecret, _, _ = inspectCIEnvSecrets(jobEffEnv)
		} else {
			for stepIdx, rawStep := range stepsNode.Content {
				step := resolveYAMLAlias(rawStep)
				if step == nil || step.Kind != yaml.MappingNode {
					continue
				}
				stepPrefix := "gha:job:" + jobName + ":step:" + strconv.Itoa(stepIdx)
				stepEnvNode := yamlMappingValue(step, "env")
				e.scanSecretMapping(stepPrefix+":env", stepEnvNode)
				e.scanSecretMapping(stepPrefix+":with", yamlMappingValue(step, "with"))
				e.scanCIUnsafeFlagsInStep(jobName, stepIdx, step)
				stepEffEnv := mergeCIEnvMap(jobEffEnv, stepEnvNode)
				envSecret, envAI, envAILine := inspectCIEnvSecrets(stepEffEnv)
				stepSecret := envSecret ||
					nodeContainsCustomSecretRef(yamlMappingValue(step, "with"), 0) ||
					nodeContainsCustomSecretRef(yamlMappingValue(step, "run"), 0)
				if stepSecret {
					jobHasSecret = true
				}
				if isAgent, secretOnly, sLine := stepInvokesCodingAgent(step, envAI, envAILine); isAgent {
					if !jobHasAgentStep {
						agentLine, jobAgentSecretOnly = sLine, secretOnly
					} else if !secretOnly {
						jobAgentSecretOnly = false
					}
					jobHasAgentStep = true
					jobAgentWithSecret = jobAgentWithSecret || stepSecret
				}
				if !jobChecksOutPRHead {
					if ok, cLine := stepChecksOutPRHead(step); ok {
						jobChecksOutPRHead, checkoutLine = true, cLine
					}
				}
				if !jobUsesUntrustedData {
					if hits := findUntrustedGHARunExprs(step, e.exempts.lines); len(hits) > 0 {
						jobUsesUntrustedData, untrustedDataLine = true, hits[0].line
					}
				}
			}
		}

		hasWrite := effPerm.writeAll || len(effPerm.writeScopes) > 0
		emitted := false
		for _, trig := range untrustedTriggers {
			if jobIfGuardsUntrustedTrigger(jobIf, trig.name) {
				continue
			}
			permDetail := "unrestricted token permissions"
			if hasWrite {
				permDetail = "write permissions (" + strings.Join(effPerm.writeScopes, ", ") + ")"
			} else if jobHasSecret || jobAgentWithSecret {
				permDetail = "exposed secrets"
			}
			var fpKind, action string
			line := trig.line
			switch {
			case jobHasAgentStep && (hasWrite || jobAgentWithSecret || !effPerm.readOnlyOnly):
				fpKind, line, action = "gha-agent-trigger:", agentLine, "runs a coding-agent step on untrusted "
				if jobAgentSecretOnly {
					action = "exposes AI API secrets on untrusted "
				}
			case jobChecksOutPRHead && (hasWrite || jobHasSecret || !effPerm.readOnlyOnly):
				fpKind, line, action = "gha-pr-checkout:", checkoutLine, "checks out untrusted PR head on "
			case jobUsesUntrustedData && (hasWrite || jobHasSecret):
				fpKind, line, action = "gha-untrusted-data:", untrustedDataLine, "interpolates untrusted event data on "
			case trig.name == "issue_comment" && hasWrite:
				fpKind, action = "gha-trigger-write:", "runs on untrusted "
				if effPerm.line > 0 {
					line = effPerm.line
				}
			}
			if fpKind != "" {
				e.emit(policy.RuleAgentSecCITrigger, fpKind+trig.name+":"+jobName, line,
					"CI job \""+jobName+"\" "+action+trig.name+" trigger with "+permDetail)
				emitted = true
				break
			}
		}
		if !emitted && jobHasAgentStep && effPerm.writeAll {
			line := effPerm.line
			if line < 1 {
				line = agentLine
			}
			e.emit(policy.RuleAgentSecCITrigger, "gha-agent-write-all:"+jobName, line,
				"CI job \""+jobName+"\" runs a coding-agent step with permissions: write-all")
		}
	}
}

func (e *agentSecEmitter) scanCIUnsafeFlagsInStep(jobName string, stepIdx int, step *yaml.Node) {
	stepNum := strconv.Itoa(stepIdx)
	if runNode := yamlMappingValue(step, "run"); runNode != nil && runNode.Kind == yaml.ScalarNode {
		e.checkMultilineCommandUnsafeFlags("ci:"+jobName+":step:"+stepNum, runNode.Value, runNode.Line)
	}
	for _, p := range agentMappingEntries(yamlMappingValue(step, "with")) {
		if p[1] != nil && p[1].Kind == yaml.ScalarNode {
			if reason, unsafe := matchUnsafeCommandLine(p[1].Value); unsafe {
				e.emit(policy.RuleAgentSecUnsafeSandbox, "ci-with-sandbox:"+jobName+":"+stepNum+":"+strings.ToLower(p[0].Value)+":"+reason, p[1].Line,
					"CI job \""+jobName+"\" step "+strconv.Itoa(stepIdx+1)+" passes unsafe sandbox/approval bypass ("+reason+") via with."+p[0].Value)
			}
		}
	}
}

func (e *agentSecEmitter) checkMultilineCommandUnsafeFlags(scope, cmd string, startLine int) {
	for idx, rawLine := range strings.Split(cmd, "\n") {
		if reason, unsafe := matchUnsafeCommandLine(rawLine); unsafe {
			line := startLine + idx
			if idx == 0 && strings.Contains(cmd, "\n") {
				line = startLine + 1
			}
			e.emit(policy.RuleAgentSecUnsafeSandbox, "ci-run-sandbox:"+scope+":"+reason, line,
				"CI workflow step ("+scope+") invokes coding agent with unsafe bypass flag ("+reason+")")
		}
	}
}

func stepInvokesCodingAgent(step *yaml.Node, envAI bool, envAILine int) (isAgent, secretOnly bool, line int) {
	if uses := yamlMappingValue(step, "uses"); uses != nil && uses.Kind == yaml.ScalarNode {
		lu := strings.ToLower(strings.TrimSpace(uses.Value))
		for _, marker := range []string{"claude-code-action", "claude-code", "codex-action", "copilot-swe-agent", "run-gemini-cli", "gemini-cli", "opencode", "aider"} {
			if strings.Contains(lu, marker) {
				return true, false, uses.Line
			}
		}
	}
	if runNode := yamlMappingValue(step, "run"); runNode != nil && runNode.Kind == yaml.ScalarNode && reAgentCLICommand.MatchString(runNode.Value) {
		return true, false, runNode.Line
	}
	if envAI {
		return true, true, envAILine
	}
	for _, p := range agentMappingEntries(yamlMappingValue(step, "with")) {
		if p[0] != nil && p[1] != nil && p[1].Kind == yaml.ScalarNode &&
			secretBindingIsAI(p[0].Value, extractGHASecretRefs(p[1].Value)) {
			return true, true, p[1].Line
		}
	}
	return false, false, 0
}

func ghaExprsMatchPath(text string, match func(string) bool) bool {
	if !strings.Contains(text, "${{") {
		return false
	}
	for _, span := range extractGHAExpressions(text) {
		toks, _ := tokenizeGHAExpr(span.inner)
		if matchingGHAContextPathTokens(toks, match) != "" {
			return true
		}
	}
	return false
}

func stepChecksOutPRHead(step *yaml.Node) (bool, int) {
	if uses := yamlMappingValue(step, "uses"); uses != nil && uses.Kind == yaml.ScalarNode && isCheckoutActionRef(uses.Value) {
		with := yamlMappingValue(step, "with")
		if refNode := yamlMappingValue(with, "ref"); refNode != nil {
			refText := yamlScalarText(refNode)
			if strings.Contains(strings.ToLower(refText), "refs/pull/") || ghaExprsMatchPath(refText, func(p string) bool {
				return p == "github.event.pull_request.head.sha" || p == "github.event.pull_request.head.ref" || p == "github.head_ref"
			}) {
				return true, refNode.Line
			}
		}
		if repoNode := yamlMappingValue(with, "repository"); repoNode != nil {
			if ghaExprsMatchPath(yamlScalarText(repoNode), func(p string) bool {
				return p == "github.event.pull_request.head.repo" || strings.HasPrefix(p, "github.event.pull_request.head.repo.")
			}) {
				return true, repoNode.Line
			}
		}
	}
	if runNode := yamlMappingValue(step, "run"); runNode != nil && runNode.Kind == yaml.ScalarNode && reGHAPRShellCheckout.MatchString(runNode.Value) {
		return true, runNode.Line
	}
	return false, 0
}

func nodeContainsCustomSecretRef(n *yaml.Node, depth int) bool {
	if n == nil || depth > maxAgentSecYAMLDepth {
		return false
	}
	switch n.Kind {
	case yaml.ScalarNode:
		for _, name := range extractGHASecretRefs(n.Value) {
			if name != "github_token" {
				return true
			}
		}
	case yaml.MappingNode:
		for _, p := range agentMappingEntries(n) {
			if nodeContainsCustomSecretRef(p[1], depth+1) {
				return true
			}
		}
	case yaml.SequenceNode:
		for _, item := range n.Content {
			if nodeContainsCustomSecretRef(item, depth+1) {
				return true
			}
		}
	default:
	}
	return false
}

// --- 3-valued GitHub Actions job `if:` guard evaluator (reusing tokenizeGHAExpr) ---

type ciTriState uint8

const (
	ciTriFalse ciTriState = iota
	ciTriTrue
	ciTriMaybe
)

var ciSameRepoPairs = [...][2]string{
	{"github.event.pull_request.head.repo.full_name", "github.repository"},
	{"github.event.pull_request.head.repo.id", "github.event.pull_request.base.repo.id"},
	{"github.event.pull_request.head.repo.fork", "false"},
}

func jobIfGuardsUntrustedTrigger(ifExpr, trigger string) bool {
	s := strings.TrimSpace(ifExpr)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "${{") && strings.HasSuffix(s, "}}") {
		s = strings.TrimSpace(s[3 : len(s)-2])
	}
	toks, ok := tokenizeGHAExpr(s)
	if !ok || len(toks) == 0 {
		return false
	}
	val, valid := evalCITokens(toks, trigger)
	return valid && val == ciTriFalse
}

func evalCITokens(toks []ghaExprTok, trigger string) (ciTriState, bool) {
	for len(toks) >= 2 && toks[0].kind == ghaTokPunct && toks[0].val == "(" && ghaTokGroupSpansAll(toks, 0) {
		toks = toks[1 : len(toks)-1]
	}
	if len(toks) == 0 {
		return ciTriMaybe, false
	}
	for _, wantOp := range []string{"||", "&&"} {
		idx, balanced := findGHATokDepth0(toks, wantOp, "")
		if !balanced {
			return ciTriMaybe, false
		}
		if idx >= 0 {
			l, lok := evalCITokens(toks[:idx], trigger)
			r, rok := evalCITokens(toks[idx+1:], trigger)
			if !lok || !rok {
				return ciTriMaybe, false
			}
			if wantOp == "&&" {
				if l == ciTriFalse || r == ciTriFalse {
					return ciTriFalse, true
				}
				if l == ciTriTrue && r == ciTriTrue {
					return ciTriTrue, true
				}
				return ciTriMaybe, true
			}
			if l == ciTriTrue || r == ciTriTrue {
				return ciTriTrue, true
			}
			if l == ciTriFalse && r == ciTriFalse {
				return ciTriFalse, true
			}
			return ciTriMaybe, true
		}
	}
	if toks[0].kind == ghaTokOp && toks[0].val == "!" {
		v, ok := evalCITokens(toks[1:], trigger)
		if !ok {
			return ciTriMaybe, false
		}
		if v == ciTriTrue {
			return ciTriFalse, true
		}
		if v == ciTriFalse {
			return ciTriTrue, true
		}
		return ciTriMaybe, true
	}
	return evalCIAtomTokens(toks, trigger), true
}

func isMaintainerAssoc(role string) bool {
	switch strings.ToUpper(strings.TrimSpace(role)) {
	case "OWNER", "MEMBER", "COLLABORATOR":
		return true
	default:
		return false
	}
}

func isEventAuthorAssociationField(expr, trigger string) bool {
	return (expr == "github.event.comment.author_association" && trigger == "issue_comment") ||
		(expr == "github.event.pull_request.author_association" && trigger == "pull_request_target")
}

func evalCIAtomTokens(toks []ghaExprTok, trigger string) ciTriState {
	if path, end := readGHAContextPath(toks, 0); end == len(toks) {
		if path == "false" {
			return ciTriFalse
		}
		if path == "true" || (trigger == "pull_request_target" && path == "github.event.pull_request.head.repo.fork") {
			return ciTriTrue
		}
		return ciTriMaybe
	}
	if idx, ok := findGHATokDepth0(toks, "==", "!="); ok && idx >= 0 {
		lhs, rhs, op := toks[:idx], toks[idx+1:], toks[idx].val
		lPath, lEnd := readGHAContextPath(lhs, 0)
		rPath, rEnd := readGHAContextPath(rhs, 0)
		if op == "==" && lEnd == len(lhs) && rEnd == len(rhs) {
			if trigger == "pull_request_target" {
				for _, p := range ciSameRepoPairs {
					if (lPath == p[0] && rPath == p[1]) || (rPath == p[0] && lPath == p[1]) {
						return ciTriFalse
					}
				}
			}
			// On issue_comment, github.actor is the comment author; github.triggering_actor is the rerun initiator
			// and arbitrary named actors are not trusted without an explicit trust policy.
			if trigger == "issue_comment" &&
				((lPath == "github.actor" && rPath == "github.repository_owner") ||
					(rPath == "github.actor" && lPath == "github.repository_owner")) {
				return ciTriFalse
			}
		}
		field, lit := "", ""
		switch {
		case lEnd == len(lhs) && len(rhs) == 1 && rhs[0].kind == ghaTokStr:
			field, lit = lPath, rhs[0].val
		case rEnd == len(rhs) && len(lhs) == 1 && lhs[0].kind == ghaTokStr:
			field, lit = rPath, lhs[0].val
		default:
			return ciTriMaybe
		}
		if field == "github.event_name" {
			same := strings.EqualFold(lit, trigger)
			if op == "!=" {
				if same {
					return ciTriFalse
				}
				return ciTriMaybe
			}
			if same {
				return ciTriTrue
			}
			return ciTriFalse
		}
		if op == "==" && isEventAuthorAssociationField(field, trigger) && isMaintainerAssoc(lit) {
			return ciTriFalse
		}
		return ciTriMaybe
	}
	// Match contains(fromJSON('["OWNER", ...]'), <event-specific author_association>).
	if len(toks) < 9 || !strings.EqualFold(toks[0].val, "contains") || toks[1].val != "(" || !ghaTokGroupSpansAll(toks, 1) ||
		!strings.EqualFold(toks[2].val, "fromjson") || toks[3].val != "(" || toks[4].kind != ghaTokStr || toks[5].val != ")" || toks[6].val != "," {
		return ciTriMaybe
	}
	field, end := readGHAContextPath(toks, 7)
	rawJSON := strings.TrimSpace(toks[4].val)
	if end != len(toks)-1 || !isEventAuthorAssociationField(field, trigger) || len(rawJSON) < 4 || rawJSON[0] != '[' || rawJSON[len(rawJSON)-1] != ']' {
		return ciTriMaybe
	}
	for _, part := range strings.Split(rawJSON[1:len(rawJSON)-1], ",") {
		p := strings.TrimSpace(part)
		if len(p) < 2 || p[0] != '"' || p[len(p)-1] != '"' || strings.ContainsAny(p[1:len(p)-1], `"\\`) || !isMaintainerAssoc(p[1:len(p)-1]) {
			return ciTriMaybe
		}
	}
	return ciTriFalse
}

func (e *agentSecEmitter) scanGitLabCIWorkflow(root *yaml.Node) {
	e.scanSecretMapping("gitlab:variables", yamlMappingValue(root, "variables"))
	for _, pair := range agentMappingEntries(root) {
		if pair[0] == nil || pair[1] == nil || pair[1].Kind != yaml.MappingNode {
			continue
		}
		jobName, jobNode := pair[0].Value, pair[1]
		if strings.HasPrefix(jobName, ".") || strings.EqualFold(jobName, "variables") || strings.EqualFold(jobName, "workflow") || strings.EqualFold(jobName, "default") {
			continue
		}
		e.scanSecretMapping("gitlab:job:"+jobName+":variables", yamlMappingValue(jobNode, "variables"))
		hasAgent, agentLine := false, pair[0].Line
		for _, scriptKey := range []string{"before_script", "script", "after_script"} {
			for _, cmdNode := range yamlScalarList(yamlMappingValue(jobNode, scriptKey)) {
				e.checkMultilineCommandUnsafeFlags("gitlab:"+jobName+":"+scriptKey, cmdNode.Value, cmdNode.Line)
				if reAgentCLICommand.MatchString(cmdNode.Value) {
					hasAgent, agentLine = true, cmdNode.Line
				}
			}
		}
		if gitlabJobHasMRTrigger(jobNode) && hasAgent {
			e.emit(policy.RuleAgentSecCITrigger, "gitlab-mr-agent:"+jobName, agentLine,
				"GitLab CI job \""+jobName+"\" runs a coding agent on merge request pipeline events")
		}
	}
}

func gitlabJobHasMRTrigger(jobNode *yaml.Node) bool {
	for _, s := range yamlScalarList(yamlMappingValue(jobNode, "only")) {
		if lv := strings.ToLower(strings.TrimSpace(s.Value)); lv == "merge_requests" || lv == "external_pull_requests" {
			return true
		}
	}
	if rules := yamlMappingValue(jobNode, "rules"); rules != nil && rules.Kind == yaml.SequenceNode {
		for _, r := range rules.Content {
			if cond := yamlMappingValue(r, "if"); cond != nil && cond.Kind == yaml.ScalarNode {
				lc := strings.ToLower(cond.Value)
				if strings.Contains(lc, "merge_request_event") || strings.Contains(lc, "ci_merge_request") {
					return true
				}
			}
		}
	}
	return false
}
