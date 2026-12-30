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
	reAgentSecretRefExpr = regexp.MustCompile(`\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}`)
	reAgentCISecretName  = regexp.MustCompile(`(?i)(?:ANTHROPIC|OPENAI|CLAUDE|CODEX|GEMINI|OPENROUTER|COPILOT)`)
	reGHAPRCheckoutRef   = regexp.MustCompile(`(?i)(?:github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)|refs/pull/)`)
	reGHAPRHeadRepo      = regexp.MustCompile(`(?i)github\.event\.pull_request\.head\.repo`)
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

func (e *agentSecEmitter) scanGitHubActionsWorkflow(root *yaml.Node) {
	untrustedTriggers := extractGHAUntrustedTriggers(root)
	topPerm := parseGHAPermissions(yamlMappingValue(root, "permissions"))
	e.scanSecretMapping("gha:env", yamlMappingValue(root, "env"))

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
		jobEnv := yamlMappingValue(jobNode, "env")
		e.scanSecretMapping("gha:job:"+jobName+":env", jobEnv)
		jobHasSecret := nodeContainsCustomSecretRef(jobEnv, 0)
		jobIf := yamlScalarText(yamlMappingValue(jobNode, "if"))

		var (
			jobHasAgentStep      bool
			jobAgentSecretOnly   bool
			jobAgentWithSecret   bool
			jobChecksOutPRHead   bool
			jobUsesUntrustedData bool
			agentLine            = jobPair[0].Line
			checkoutLine         = jobPair[0].Line
			untrustedDataLine    = jobPair[0].Line
		)
		if stepsNode := yamlMappingValue(jobNode, "steps"); stepsNode != nil && stepsNode.Kind == yaml.SequenceNode {
			for stepIdx, rawStep := range stepsNode.Content {
				step := resolveYAMLAlias(rawStep)
				if step == nil || step.Kind != yaml.MappingNode {
					continue
				}
				stepPrefix := "gha:job:" + jobName + ":step:" + strconv.Itoa(stepIdx)
				e.scanSecretMapping(stepPrefix+":env", yamlMappingValue(step, "env"))
				e.scanSecretMapping(stepPrefix+":with", yamlMappingValue(step, "with"))
				e.scanCIUnsafeFlagsInStep(jobName, stepIdx, step)
				stepSecret := nodeContainsCustomSecretRef(step, 0)
				if stepSecret {
					jobHasSecret = true
				}
				if isAgent, secretOnly, sLine := stepInvokesCodingAgent(step); isAgent {
					if !jobHasAgentStep {
						agentLine, jobAgentSecretOnly = sLine, secretOnly
					} else if !secretOnly {
						jobAgentSecretOnly = false
					}
					jobHasAgentStep = true
					jobAgentWithSecret = jobAgentWithSecret || jobHasSecret || stepSecret
				}
				if !jobChecksOutPRHead {
					if ok, cLine := stepChecksOutPRHead(step); ok {
						jobChecksOutPRHead, checkoutLine = true, cLine
					}
				}
				if !jobUsesUntrustedData {
					if hits := findUntrustedGHAExprs(yamlMappingValue(step, "run")); len(hits) > 0 {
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
			switch {
			case jobHasAgentStep && (hasWrite || jobAgentWithSecret || !effPerm.readOnlyOnly):
				kind := "runs a coding-agent step"
				if jobAgentSecretOnly {
					kind = "exposes AI API secrets"
				}
				e.emit(policy.RuleAgentSecCITrigger, "gha-agent-trigger:"+trig.name+":"+jobName, agentLine,
					"CI job \""+jobName+"\" "+kind+" on untrusted "+trig.name+" trigger with "+permDetail)
				emitted = true
			case jobChecksOutPRHead && (hasWrite || jobHasSecret || !effPerm.readOnlyOnly):
				e.emit(policy.RuleAgentSecCITrigger, "gha-pr-checkout:"+trig.name+":"+jobName, checkoutLine,
					"CI job \""+jobName+"\" checks out untrusted PR head on "+trig.name+" trigger with "+permDetail)
				emitted = true
			case jobUsesUntrustedData && (hasWrite || jobHasSecret):
				e.emit(policy.RuleAgentSecCITrigger, "gha-untrusted-data:"+trig.name+":"+jobName, untrustedDataLine,
					"CI job \""+jobName+"\" interpolates untrusted event data on "+trig.name+" trigger with "+permDetail)
				emitted = true
			case trig.name == "issue_comment" && hasWrite:
				line := effPerm.line
				if line < 1 {
					line = trig.line
				}
				e.emit(policy.RuleAgentSecCITrigger, "gha-trigger-write:"+trig.name+":"+jobName, line,
					"CI job \""+jobName+"\" runs on untrusted "+trig.name+" trigger with "+permDetail)
				emitted = true
			}
			if emitted {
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

func stepInvokesCodingAgent(step *yaml.Node) (isAgent, secretOnly bool, line int) {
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
	for _, field := range []string{"env", "with"} {
		for _, p := range agentMappingEntries(yamlMappingValue(step, field)) {
			if p[0] != nil && p[1] != nil && p[1].Kind == yaml.ScalarNode &&
				reAgentSecretRefExpr.MatchString(p[1].Value) &&
				(reAgentCISecretName.MatchString(p[0].Value) || reAgentCISecretName.MatchString(p[1].Value)) {
				return true, true, p[1].Line
			}
		}
	}
	return false, false, 0
}

func stepChecksOutPRHead(step *yaml.Node) (bool, int) {
	if uses := yamlMappingValue(step, "uses"); uses != nil && uses.Kind == yaml.ScalarNode && isCheckoutActionRef(uses.Value) {
		with := yamlMappingValue(step, "with")
		if refNode := yamlMappingValue(with, "ref"); refNode != nil && reGHAPRCheckoutRef.MatchString(yamlScalarText(refNode)) {
			return true, refNode.Line
		}
		if repoNode := yamlMappingValue(with, "repository"); repoNode != nil && reGHAPRHeadRepo.MatchString(yamlScalarText(repoNode)) {
			return true, repoNode.Line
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
		for _, m := range reAgentSecretRefExpr.FindAllStringSubmatch(n.Value, -1) {
			if !strings.EqualFold(m[1], "GITHUB_TOKEN") {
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

// --- 3-valued GitHub Actions job `if:` guard evaluator ---

type ciTriState uint8

const (
	ciTriFalse ciTriState = iota
	ciTriTrue
	ciTriMaybe
)

func jobIfGuardsUntrustedTrigger(ifExpr, trigger string) bool {
	s := strings.TrimSpace(ifExpr)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "${{") && strings.HasSuffix(s, "}}") {
		s = strings.TrimSpace(s[3 : len(s)-2])
	}
	p := ciIfParser{src: s, trigger: trigger}
	val, ok := p.parseExpr(false)
	p.skipSpace()
	return ok && p.pos == len(p.src) && val == ciTriFalse
}

type ciIfParser struct {
	src     string
	pos     int
	trigger string
}

func (p *ciIfParser) skipSpace() {
	for p.pos < len(p.src) && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t' || p.src[p.pos] == '\n' || p.src[p.pos] == '\r') {
		p.pos++
	}
}

func (p *ciIfParser) parseExpr(isAnd bool) (ciTriState, bool) {
	var left ciTriState
	var ok bool
	if isAnd {
		left, ok = p.parsePrimary()
	} else {
		left, ok = p.parseExpr(true)
	}
	if !ok {
		return ciTriMaybe, false
	}
	op := "||"
	if isAnd {
		op = "&&"
	}
	for {
		p.skipSpace()
		if !strings.HasPrefix(p.src[p.pos:], op) {
			return left, true
		}
		p.pos += 2
		var right ciTriState
		if isAnd {
			right, ok = p.parsePrimary()
		} else {
			right, ok = p.parseExpr(true)
		}
		if !ok {
			return ciTriMaybe, false
		}
		if isAnd {
			if left == ciTriFalse || right == ciTriFalse {
				left = ciTriFalse
			} else if left != ciTriTrue || right != ciTriTrue {
				left = ciTriMaybe
			}
		} else {
			if left == ciTriTrue || right == ciTriTrue {
				left = ciTriTrue
			} else if left != ciTriFalse || right != ciTriFalse {
				left = ciTriMaybe
			}
		}
	}
}

func (p *ciIfParser) parsePrimary() (ciTriState, bool) {
	p.skipSpace()
	if p.pos >= len(p.src) {
		return ciTriMaybe, false
	}
	if p.src[p.pos] == '!' {
		p.pos++
		v, ok := p.parsePrimary()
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
	if p.src[p.pos] == '(' {
		p.pos++
		v, ok := p.parseExpr(false)
		p.skipSpace()
		if !ok || p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return ciTriMaybe, false
		}
		p.pos++
		return v, true
	}
	start := p.pos
	depth, inSingle := 0, false
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if inSingle {
			if ch == '\'' {
				if p.pos+1 < len(p.src) && p.src[p.pos+1] == '\'' {
					p.pos += 2
					continue
				}
				inSingle = false
			}
			p.pos++
			continue
		}
		switch {
		case ch == '\'':
			inSingle = true
		case ch == '(':
			depth++
		case ch == ')':
			if depth == 0 {
				goto done
			}
			depth--
		case depth == 0 && (strings.HasPrefix(p.src[p.pos:], "&&") || strings.HasPrefix(p.src[p.pos:], "||")):
			goto done
		}
		p.pos++
	}
done:
	if inSingle || depth != 0 {
		return ciTriMaybe, false
	}
	atom := strings.TrimSpace(p.src[start:p.pos])
	if atom == "" {
		return ciTriMaybe, false
	}
	return evalCIAtomForUntrusted(atom, p.trigger), true
}

func findCITopLevelOp(s string, wantComma bool) int {
	depth, inSingle := 0, false
	for i := 0; i < len(s); i++ {
		if inSingle {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch s[i] {
		case '\'':
			inSingle = true
		case '(':
			depth++
		case ')':
			depth--
		default:
			if depth != 0 {
				continue
			}
			if wantComma {
				if s[i] == ',' {
					return i
				}
			} else if (s[i] == '=' || s[i] == '!') && i+1 < len(s) && s[i+1] == '=' {
				return i
			}
		}
	}
	return -1
}

var ciSameRepoPairs = [...][2]string{
	{"github.event.pull_request.head.repo.full_name", "github.repository"},
	{"github.event.pull_request.head.repo.id", "github.event.pull_request.base.repo.id"},
	{"github.event.pull_request.head.repo.fork", "false"},
}

func parseCISingleQuoted(s string) (string, bool) {
	t := strings.TrimSpace(s)
	if len(t) < 2 || t[0] != '\'' || t[len(t)-1] != '\'' {
		return "", false
	}
	inner := t[1 : len(t)-1]
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\'' {
			if i+1 < len(inner) && inner[i+1] == '\'' {
				i++
				continue
			}
			return "", false
		}
	}
	return strings.ReplaceAll(inner, "''", "'"), true
}

func isMaintainerAssoc(role string) bool {
	switch strings.ToUpper(strings.TrimSpace(role)) {
	case "OWNER", "MEMBER", "COLLABORATOR":
		return true
	default:
		return false
	}
}

func ciFieldKind(expr string) uint8 {
	switch strings.ToLower(strings.TrimSpace(expr)) {
	case "github.event.comment.author_association",
		"github.event.pull_request.author_association",
		"github.event.issue.author_association",
		"github.event.review.author_association",
		"github.event.discussion.author_association":
		return 1
	case "github.actor", "github.triggering_actor":
		return 2
	default:
		return 0
	}
}

func evalCIAtomForUntrusted(atom, trigger string) ciTriState {
	lower := strings.ToLower(strings.TrimSpace(atom))
	switch lower {
	case "false":
		return ciTriFalse
	case "true":
		return ciTriTrue
	case "github.event.pull_request.head.repo.fork":
		if trigger == "pull_request_target" {
			return ciTriTrue
		}
		return ciTriMaybe
	}
	if idx := findCITopLevelOp(atom, false); idx >= 0 {
		lhs, rhs, op := strings.TrimSpace(atom[:idx]), strings.TrimSpace(atom[idx+2:]), atom[idx:idx+2]
		ll, rl := strings.ToLower(lhs), strings.ToLower(rhs)
		if trigger == "pull_request_target" && op == "==" {
			for _, pair := range ciSameRepoPairs {
				if (ll == pair[0] && rl == pair[1]) || (rl == pair[0] && ll == pair[1]) {
					return ciTriFalse
				}
			}
		}
		field, lit, ok := ll, "", false
		if lit, ok = parseCISingleQuoted(rhs); !ok {
			field = rl
			lit, ok = parseCISingleQuoted(lhs)
		}
		if !ok {
			return ciTriMaybe
		}
		if field == "github.event_name" {
			same := strings.EqualFold(lit, trigger)
			if op == "==" {
				if same {
					return ciTriTrue
				}
				return ciTriFalse
			}
			if same {
				return ciTriFalse
			}
			return ciTriMaybe
		}
		if op == "==" {
			kind := ciFieldKind(field)
			if (kind == 1 && isMaintainerAssoc(lit)) || (kind == 2 && strings.TrimSpace(lit) != "" && lit != "*") {
				return ciTriFalse
			}
		}
		return ciTriMaybe
	}
	if strings.HasPrefix(lower, "contains(") && strings.HasSuffix(atom, ")") && ghaCallSpansAll(atom, len("contains")) {
		args := atom[len("contains(") : len(atom)-1]
		comma := findCITopLevelOp(args, true)
		if comma < 0 {
			return ciTriMaybe
		}
		hay, needle := strings.TrimSpace(args[:comma]), strings.TrimSpace(args[comma+1:])
		kind := ciFieldKind(needle)
		lh := strings.ToLower(hay)
		if kind == 0 || !strings.HasPrefix(lh, "fromjson(") || !strings.HasSuffix(hay, ")") || !ghaCallSpansAll(hay, len("fromjson")) {
			return ciTriMaybe
		}
		rawJSON, ok := parseCISingleQuoted(hay[len("fromjson(") : len(hay)-1])
		if !ok {
			return ciTriMaybe
		}
		rawJSON = strings.TrimSpace(rawJSON)
		if len(rawJSON) < 2 || rawJSON[0] != '[' || rawJSON[len(rawJSON)-1] != ']' {
			return ciTriMaybe
		}
		body := strings.TrimSpace(rawJSON[1 : len(rawJSON)-1])
		if body == "" {
			return ciTriMaybe
		}
		for _, part := range strings.Split(body, ",") {
			t := strings.TrimSpace(part)
			if len(t) < 2 || t[0] != '"' || t[len(t)-1] != '"' || strings.ContainsAny(t[1:len(t)-1], `"\\`) {
				return ciTriMaybe
			}
			item := t[1 : len(t)-1]
			if (kind == 1 && !isMaintainerAssoc(item)) || (kind == 2 && (strings.TrimSpace(item) == "" || item == "*")) {
				return ciTriMaybe
			}
		}
		return ciTriFalse
	}
	return ciTriMaybe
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
