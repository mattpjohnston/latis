package scanner

import (
	"fmt"
	"sort"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// --- Istio PeerAuthentication Pillar 4 ---

func istioSelectorSuffix(spec *yaml.Node) string {
	sel := yamlMappingValue(spec, "selector")
	if sel == nil {
		return ""
	}
	if sel.Kind != yaml.MappingNode {
		return "?selector-scoped"
	}
	if len(sel.Content) == 0 {
		return ""
	}
	ml := yamlMappingValue(sel, "matchLabels")
	if ml == nil {
		return "?selector-scoped"
	}
	if ml.Kind != yaml.MappingNode {
		return "?selector-scoped"
	}
	if len(ml.Content) == 0 {
		if len(sel.Content) > 2 {
			return "?selector-scoped"
		}
		return ""
	}
	pairs := make([]string, 0, len(ml.Content)/2)
	for i := 0; i+1 < len(ml.Content); i += 2 {
		kNode := resolveYAMLAlias(ml.Content[i])
		vNode := resolveYAMLAlias(ml.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			continue
		}
		kStr := strings.TrimSpace(kNode.Value)
		vStr := ""
		if vNode != nil && vNode.Kind == yaml.ScalarNode {
			vStr = strings.TrimSpace(vNode.Value)
		}
		pairs = append(pairs, kStr+"="+vStr)
	}
	if len(pairs) == 0 {
		return "?selector-scoped"
	}
	sort.Strings(pairs)
	return "?" + strings.Join(pairs, "&")
}

type istioPeerAuthEffectiveDoc struct {
	ns            string
	resName       string
	root          *yaml.Node
	allowPositive bool
}

func scanIstioPeerAuthAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	// Apply last-doc-wins semantics per (namespace, name) across multi-document YAML streams
	// (matching `kubectl apply`) so later UNSET/PERMISSIVE/DISABLE overrides revoke earlier STRICT credit.
	byKey := make(map[string]istioPeerAuthEffectiveDoc)
	var order []string
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !strings.Contains(strings.ToLower(apiVal), "istio.io/") || !strings.EqualFold(kindVal, "PeerAuthentication") {
			continue
		}
		ns := k8sMetadataNamespace(root)
		resName := k8sMetadataName(root, "peerauthentication")
		key := strings.ToLower(strings.TrimSpace(ns)) + "/" + strings.ToLower(strings.TrimSpace(resName))
		if _, exists := byKey[key]; !exists {
			order = append(order, key)
		}
		byKey[key] = istioPeerAuthEffectiveDoc{
			ns:            ns,
			resName:       resName,
			root:          root,
			allowPositive: !yamlNodeHasDuplicateKeys(root),
		}
	}

	for _, key := range order {
		entry := byKey[key]
		spec := yamlMappingValue(entry.root, "spec")
		if spec == nil || spec.Kind != yaml.MappingNode {
			continue
		}
		selectorSuffix := istioSelectorSuffix(spec)

		if mtls := yamlMappingValue(spec, "mtls"); mtls != nil && mtls.Kind == yaml.MappingNode {
			if modeNode := yamlMappingValue(mtls, "mode"); modeNode != nil {
				if mode, ok := yamlPlainStringScalar(modeNode); ok {
					evalIstioHardeningMTLSMode(relPath, entry.ns, entry.resName, "", selectorSuffix, modeNode.Line, mtls.Line, mode, exempts, fp, isTest, entry.allowPositive)
				}
			}
		}
		if portMap := yamlMappingValue(spec, "portLevelMtls"); portMap != nil && portMap.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(portMap.Content); i += 2 {
				portKey := resolveYAMLAlias(portMap.Content[i])
				portVal := resolveYAMLAlias(portMap.Content[i+1])
				portLabel := ""
				if portKey != nil {
					portLabel = strings.TrimSpace(portKey.Value)
				}
				if modeNode := yamlMappingValue(portVal, "mode"); modeNode != nil {
					if mode, ok := yamlPlainStringScalar(modeNode); ok {
						evalIstioHardeningMTLSMode(relPath, entry.ns, entry.resName, portLabel, selectorSuffix, modeNode.Line, portVal.Line, mode, exempts, fp, isTest, entry.allowPositive)
					}
				}
			}
		}
	}
}

func evalIstioHardeningMTLSMode(relPath, ns, resName, portLabel, selectorSuffix string, lineNo, parentLine int, mode string, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	upper := strings.ToUpper(strings.TrimSpace(mode))
	qualified := ns + "/" + resName
	target := qualified
	if portLabel != "" {
		target = qualified + ":" + portLabel
	}
	switch upper {
	case "STRICT":
		if allowPositive {
			fp.Hardening.AddAuthControl("istio-strict:" + target + selectorSuffix)
		}
	case "PERMISSIVE", "DISABLE":
		fp.Hardening.HasWeakAccessControl = true
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("istio-mtls:%s:%s", target, upper)),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        maxLine(lineNo, 1),
			Message:     fmt.Sprintf("Istio PeerAuthentication %q sets mTLS mode to %s (allows unauthenticated plaintext traffic)", target, upper),
			Remediation: "Set `spec.mtls.mode: STRICT` (and remove `PERMISSIVE` / `DISABLE` port-level overrides) to enforce mutual TLS.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// --- Nginx Pillar 4: mTLS & Sensitive Location Auth ---

type nginxAuthState struct {
	authBasicOn       bool
	authRequestOn     bool
	sslVerifyClientOn bool
	sslOn             bool
	denyAllRestricted bool
	satisfyAny        bool
	hasPublicAllow    bool
}

func (s nginxAuthState) applyScope(list crossplane.Directives, pol policy.Policy) nginxAuthState {
	out := s
	hasAccessRule := false
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		dir := strings.ToLower(d.Directive)
		arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
		switch dir {
		case "auth_basic":
			if arg0 == "off" {
				out.authBasicOn = false
			} else if arg0 != "" {
				out.authBasicOn = true
			}
		case "auth_request":
			if arg0 == "off" {
				out.authRequestOn = false
			} else if arg0 != "" {
				out.authRequestOn = true
			}
		case "ssl_verify_client":
			switch arg0 {
			case "on":
				out.sslVerifyClientOn = true
			case "off", "optional", "optional_no_ca":
				out.sslVerifyClientOn = false
			}
		case "ssl":
			switch arg0 {
			case "on":
				out.sslOn = true
			case "off":
				out.sslOn = false
			}
		case "satisfy":
			switch arg0 {
			case "any":
				out.satisfyAny = true
			case "all":
				out.satisfyAny = false
			}
		case "allow", "deny":
			hasAccessRule = true
		}
	}
	if hasAccessRule {
		// In Nginx, allow/deny directives in a child block replace inherited allow/deny rules.
		sawPublicAllow := false
		sawDenyAll := false
		var allowedCIDRs []string
		restricted := false
		for _, d := range list {
			if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
				continue
			}
			arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
			switch strings.ToLower(d.Directive) {
			case "allow":
				if sawDenyAll {
					continue
				}
				if arg0 == "all" || policy.IsPublicCIDR(arg0) || pol.IsOverlyBroadCIDR(arg0) {
					sawPublicAllow = true
				} else if arg0 != "" {
					allowedCIDRs = append(allowedCIDRs, arg0)
				}
			case "deny":
				if arg0 == "all" {
					if !sawPublicAllow && !policy.CIDRListCoversInternet(allowedCIDRs) {
						restricted = true
					}
					sawDenyAll = true
				}
			}
		}
		out.denyAllRestricted = restricted
		// In Nginx ngx_http_access_module, any allow/deny rule list without a terminating
		// `deny all;` implicitly allows all unmatched client IPs (0.0.0.0/0).
		out.hasPublicAllow = !sawDenyAll || sawPublicAllow || policy.CIDRListCoversInternet(allowedCIDRs)
	}
	return out
}

func (s nginxAuthState) effectiveAuthBasic() bool {
	return s.authBasicOn && (!s.satisfyAny || !s.hasPublicAllow)
}

func (s nginxAuthState) effectiveAuthRequest() bool {
	return s.authRequestOn && (!s.satisfyAny || !s.hasPublicAllow)
}

func (s nginxAuthState) effectiveSSLVerifyClient(hasSSL bool) bool {
	return s.sslVerifyClientOn && hasSSL
}

func (s nginxAuthState) isProtected(hasSSL bool) bool {
	return s.effectiveAuthBasic() || s.effectiveAuthRequest() || s.effectiveSSLVerifyClient(hasSSL) || s.denyAllRestricted
}

func nginxServerHasStrictSSL(block crossplane.Directives, inheritedSSLOn bool) bool {
	sslOn := inheritedSSLOn
	sslListenCount := 0
	plainListenCount := 0
	for _, d := range block {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "ssl":
			switch strings.ToLower(strings.TrimSpace(d.Args[0])) {
			case "on":
				sslOn = true
			case "off":
				sslOn = false
			}
		case "listen":
			hasSSLParam := false
			for _, arg := range d.Args[1:] {
				if strings.EqualFold(strings.TrimSpace(arg), "ssl") {
					hasSSLParam = true
					break
				}
			}
			if hasSSLParam {
				sslListenCount++
			} else {
				plainListenCount++
			}
		}
	}
	if sslOn {
		return true
	}
	return sslListenCount > 0 && plainListenCount == 0
}

func nginxBlockHasServer(list crossplane.Directives) bool {
	for _, d := range list {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "server":
			return true
		case "http":
			if nginxBlockHasServer(d.Block) {
				return true
			}
		}
	}
	return false
}

func nginxBlockHasChildLocDisabling(list crossplane.Directives, parentState nginxAuthState, pol policy.Policy, kind string) bool {
	for _, d := range list {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		name := strings.ToLower(d.Directive)
		childState := parentState.applyScope(d.Block, pol)
		if name == "location" || name == "limit_except" {
			switch kind {
			case "auth_request":
				if !childState.effectiveAuthRequest() {
					return true
				}
			case "auth_basic":
				if !childState.effectiveAuthBasic() {
					return true
				}
			}
		}
		if nginxBlockHasChildLocDisabling(d.Block, childState, pol, kind) {
			return true
		}
	}
	return false
}

func nginxBlockHasLimitExceptUnprotected(list crossplane.Directives, locState nginxAuthState, pol policy.Policy, srvHasSSL bool) bool {
	for _, d := range list {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		name := strings.ToLower(d.Directive)
		if name == "location" {
			continue
		}
		if name == "limit_except" {
			leState := locState.applyScope(d.Block, pol)
			if !leState.isProtected(srvHasSSL) {
				return true
			}
			continue
		}
		if nginxBlockHasLimitExceptUnprotected(d.Block, locState.applyScope(d.Block, pol), pol, srvHasSSL) {
			return true
		}
	}
	return false
}

func nextNginxAccessServerKey(block crossplane.Directives, seen map[string]int) string {
	var serverNames []string
	var listenAddr string
	for _, d := range block {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "server_name":
			if len(serverNames) == 0 {
				for _, a := range d.Args {
					if s := strings.ToLower(strings.TrimSpace(a)); s != "" {
						serverNames = append(serverNames, s)
					}
				}
			}
		case "listen":
			if listenAddr == "" {
				listenAddr = strings.ToLower(strings.TrimSpace(d.Args[0]))
			}
		}
	}
	var base string
	switch {
	case len(serverNames) > 0 && listenAddr != "":
		base = strings.Join(serverNames, ",") + "@" + listenAddr
	case len(serverNames) > 0:
		base = strings.Join(serverNames, ",")
	case listenAddr != "":
		base = "listen@" + listenAddr
	default:
		base = "server"
	}
	seen[base]++
	if base == "server" || seen[base] > 1 {
		return fmt.Sprintf("%s#%d", base, seen[base])
	}
	return base
}

func scanNginxAccessHardening(relPath string, rootDirs crossplane.Directives, parseOK bool, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	seenServers := make(map[string]int)
	seenWeakVerify := make(map[string]int)
	seenSensitiveLoc := make(map[string]int)

	var walk func(list crossplane.Directives, inherited nginxAuthState, serverScope, locScope string, inServer, isServerBody, srvHasSSL bool, seenLocs map[string]int)
	walk = func(list crossplane.Directives, inherited nginxAuthState, serverScope, locScope string, inServer, isServerBody, srvHasSSL bool, seenLocs map[string]int) {
		scopeState := inherited.applyScope(list, pol)
		controlScope := serverScope
		if locScope != "" {
			controlScope = serverScope + ":" + locScope
		}

		for _, d := range list {
			if d == nil || d.IsComment() || d.IsBlock() {
				continue
			}
			if strings.EqualFold(d.Directive, "ssl_verify_client") && len(d.Args) > 0 {
				val := strings.ToLower(strings.TrimSpace(d.Args[0]))
				if val == "off" || val == "optional_no_ca" {
					fp.Hardening.HasWeakAccessControl = true
					exempt, exemptNote := exempts.lookup(d.Line)
					verifyKey := controlScope + ":" + val
					seenWeakVerify[verifyKey]++
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("nginx-ssl-verify-client:%s:%s:%d", controlScope, val, seenWeakVerify[verifyKey])),
						RuleID:      policy.RuleHardeningAccess,
						File:        relPath,
						Line:        maxLine(d.Line, 1),
						Message:     fmt.Sprintf("Nginx sets `ssl_verify_client %s` (client certificate authentication disabled or unverified)", val),
						Remediation: "Set `ssl_verify_client on;` with a trusted `ssl_client_certificate` CA bundle for mTLS endpoints.",
						Severity:    model.SeverityError,
						Posture:     model.PostureQuantumVulnerable,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
			}
		}

		if parseOK {
			switch {
			case isServerBody && locScope == "":
				if scopeState.effectiveSSLVerifyClient(srvHasSSL) {
					fp.Hardening.AddAuthControl("nginx-verify-client:" + serverScope)
				}
				if scopeState.effectiveAuthRequest() && !nginxBlockHasChildLocDisabling(list, scopeState, pol, "auth_request") {
					fp.Hardening.AddAuthControl("nginx-auth-request:" + serverScope)
				}
				if scopeState.effectiveAuthBasic() && !nginxBlockHasChildLocDisabling(list, scopeState, pol, "auth_basic") {
					fp.Hardening.AddAuthControl("nginx-auth-basic:" + serverScope)
				}
			case locScope != "":
				if scopeState.effectiveAuthRequest() && !nginxBlockHasChildLocDisabling(list, scopeState, pol, "auth_request") {
					fp.Hardening.AddAuthControl("nginx-auth-request:" + controlScope)
				}
				if scopeState.effectiveAuthBasic() && !nginxBlockHasChildLocDisabling(list, scopeState, pol, "auth_basic") {
					fp.Hardening.AddAuthControl("nginx-auth-basic:" + controlScope)
				}
			case !inServer && !nginxBlockHasServer(list):
				if scopeState.effectiveSSLVerifyClient(scopeState.sslOn) {
					fp.Hardening.AddAuthControl("nginx-verify-client:" + controlScope)
				}
				if scopeState.effectiveAuthRequest() && !nginxBlockHasChildLocDisabling(list, scopeState, pol, "auth_request") {
					fp.Hardening.AddAuthControl("nginx-auth-request:" + controlScope)
				}
				if scopeState.effectiveAuthBasic() && !nginxBlockHasChildLocDisabling(list, scopeState, pol, "auth_basic") {
					fp.Hardening.AddAuthControl("nginx-auth-basic:" + controlScope)
				}
			}
		}

		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			switch strings.ToLower(d.Directive) {
			case "http":
				walk(d.Block, scopeState, "http", "", false, false, false, nil)
			case "server":
				srvKey := nextNginxAccessServerKey(d.Block, seenServers)
				hasSSL := nginxServerHasStrictSSL(d.Block, scopeState.sslOn)
				walk(d.Block, scopeState, srvKey, "", true, true, hasSSL, make(map[string]int))
			case "location":
				locPath := extractNginxLocationPath(d.Args)
				locKey := locPath
				if seenLocs != nil {
					seenLocs[locPath]++
					if seenLocs[locPath] > 1 {
						locKey = fmt.Sprintf("%s#%d", locPath, seenLocs[locPath])
					}
				}
				locState := scopeState.applyScope(d.Block, pol)
				if pol.IsSensitiveEndpointPath(locPath) {
					if locState.isProtected(srvHasSSL) && !nginxBlockHasLimitExceptUnprotected(d.Block, locState, pol, srvHasSSL) {
						if parseOK {
							fp.Hardening.AddAuthControl(fmt.Sprintf("nginx-sensitive-loc:%s:%s", serverScope, locKey))
						}
					} else {
						fp.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := exempts.lookup(d.Line)
						locFPKey := serverScope + ":" + locPath
						seenSensitiveLoc[locFPKey]++
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("nginx-sensitive-loc:%s:%s:%d", serverScope, locPath, seenSensitiveLoc[locFPKey])),
							RuleID:      policy.RuleHardeningAccess,
							File:        relPath,
							Line:        maxLine(d.Line, 1),
							Message:     fmt.Sprintf("Nginx sensitive location %q lacks identity authentication (`auth_request`, `auth_basic`, `ssl_verify_client on`, or `deny all`)", locPath),
							Remediation: "Protect sensitive locations with `auth_request`, `auth_basic` (without `auth_basic off;`), `ssl_verify_client on;`, or `allow <trusted-cidr>; deny all;`.",
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					}
				}
				walk(d.Block, scopeState, serverScope, locKey, inServer, false, srvHasSSL, seenLocs)
			case "limit_except":
				// limit_except only applies to non-listed HTTP methods; weakening inside it is
				// already checked by nginxBlockHasChildLocDisabling / nginxBlockHasLimitExceptUnprotected,
				// and it must never grant location-wide auth credit.
			default:
				walk(d.Block, scopeState, serverScope, locScope, inServer, false, srvHasSSL, seenLocs)
			}
		}
	}
	walk(rootDirs, nginxAuthState{}, "global", "", false, false, false, nil)
}

func extractNginxLocationPath(args []string) string {
	switch len(args) {
	case 0:
		return ""
	case 1:
		return args[0]
	default:
		// First arg may be modifier: =, ~, ~*, ^~
		switch args[0] {
		case "=", "~", "~*", "^~":
			return args[1]
		default:
			return args[0]
		}
	}
}

// --- Kubernetes Ingress Pillar 4: Sensitive Paths Auth Annotations ---

func k8sIngressAnnotationMap(anns *yaml.Node) map[string]string {
	out := make(map[string]string)
	if anns == nil || anns.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(anns.Content); i += 2 {
		k := resolveYAMLAlias(anns.Content[i])
		v := resolveYAMLAlias(anns.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		if val, ok := yamlPlainStringScalar(v); ok {
			out[strings.ToLower(strings.TrimSpace(k.Value))] = strings.TrimSpace(val)
		}
	}
	return out
}

func isActiveAuthAnnotationVal(val string) bool {
	v := strings.TrimSpace(val)
	return v != "" && !strings.EqualFold(v, "none") && !strings.EqualFold(v, "off")
}

func k8sIngressStrictAuthControls(root, anns *yaml.Node, ingNS, name string, traefikMWs []k8sTraefikMiddlewareSpec, ingressClasses map[string]string) []string {
	annMap := k8sIngressAnnotationMap(anns)
	if len(annMap) == 0 {
		return nil
	}
	qualified := ingNS + "/" + name
	var controls []string
	ctrl := k8sIngressController(yamlMappingValue(root, "metadata"), yamlMappingValue(root, "spec"), ingressClasses)
	switch ctrl {
	case "nginx":
		// 1. NGINX Ingress external auth-url (auth-signin alone does NOT enforce authentication).
		// 2. NGINX Ingress basic/digest auth requires BOTH auth-type AND auth-secret.
		if isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-url"]) ||
			(isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-type"]) &&
				isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-secret"])) {
			controls = append(controls, "k8s-ingress-auth:"+qualified)
		}
		// 3. NGINX Ingress client-certificate mTLS requires auth-tls-secret AND auth-tls-verify-client: "on".
		if isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-tls-secret"]) &&
			strings.EqualFold(annMap["nginx.ingress.kubernetes.io/auth-tls-verify-client"], "on") {
			controls = append(controls, "k8s-ingress-mtls:"+qualified)
		}
	case "alb":
		// 4. AWS ALB Ingress auth-type (cognito / oidc) when using the ALB controller.
		albAuth := strings.ToLower(annMap["alb.ingress.kubernetes.io/auth-type"])
		if albAuth == "cognito" || albAuth == "oidc" {
			controls = append(controls, "k8s-ingress-auth:"+qualified)
		}
	case "traefik":
		// 5. Traefik Ingress middleware explicitly resolved to a forwardAuth/basicAuth/digestAuth Middleware CRD.
		if mwAnn := annMap["traefik.ingress.kubernetes.io/router.middlewares"]; mwAnn != "" {
			if resolveK8sTraefikMiddlewareAnnotation(mwAnn, ingNS, traefikMWs, func(mw k8sTraefikMiddlewareSpec) bool {
				return mw.hasAuth
			}) {
				controls = append(controls, "k8s-ingress-auth:"+qualified)
			}
		}
	}
	return controls
}

func scanK8sIngressAccessHardening(relPath string, docs []*yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	traefikMWs := collectK8sTraefikMiddlewares(docs)
	ingressClasses := collectK8sIngressClasses(docs)

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		kindNode := yamlMappingValue(root, "kind")
		kindVal, ok := yamlPlainStringScalar(kindNode)
		if !ok || !strings.EqualFold(kindVal, "Ingress") {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		meta := yamlMappingValue(root, "metadata")
		anns := yamlMappingValue(meta, "annotations")
		name := k8sMetadataName(root, "ingress")
		ingNS := k8sMetadataNamespace(root)
		qualified := ingNS + "/" + name

		authControls := k8sIngressStrictAuthControls(root, anns, ingNS, name, traefikMWs, ingressClasses)
		hasAuthAnn := len(authControls) > 0

		if hasAuthAnn && allowPositive {
			for _, key := range authControls {
				fp.Hardening.AddAuthControl(key)
			}
		}

		spec := yamlMappingValue(root, "spec")
		rules := yamlMappingValue(spec, "rules")
		if rules == nil || rules.Kind != yaml.SequenceNode {
			continue
		}
		for _, ruleElem := range rules.Content {
			ruleMap := resolveYAMLAlias(ruleElem)
			httpNode := yamlMappingValue(ruleMap, "http")
			pathsNode := yamlMappingValue(httpNode, "paths")
			if pathsNode == nil || pathsNode.Kind != yaml.SequenceNode {
				continue
			}
			for _, pElem := range pathsNode.Content {
				pMap := resolveYAMLAlias(pElem)
				pNode := yamlMappingValue(pMap, "path")
				pVal, okP := yamlPlainStringScalar(pNode)
				if !okP || !pol.IsSensitiveEndpointPath(pVal) {
					continue
				}
				if hasAuthAnn {
					continue
				}
				fp.Hardening.HasWeakAccessControl = true
				lineNo := maxLine(pNode.Line, kindNode.Line)
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, kindNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("k8s-ingress-auth:%s:%s", qualified, pVal)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Kubernetes Ingress %q exposes sensitive path %q without controller-enforced authentication annotations", qualified, pVal),
					Remediation: "Configure controller-enforced authentication annotations (`nginx.ingress.kubernetes.io/auth-url`, `auth-type` + `auth-secret`, `auth-tls-secret` + `auth-tls-verify-client: \"on\"`, `alb.ingress.kubernetes.io/auth-type: oidc|cognito`, or a Traefik `forwardAuth`/`basicAuth` `Middleware` CRD).",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
}
