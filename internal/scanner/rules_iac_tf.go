package scanner

import (
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"
	tshcl "github.com/odvcencio/gotreesitter/grammars/hcl"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func parseHCLTree(data []byte) (*gotreesitter.Tree, *gotreesitter.Language) {
	lang := tshcl.Language()
	parser := gotreesitter.NewParser(lang)
	tree, err := parser.Parse(data)
	if err != nil || tree == nil || tree.RootNode() == nil {
		return nil, lang
	}
	return tree, lang
}

func hclTreeHasDuplicateAttrs(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	found := false
	walkTS(root, func(n *gotreesitter.Node) bool {
		if found {
			return false
		}
		if n.Type(lang) != "body" {
			return true
		}
		seen := make(map[string]bool)
		for i := 0; i < n.ChildCount(); i++ {
			ch := n.Child(i)
			if ch.Type(lang) != "attribute" {
				continue
			}
			for j := 0; j < ch.ChildCount(); j++ {
				id := ch.Child(j)
				if id.Type(lang) == "identifier" {
					name := strings.TrimSpace(id.Text(src))
					if seen[name] {
						found = true
						return false
					}
					seen[name] = true
					break
				}
			}
		}
		return true
	})
	return found
}

func scanTerraformAWS(relPath string, data []byte, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	tree, lang := parseHCLTree(data)
	if tree == nil {
		return
	}
	root := tree.RootNode()
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, data)
	exempts := newFileExemptionCache(origLines)

	blocks := hclTopLevelBlocks(root, lang)
	for _, blk := range blocks {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, data)
		if blkType == "" || blkBody == nil {
			continue
		}
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyAttrStaticZero(blkBody, lang, data, "count")

		switch {
		case blkType == "resource" && len(labels) >= 2 && (labels[0] == "aws_lb_listener" || labels[0] == "aws_alb_listener"):
			resName := labels[1]
			protoAttrs := hclBodyAttrs(blkBody, lang, data, "protocol")
			isHTTPSTLS := false
			for _, pa := range protoAttrs {
				if proto, ok := hclExprStaticString(pa.expr, lang, data); ok &&
					(strings.EqualFold(proto, "HTTPS") || strings.EqualFold(proto, "TLS")) {
					isHTTPSTLS = true
					break
				}
			}
			if !isHTTPSTLS {
				continue
			}
			polAttrs := hclBodyAttrs(blkBody, lang, data, "ssl_policy")
			emittedPol := false
			for _, pa := range polAttrs {
				polName, ok := hclExprStaticString(pa.expr, lang, data)
				if !ok || strings.TrimSpace(polName) == "" {
					continue
				}
				emittedPol = true
				if strings.Contains(polName, "-PQ-") {
					if blockAllowPositive {
						fp.TLS.HasHybridKEX = true
						if assets != nil {
							*assets = append(*assets, model.Asset{
								BomRef:           fmt.Sprintf("proto:%s:%d:alb-%s", relPath, startLine, resName),
								Name:             "AWS ALB " + polName,
								AssetType:        "protocol",
								File:             relPath,
								Line:             startLine,
								Posture:          model.PosturePQCReady,
								NISTQuantumLevel: 3,
								Protocol:         &model.ProtocolDetails{Type: "tls", Version: polName},
							})
						}
					}
				} else {
					exempt, exemptNote := exempts.lookup(pa.lineNo)
					if !exempt {
						exempt, exemptNote = exempts.lookup(startLine)
					}
					fp.TLS.HasClassicalOnlyKEX = true
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-policy:"+resName+":"+polName),
						RuleID:      policy.RuleIaCWeak, File: relPath, Line: startLine,
						Message:     fmt.Sprintf("AWS ALB listener %q uses classical-only ssl_policy %q", resName, polName),
						Remediation: "Set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"` (or `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` for TLS 1.3 only).",
						Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if !emittedPol {
				exempt, exemptNote := exempts.lookup(startLine)
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-default-policy:"+resName),
					RuleID:      policy.RuleIaCWeak, File: relPath, Line: startLine,
					Message:     fmt.Sprintf("AWS ALB HTTPS/TLS listener %q omits ssl_policy (silently defaults to legacy ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)", resName),
					Remediation: "Explicitly set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"`.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
			}

		case (blkType == "resource" && len(labels) >= 2 && (labels[0] == "aws_kms_key" || labels[0] == "aws_kms_replica_key")) ||
			(blkType == "module" && len(labels) >= 1):
			for _, attr := range hclBodyAttrs(blkBody, lang, data, "customer_master_key_spec") {
				if spec, ok := hclExprStaticString(attr.expr, lang, data); ok && strings.TrimSpace(spec) != "" {
					emitTFKMSSpec(relPath, attr.lineNo, spec, origLines, pol, fp, assets, isTest, blockAllowPositive)
				}
			}

		case blkType == "resource" && len(labels) >= 2:
			scanTerraformCloudResource(relPath, labels[0], labels[1], startLine, blkBody, lang, data, exempts, pol, fp, assets, isTest, blockAllowPositive)
		}
	}
}

type hclAttrMatch struct {
	expr   *gotreesitter.Node
	lineNo int
}

func hclTopLevelBlocks(root *gotreesitter.Node, lang *gotreesitter.Language) []*gotreesitter.Node {
	var blocks []*gotreesitter.Node
	for i := 0; i < root.ChildCount(); i++ {
		ch := root.Child(i)
		switch ch.Type(lang) {
		case "body":
			for j := 0; j < ch.ChildCount(); j++ {
				b := ch.Child(j)
				if b.Type(lang) == "block" {
					blocks = append(blocks, b)
				}
			}
		case "block":
			blocks = append(blocks, ch)
		}
	}
	return blocks
}

func hclBlockHeader(blk *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, []string, *gotreesitter.Node) {
	var blkType string
	var labels []string
	var blkBody *gotreesitter.Node
	inHeader := true

	for i := 0; i < blk.ChildCount(); i++ {
		ch := blk.Child(i)
		kind := ch.Type(lang)
		switch kind {
		case "block_start":
			inHeader = false
		case "body":
			blkBody = ch
		case "identifier":
			if !inHeader {
				continue
			}
			val := strings.TrimSpace(ch.Text(src))
			if blkType == "" {
				blkType = val
			} else {
				labels = append(labels, val)
			}
		case "string_lit":
			if !inHeader {
				continue
			}
			val, ok := hclExtractStringLit(ch, lang, src)
			if !ok {
				return "", nil, nil
			}
			labels = append(labels, val)
		}
	}
	return blkType, labels, blkBody
}

func hclSubBlocks(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, blockType string) []*gotreesitter.Node {
	if body == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for i := 0; i < body.ChildCount(); i++ {
		ch := body.Child(i)
		if ch.Type(lang) != "block" {
			continue
		}
		bt, _, _ := hclBlockHeader(ch, lang, src)
		if bt == blockType {
			out = append(out, ch)
		}
	}
	return out
}

func hclBodyAttrs(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, wantName string) []hclAttrMatch {
	if body == nil {
		return nil
	}
	var out []hclAttrMatch
	for i := 0; i < body.ChildCount(); i++ {
		ch := body.Child(i)
		if ch.Type(lang) != "attribute" {
			continue
		}
		var attrName string
		var exprNode *gotreesitter.Node
		for j := 0; j < ch.ChildCount(); j++ {
			part := ch.Child(j)
			switch part.Type(lang) {
			case "identifier":
				if attrName == "" {
					attrName = strings.TrimSpace(part.Text(src))
				}
			case "expression":
				exprNode = part
			}
		}
		if attrName == wantName && exprNode != nil {
			out = append(out, hclAttrMatch{
				expr:   exprNode,
				lineNo: int(ch.StartPoint().Row) + 1,
			})
		}
	}
	return out
}

func hclBodyAttrStaticZero(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) bool {
	for _, attr := range hclBodyAttrs(body, lang, src, name) {
		if v, ok := hclEvalStaticNumber(attr.expr, lang, src); ok && v == 0 {
			return true
		}
	}
	return false
}

func hclUnwrapExpr(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for n != nil && n.Type(lang) == "expression" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	return n
}

func hclExprStaticString(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return "", false
	}
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "string_lit" {
			return hclExtractStringLit(n.NamedChild(0), lang, src)
		}
	case "string_lit":
		return hclExtractStringLit(n, lang, src)
	case "template_expr":
		if n.NamedChildCount() == 1 {
			ch := n.NamedChild(0)
			switch ch.Type(lang) {
			case "quoted_template":
				return hclExtractStringLit(ch, lang, src)
			case "heredoc_template":
				return hclExtractHeredoc(ch, lang, src)
			}
		}
	}
	return "", false
}

func hclExtractStringLit(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil || n.HasError() {
		return "", false
	}
	var raw strings.Builder
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(lang) {
		case "quoted_template_start", "quoted_template_end":
		case "template_literal":
			raw.WriteString(ch.Text(src))
		case "template_interpolation", "template_directive":
			return "", false
		default:
			if ch.IsError() || ch.HasError() {
				return "", false
			}
		}
	}
	return hclUnescapeQuoted(raw.String())
}

func hclExtractHeredoc(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil || n.HasError() {
		return "", false
	}
	var raw strings.Builder
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(lang) {
		case "heredoc_start", "heredoc_identifier":
		case "template_literal":
			raw.WriteString(ch.Text(src))
		case "template_interpolation", "template_directive":
			return "", false
		default:
			if ch.IsError() || ch.HasError() {
				return "", false
			}
		}
	}
	s := strings.ReplaceAll(raw.String(), "$${", "${")
	s = strings.ReplaceAll(s, "%%{", "%{")
	return s, true
}

func hclUnescapeQuoted(s string) (string, bool) {
	if !strings.ContainsAny(s, `\$%`) {
		return s, true
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			if i+1 >= len(s) {
				return "", false
			}
			switch s[i+1] {
			case 'n':
				out.WriteByte('\n')
				i += 2
			case 'r':
				out.WriteByte('\r')
				i += 2
			case 't':
				out.WriteByte('\t')
				i += 2
			case '"':
				out.WriteByte('"')
				i += 2
			case '\\':
				out.WriteByte('\\')
				i += 2
			case 'u':
				if i+6 > len(s) {
					return "", false
				}
				v, err := strconv.ParseInt(s[i+2:i+6], 16, 32)
				if err != nil || v < 0 || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF) {
					return "", false
				}
				out.WriteRune(rune(v))
				i += 6
			case 'U':
				if i+10 > len(s) {
					return "", false
				}
				v, err := strconv.ParseInt(s[i+2:i+10], 16, 32)
				if err != nil || v < 0 || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF) {
					return "", false
				}
				out.WriteRune(rune(v))
				i += 10
			default:
				return "", false
			}
			continue
		}
		if s[i] == '$' && i+2 < len(s) && s[i+1] == '$' && s[i+2] == '{' {
			out.WriteString("${")
			i += 3
			continue
		}
		if s[i] == '%' && i+2 < len(s) && s[i+1] == '%' && s[i+2] == '{' {
			out.WriteString("%{")
			i += 3
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), true
}

const (
	maxHCLStaticArithDepth = 64
	maxHCLStaticRatBits    = 1024
)

func hclRatWithinBitLimit(r *big.Rat) bool {
	return r != nil && r.Num().BitLen() <= maxHCLStaticRatBits && r.Denom().BitLen() <= maxHCLStaticRatBits
}

func hclParseStaticRatLit(raw string) (*big.Rat, bool) {
	lit := strings.TrimSpace(raw)
	if lit == "" || len(lit) > 256 {
		return nil, false
	}
	expIdx := -1
	for i := 0; i < len(lit); i++ {
		c := lit[i]
		switch {
		case c >= '0' && c <= '9', c == '.':
		case c == 'e' || c == 'E':
			if expIdx >= 0 {
				return nil, false
			}
			expIdx = i
		case c == '+' || c == '-':
			if i != 0 && i != expIdx+1 {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	if expIdx >= 0 {
		expStr := lit[expIdx+1:]
		if expStr == "" {
			return nil, false
		}
		exp, err := strconv.Atoi(expStr)
		if err != nil || exp < -320 || exp > 320 {
			return nil, false
		}
	}
	r, ok := new(big.Rat).SetString(lit)
	if !ok || !hclRatWithinBitLimit(r) {
		return nil, false
	}
	return r, true
}

func hclEvalStaticRat(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, depth int) (*big.Rat, bool) {
	if depth > maxHCLStaticArithDepth {
		return nil, false
	}
	n = hclUnwrapExpr(n, lang)
	if n == nil || n.HasError() {
		return nil, false
	}
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "numeric_lit" {
			return hclParseStaticRatLit(n.NamedChild(0).Text(src))
		}
	case "numeric_lit":
		return hclParseStaticRatLit(n.Text(src))
	case "operation":
		if n.NamedChildCount() == 1 {
			return hclEvalStaticRat(n.NamedChild(0), lang, src, depth+1)
		}
	case "unary_operation":
		if n.ChildCount() >= 2 && n.NamedChildCount() == 1 {
			op := strings.TrimSpace(n.Child(0).Text(src))
			v, ok := hclEvalStaticRat(n.NamedChild(0), lang, src, depth+1)
			if !ok {
				return nil, false
			}
			switch op {
			case "-":
				res := new(big.Rat).Neg(v)
				if !hclRatWithinBitLimit(res) {
					return nil, false
				}
				return res, true
			case "+":
				return v, true
			}
		}
	case "binary_operation":
		if n.NamedChildCount() == 2 {
			lhs, okL := hclEvalStaticRat(n.NamedChild(0), lang, src, depth+1)
			rhs, okR := hclEvalStaticRat(n.NamedChild(1), lang, src, depth+1)
			if !okL || !okR {
				return nil, false
			}
			for i := 0; i < n.ChildCount(); i++ {
				ch := n.Child(i)
				if ch.IsNamed() {
					continue
				}
				var res *big.Rat
				switch strings.TrimSpace(ch.Text(src)) {
				case "+":
					res = new(big.Rat).Add(lhs, rhs)
				case "-":
					res = new(big.Rat).Sub(lhs, rhs)
				case "*":
					res = new(big.Rat).Mul(lhs, rhs)
				case "/":
					if rhs.Sign() == 0 {
						return nil, false
					}
					res = new(big.Rat).Quo(lhs, rhs)
				case "%":
					if rhs.Sign() == 0 {
						return nil, false
					}
					qRat := new(big.Rat).Quo(lhs, rhs)
					qInt := new(big.Int).Quo(qRat.Num(), qRat.Denom())
					prod := new(big.Rat).Mul(new(big.Rat).SetInt(qInt), rhs)
					res = new(big.Rat).Sub(lhs, prod)
				default:
					continue
				}
				if !hclRatWithinBitLimit(res) {
					return nil, false
				}
				return res, true
			}
		}
	}
	return nil, false
}

func hclEvalStaticNumber(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (float64, bool) {
	r, ok := hclEvalStaticRat(n, lang, src, 0)
	if !ok {
		return 0, false
	}
	if r.IsInt() {
		num := r.Num()
		if num.BitLen() > 53 || !num.IsInt64() {
			return 0, false
		}
		return float64(num.Int64()), true
	}
	f, _ := r.Float64()
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) == f {
		return 0, false
	}
	if (r.Sign() > 0 && f <= 0) || (r.Sign() < 0 && f >= 0) {
		return 0, false
	}
	return f, true
}

func hclEvalStaticInt(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (int, bool) {
	r, ok := hclEvalStaticRat(n, lang, src, 0)
	if !ok || !r.IsInt() {
		return 0, false
	}
	num := r.Num()
	if !num.IsInt64() {
		return 0, false
	}
	iv := num.Int64()
	if iv < math.MinInt || iv > math.MaxInt {
		return 0, false
	}
	return int(iv), true
}

func emitTFKMSSpec(relPath string, lineNo int, spec string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool, allowPositive bool) {
	d := pol.EvaluateAWSKMSSpec(spec)
	if d.Posture == "" {
		return
	}
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef:    fmt.Sprintf("alg:%s:%d:tf-kms-%s", relPath, lineNo, strings.ToLower(spec)),
		Name:      "AWS KMS " + spec,
		AssetType: "algorithm",
		Primitive: "signature",
		File:      relPath,
		Line:      lineNo,
		Posture:   d.Posture,
	})
	if d.Reason != "" {
		var exempt bool
		var exemptNote string
		if lineNo >= 1 && lineNo <= len(origLines) {
			exempt, exemptNote = hasInlineExemption(origLines[lineNo-1])
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "kms:"+spec),
			RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("AWS KMS key spec %q violates policy: %s", spec, d.Reason),
			Remediation: "Use AWS KMS ML-DSA (`ML_DSA_65`/`ML_DSA_87`) or interim `ECC_NIST_P384`/`RSA_3072`.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}
