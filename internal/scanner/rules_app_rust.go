package scanner

import (
	"fmt"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func scanRustAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	seenRingLine := map[int]bool{}
	seenAwsLCLine := map[int]bool{}

	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		switch kind {
		case "line_comment", "block_comment", "string_literal", "raw_string_literal":
			return false
		case "scoped_identifier", "scoped_use_list":
			text := strings.ReplaceAll(n.Text(src), " ", "")
			lineNo := int(n.StartPoint().Row) + 1

			if (text == "rustls::crypto::ring" || strings.HasPrefix(text, "rustls::crypto::ring::")) && !seenRingLine[lineNo] {
				seenRingLine[lineNo] = true
				exempt, exemptNote := exempts.lookup(lineNo)
				fp.TLS.HasClassicalOnlyKEX = true
				*assets = append(*assets, model.Asset{
					BomRef: fmt.Sprintf("alg:%s:%d:rustls-ring", relPath, lineNo), Name: "rustls-ring",
					AssetType: "algorithm", Primitive: "key-agree", File: relPath, Line: lineNo,
					Posture: model.PostureQuantumVulnerable,
				})
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "rustls-ring"),
					RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
					Message:     "rustls explicitly selects the `ring` crypto provider which lacks post-quantum ML-KEM support",
					Remediation: "Switch to `rustls >= 0.23.27` default `aws-lc-rs` provider for automatic X25519MLKEM768.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
					Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
				})
				return false
			}
			if (text == "rustls::crypto::aws_lc_rs" || strings.HasPrefix(text, "rustls::crypto::aws_lc_rs::")) && !seenAwsLCLine[lineNo] {
				seenAwsLCLine[lineNo] = true
				if allowPositive {
					fp.TLS.HasHybridKEX = true
					*assets = append(*assets, model.Asset{
						BomRef: fmt.Sprintf("alg:%s:%d:rustls-aws-lc-rs", relPath, lineNo), Name: "rustls-aws-lc-rs",
						AssetType: "algorithm", Primitive: "kem", File: relPath, Line: lineNo,
						Posture: model.PosturePQCReady, NISTQuantumLevel: 3,
					})
				}
				return false
			}
		}
		return true
	})
}

func hasRustTLSContextAST(data []byte) bool {
	tree, lang, src, _, _, ok := parseAppTree(".rs", data, false)
	if !ok || tree.RootNode().HasError() {
		return false
	}
	found := false
	walkTS(tree.RootNode(), func(n *gotreesitter.Node) bool {
		if found {
			return false
		}
		switch n.Type(lang) {
		case "line_comment", "block_comment", "string_literal", "raw_string_literal":
			return false
		case "scoped_identifier", "scoped_use_list", "use_declaration":
			text := strings.ReplaceAll(n.Text(src), " ", "")
			if strings.Contains(text, "rustls::") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}
