package agentpolicy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/mattpjohnston/latis/internal/model"
)

// MCPManifestPath and MaxMCPManifestBytes apply to both committed snapshots.
const (
	MCPManifestPath     = ".latis/mcp-manifest.json"
	MaxMCPManifestBytes = 1 << 20
)

type mcpObject = map[string]any

type mcpManifest struct {
	instructions string
	tools        map[string]mcpObject
	poison       []string
}

var mcpHints = []string{"readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint"}

var mcpMarker = regexp.MustCompile(`(?i)[\x{200b}-\x{200f}\x{202a}-\x{202e}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{feff}\x{e0000}-\x{e007f}\x1b\x{061c}\x{80}-\x{9f}]|ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|system\s+prompt|do\s+not\s+tell\s+the\s+user|<\s*important\s*>`)

// Match strings.EqualFold even for Unicode cycles with more than two members.
func foldMCPKey(r rune) rune {
	for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
		r = next
	}
	return r
}

// Inspect decoded keys as well as values. Never reproduce suspicious metadata in a report.
func inspectMCP(v any, depth int) (poison, valid bool) {
	if depth > 64 {
		return false, false
	}
	switch x := v.(type) {
	case string:
		return mcpMarker.MatchString(x), !strings.ContainsRune(x, 0)
	case mcpObject:
		seen := make(map[string]bool, len(x))
		for k, child := range x {
			fold := strings.Map(foldMCPKey, k)
			p, ok := inspectMCP(child, depth+1)
			if !ok || seen[fold] || strings.ContainsRune(k, 0) {
				return false, false
			}
			seen[fold] = true
			poison = poison || p || mcpMarker.MatchString(k)
		}
	case []any:
		for _, child := range x {
			p, ok := inspectMCP(child, depth+1)
			if !ok {
				return false, false
			}
			poison = poison || p
		}
	}
	return poison, true
}

func mcpKeys(obj mcpObject, allowed ...string) bool {
	for k := range obj {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	return true
}

func mcpToolLabel(name string) string {
	if mcpMarker.MatchString(name) {
		return "tool with unsafe name"
	}
	return "tool " + strconv.QuoteToASCII(name)
}

func parseMCPManifest(data []byte) *mcpManifest {
	// RFC 7493 validation rejects duplicate names, trailing values, invalid UTF-8
	// and unpaired surrogates before decoding into maps loses that information.
	if len(data) > MaxMCPManifestBytes || !jsontext.Value(data).IsValid() {
		return nil
	}
	var root mcpObject
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&root) != nil {
		return nil
	}
	m := &mcpManifest{tools: make(map[string]mcpObject)}
	if result, wrapped := root["result"]; wrapped {
		if !mcpKeys(root, "result", "jsonrpc", "id") {
			return nil
		}
		if version, ok := root["jsonrpc"]; ok && version != "2.0" {
			return nil
		}
		switch id := root["id"].(type) {
		case nil, json.Number:
		case string:
			poison, valid := inspectMCP(id, 0)
			if !valid {
				return nil
			}
			if poison {
				m.poison = append(m.poison, "JSON-RPC id")
			}
		default:
			return nil
		}
		root, _ = result.(mcpObject)
	}
	list, ok := root["tools"].([]any)
	if !ok || !mcpKeys(root, "tools", "instructions") {
		return nil
	}
	if v, present := root["instructions"]; present {
		poison, valid := inspectMCP(v, 0)
		if m.instructions, ok = v.(string); !ok || !valid {
			return nil
		}
		if poison {
			m.poison = append(m.poison, "server instructions")
		}
	}
	for _, item := range list {
		tool, _ := item.(mcpObject)
		name, _ := tool["name"].(string)
		if strings.TrimSpace(name) == "" || m.tools[name] != nil || tool["inputSchema"] == nil ||
			!mcpKeys(tool, "name", "title", "description", "inputSchema", "outputSchema", "annotations") {
			return nil
		}
		for k, v := range tool {
			poison, valid := inspectMCP(v, 0)
			if !valid {
				return nil
			}
			if poison {
				m.poison = append(m.poison, mcpToolLabel(name)+" "+k)
			}
			obj, isObject := v.(mcpObject)
			switch k {
			case "inputSchema", "outputSchema":
				if !isObject || !normalizeMCPSchema(obj) {
					return nil
				}
			case "annotations":
				if !isObject {
					return nil
				}
				for _, hint := range mcpHints {
					if value, found := obj[hint]; found {
						if _, ok := value.(bool); !ok {
							return nil
						}
					}
				}
			default:
				if _, ok := v.(string); !ok {
					return nil
				}
			}
		}
		m.tools[name] = tool
	}
	slices.Sort(m.poison)
	return m
}

// Normalize set-valued keywords and check the shapes used by the comparator.
func normalizeMCPSchema(schema mcpObject) bool {
	for k, v := range schema {
		switch k {
		case "properties":
			properties, ok := v.(mcpObject)
			if !ok {
				return false
			}
			for _, prop := range properties {
				child, ok := prop.(mcpObject)
				if !ok || !normalizeMCPSchema(child) {
					return false
				}
			}
		case "items", "additionalProperties":
			if _, ok := v.(bool); k == "additionalProperties" && ok {
				continue
			}
			child, ok := v.(mcpObject)
			if !ok || !normalizeMCPSchema(child) {
				return false
			}
		case "type":
			types, array := v.([]any)
			if !array {
				types = []any{v}
			}
			if len(types) == 0 {
				return false
			}
			seen := make(map[string]bool)
			for _, value := range types {
				name, _ := value.(string)
				switch name {
				case "object", "array", "number", "integer", "null", "string", "boolean":
				default:
					return false
				}
				if seen[name] {
					return false
				}
				seen[name] = true
			}
		case "required", "enum":
			values, ok := v.([]any)
			if !ok || k == "enum" && len(values) == 0 {
				return false
			}
			set := make(map[string]bool, len(values))
			for _, field := range values {
				if _, ok := field.(string); !ok && k == "required" {
					return false
				}
				key, _ := json.Marshal(field)
				if set[string(key)] {
					return false
				}
				set[string(key)] = true
			}
			schema[k] = set
		default:
			if mcpBoundDirection(k) != 0 {
				bound := mcpBound(v)
				if bound == nil {
					return false
				}
				switch k {
				case "minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties":
					if !bound.IsInt() || bound.Sign() < 0 {
						return false
					}
				}
			}
		}
	}
	return true
}

// A change outside the modeled subset prevents classification. Both unknown and expanded block.
const (
	mcpEquivalent = iota
	mcpNarrowed
	mcpExpanded
	mcpUnknown
)

func mcpSetChange(base, head any) int {
	b, _ := base.(map[string]bool)
	h, _ := head.(map[string]bool)
	for value := range h {
		if !b[value] {
			return mcpExpanded
		}
	}
	if len(h) < len(b) {
		return mcpNarrowed
	}
	return mcpEquivalent
}

func mcpBoundDirection(k string) int {
	switch k {
	case "minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties":
		return 1
	case "maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties":
		return -1
	default:
		return 0
	}
}

// Keep exact comparisons beyond float64 precision without allowing huge exponents.
func mcpBound(v any) *big.Rat {
	n, ok := v.(json.Number)
	if !ok || len(n) > 128 {
		return nil
	}
	if i := strings.IndexAny(string(n), "Ee"); i >= 0 {
		exp, err := strconv.Atoi(string(n[i+1:]))
		if err != nil || exp < -1000 || exp > 1000 {
			return nil
		}
	}
	r, _ := new(big.Rat).SetString(string(n))
	return r
}

func mcpSchemaChange(base, head mcpObject) int {
	result := mcpEquivalent
	for k, before := range base {
		after, exists := head[k]
		if !exists || !reflect.DeepEqual(before, after) {
			result = max(result, mcpKeywordChange(k, before, after, head))
		}
	}
	for k, after := range head {
		if _, exists := base[k]; !exists {
			result = max(result, mcpKeywordChange(k, nil, after, head))
		}
	}
	return result
}

func mcpKeywordChange(k string, before, after any, head mcpObject) int {
	switch k {
	case "properties":
		b, _ := before.(mcpObject)
		h, _ := after.(mcpObject)
		result := mcpEquivalent
		for name, v := range h {
			prev, ok := b[name].(mcpObject)
			if !ok {
				return mcpExpanded
			}
			result = max(result, mcpSchemaChange(prev, v.(mcpObject)))
		}
		if len(b) > len(h) {
			// Removing a typed property in an open object can admit arbitrary values.
			if head["additionalProperties"] != false {
				return mcpExpanded
			}
			// Other schemas may still allow the property without its old constraints.
			_, patterns := head["patternProperties"]
			_, ref := head["$ref"]
			if patterns || ref {
				return mcpUnknown
			}
			result = max(result, mcpNarrowed)
		}
		return result
	case "required":
		return mcpSetChange(after, before)
	case "additionalProperties":
		if before == nil {
			before = true
		}
		if after == nil {
			after = true
		}
		b, bOK := before.(bool)
		h, hOK := after.(bool)
		if !bOK || !hOK {
			return mcpUnknown
		}
		if b == h {
			return mcpEquivalent
		}
		if h {
			return mcpExpanded
		}
		return mcpNarrowed
	case "description", "title", "default", "examples":
		return mcpExpanded
	}
	direction := mcpBoundDirection(k)
	if direction == 0 && k != "enum" && k != "type" && k != "items" {
		return mcpUnknown
	}
	if after == nil {
		return mcpExpanded
	}
	if before == nil {
		return mcpNarrowed
	}
	switch k {
	case "enum":
		return mcpSetChange(before, after)
	case "type":
		if before == "number" && after == "integer" {
			return mcpNarrowed
		}
		return mcpExpanded
	case "items":
		return mcpSchemaChange(before.(mcpObject), after.(mcpObject))
	}
	b, h := mcpBound(before), mcpBound(after)
	if b == nil || h == nil {
		return mcpUnknown
	}
	cmp := h.Cmp(b)
	if cmp == 0 {
		return mcpEquivalent
	}
	if cmp == direction {
		return mcpNarrowed
	}
	return mcpExpanded
}

func mcpAnnotationChange(base, head mcpObject) int {
	result := mcpEquivalent
	for _, hint := range mcpHints {
		// MCP defaults to destructive, open-world, non-idempotent writes.
		safe := hint == "readOnlyHint" || hint == "idempotentHint"
		if (base[hint] == safe) != (head[hint] == safe) {
			if base[hint] == safe {
				return mcpExpanded
			}
			result = mcpNarrowed
		}
		delete(base, hint)
		delete(head, hint)
	}
	if len(base)+len(head) > 0 && !reflect.DeepEqual(base, head) {
		return mcpExpanded
	}
	return result
}

// CompareMCPManifests checks an offline tools/list snapshot. A nil base denotes
// an empty approved tool set. A missing head cannot attest to removal of all tools.
func CompareMCPManifests(base, head []byte) (*model.MCPManifestDiff, []model.Finding) {
	var findings []model.Finding
	relation := mcpEquivalent
	add := func(kind int, message, fix, breaks string) {
		triage := model.TriageReachableViolation
		if kind == mcpUnknown {
			triage = model.TriageSolverUnknown
		}
		findings = append(findings, model.Finding{
			Message: message, DriftDetails: &model.DriftDetails{RepairHints: model.RepairHints{
				Fix: fix, Verify: verifyPolicy, Breaks: breaks, Triage: triage,
			}},
		})
	}
	b, h := parseMCPManifest(base), parseMCPManifest(head)
	if base == nil {
		b = &mcpManifest{}
	}
	if h != nil {
		for _, scope := range h.poison {
			add(mcpExpanded, "OWASP MCP03 marker in "+scope, "Remove hidden characters, terminal escapes and prompt overrides from the capture and its source.", "Clients may lose instructions they relied on.")
		}
	}
	switch {
	case h == nil || b == nil:
		relation = mcpUnknown
		side := "head"
		if h != nil {
			side = "base"
		}
		add(mcpUnknown, "Missing or invalid MCP manifest in "+side, "Use a complete tools/list JSON response in a regular file up to 1 MiB.", "The full capture may expose additional tools for review.")
	default:
		change := func(r int, field string) {
			relation = max(relation, r)
			if r >= mcpExpanded {
				add(r, "MCP manifest changed "+field, "Restore the approved "+field+" or restrict it to the base contract.", "Clients relying on the revised contract may fail.")
			}
		}
		if b.instructions != h.instructions {
			change(mcpExpanded, "server instructions")
		}
		var names []string
		for name := range h.tools {
			names = append(names, name)
		}
		slices.Sort(names)
		if len(b.tools) > len(h.tools) {
			relation = max(relation, mcpNarrowed)
		}
		for _, name := range names {
			prev, tool := b.tools[name], h.tools[name]
			label := mcpToolLabel(name)
			if prev == nil {
				relation = max(relation, mcpExpanded)
				add(mcpExpanded, "MCP manifest added "+label, "Remove the new tool or obtain approval for a revised base manifest.", "Workflows using the new tool may stop.")
				continue
			}
			for _, k := range []string{"title", "description", "inputSchema", "outputSchema", "annotations"} {
				if reflect.DeepEqual(prev[k], tool[k]) {
					continue
				}
				bObj, _ := prev[k].(mcpObject)
				hObj, _ := tool[k].(mcpObject)
				r := mcpExpanded
				switch k {
				case "inputSchema", "outputSchema":
					if bObj != nil && hObj != nil {
						r = mcpSchemaChange(bObj, hObj)
					}
				case "annotations":
					r = mcpAnnotationChange(bObj, hObj)
				}
				change(r, label+" "+k)
			}
		}
	}
	label := [...]string{"equivalent", "narrowed", "expanded", "unknown"}[relation]
	for i := range findings {
		findings[i].Relation = label
	}
	return &model.MCPManifestDiff{Relation: label}, findings
}
