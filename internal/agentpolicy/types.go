// Package agentpolicy implements strict parsing, fail-closed evaluation, semantic
// non-expansion verification, SMT-LIB emission, and secret-redacted audit logging
// for Latis agent execution policies.
package agentpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Policy schema, path, and cap defaults.
const (
	SchemaVersion       = "latis-agent-policy/v1"
	DefaultRelPath      = ".latis/agent-policy.json"
	DefaultMaxFileBytes = 262144
	DefaultMaxToolCalls = 64
	MaxPolicyBytes      = 262144
)

const (
	toolReadFile   = "read_file"
	toolListFiles  = "list_files"
	toolEditFile   = "edit_file"
	toolWriteFile  = "write_file"
	toolDeleteFile = "delete_file"
	toolShellExec  = "shell_exec"
)

var canonicalKnownTools = [6]string{
	toolReadFile,
	toolListFiles,
	toolEditFile,
	toolWriteFile,
	toolDeleteFile,
	toolShellExec,
}

// KnownTools lists every recognized agent tool identifier in canonical order.
var KnownTools = []string{
	toolReadFile,
	toolListFiles,
	toolEditFile,
	toolWriteFile,
	toolDeleteFile,
	toolShellExec,
}

// EnforcementLevel classifies the strength of policy enforcement applied to an agent run.
type EnforcementLevel string

// EnforcementLevel values.
const (
	EnforcementDeclared           EnforcementLevel = "declared"
	EnforcementEvaluated          EnforcementLevel = "evaluated"
	EnforcementActivelyEnforced   EnforcementLevel = "actively_enforced"
	EnforcementExternallyVerified EnforcementLevel = "externally_verified"
)

// IsValid reports whether l is a defined EnforcementLevel enum value.
func (l EnforcementLevel) IsValid() bool {
	switch l {
	case EnforcementDeclared,
		EnforcementEvaluated,
		EnforcementActivelyEnforced,
		EnforcementExternallyVerified:
		return true
	default:
		return false
	}
}

// IsKnownTool reports whether tool is a recognized built-in agent tool identifier.
func IsKnownTool(tool string) bool {
	switch tool {
	case toolReadFile, toolListFiles, toolEditFile, toolWriteFile, toolDeleteFile, toolShellExec:
		return true
	default:
		return false
	}
}

// IsMutatingTool reports whether tool can mutate repository files or execute shell commands.
func IsMutatingTool(tool string) bool {
	switch tool {
	case toolEditFile, toolWriteFile, toolDeleteFile, toolShellExec:
		return true
	default:
		return false
	}
}

// IsFileMutatingTool reports whether tool directly mutates repository files governed by write_globs.
func IsFileMutatingTool(tool string) bool {
	switch tool {
	case toolEditFile, toolWriteFile, toolDeleteFile:
		return true
	default:
		return false
	}
}

func isPathBearingTool(tool, targetPath string) bool {
	switch tool {
	case toolReadFile, toolEditFile, toolWriteFile, toolDeleteFile:
		return true
	case toolListFiles:
		return targetPath != ""
	default:
		return false
	}
}

// Policy defines the execution boundary for an autonomous coding agent.
type Policy struct {
	Schema             string   `json:"schema"`
	ReadOnly           bool     `json:"read_only"`
	AllowedTools       []string `json:"allowed_tools"`
	DeniedTools        []string `json:"denied_tools"`
	WriteGlobs         []string `json:"write_globs"`
	RequireApprovalFor []string `json:"require_approval_for"`
	MaxFileBytes       int      `json:"max_file_bytes"`
	MaxToolCalls       int      `json:"max_tool_calls"`
}

// ActionRequest represents a single candidate agent tool invocation to evaluate.
type ActionRequest struct {
	Tool       string `json:"tool"`
	TargetPath string `json:"target_path,omitempty"`
	FileBytes  int    `json:"file_bytes,omitempty"`
	CallIndex  int    `json:"call_index"`
	Approved   bool   `json:"approved,omitempty"`
}

// Decision captures the fail-closed outcome of evaluating an ActionRequest.
type Decision struct {
	Allowed    bool   `json:"allowed"`
	ReasonCode string `json:"reason_code"`
}

// Validate checks schema version, numeric caps, tool allowlist/denylist/approval names,
// and decidable write_globs syntax.
func (p Policy) Validate() error {
	if p.Schema != SchemaVersion {
		return fmt.Errorf("unsupported agent policy schema %q (want %q)", p.Schema, SchemaVersion)
	}
	if p.MaxFileBytes < 0 {
		return fmt.Errorf("agent policy max_file_bytes must be non-negative, got %d", p.MaxFileBytes)
	}
	if p.MaxToolCalls < 0 {
		return fmt.Errorf("agent policy max_tool_calls must be non-negative, got %d", p.MaxToolCalls)
	}
	if err := validateToolList("allowed_tools", p.AllowedTools); err != nil {
		return err
	}
	if err := validateToolList("denied_tools", p.DeniedTools); err != nil {
		return err
	}
	if err := validateToolList("require_approval_for", p.RequireApprovalFor); err != nil {
		return err
	}
	for _, g := range p.WriteGlobs {
		if err := ValidateGlobSyntax(g); err != nil {
			return fmt.Errorf("agent policy write_globs entry %q: %w", g, err)
		}
	}
	return nil
}

func validateToolList(field string, tools []string) error {
	for _, tool := range tools {
		if !IsKnownTool(tool) {
			return fmt.Errorf("agent policy %s contains unknown tool %q", field, tool)
		}
	}
	return nil
}

type canonicalPolicyDoc struct {
	AllowedTools       []string `json:"allowed_tools"`
	DeniedTools        []string `json:"denied_tools"`
	MaxFileBytes       int      `json:"max_file_bytes"`
	MaxToolCalls       int      `json:"max_tool_calls"`
	ReadOnly           bool     `json:"read_only"`
	RequireApprovalFor []string `json:"require_approval_for"`
	Schema             string   `json:"schema"`
	WriteGlobs         []string `json:"write_globs"`
}

func canonicalSortedSet(items []string) []string {
	if len(items) == 0 {
		return []string{}
	}
	out := slices.Clone(items)
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return []string{}
	}
	return out
}

// CanonicalDigest returns "sha256:<hex>" over sorted-set, sorted-key canonical JSON.
// The digest is invariant to ordering and duplicate entries in tool and glob slices.
func (p Policy) CanonicalDigest() string {
	doc := canonicalPolicyDoc{
		AllowedTools:       canonicalSortedSet(p.AllowedTools),
		DeniedTools:        canonicalSortedSet(p.DeniedTools),
		MaxFileBytes:       p.MaxFileBytes,
		MaxToolCalls:       p.MaxToolCalls,
		ReadOnly:           p.ReadOnly,
		RequireApprovalFor: canonicalSortedSet(p.RequireApprovalFor),
		Schema:             p.Schema,
		WriteGlobs:         canonicalSortedSet(p.WriteGlobs),
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(doc)
	encoded := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseStrict strictly parses and validates a JSON-encoded agent policy document.
// It rejects empty or oversized input, NUL bytes, invalid UTF-8, non-object JSON,
// trailing tokens, unknown or mis-cased keys, duplicate or case-folded duplicate keys,
// type mismatches, invalid schema or negative caps, unknown tools, and invalid globs.
func ParseStrict(data []byte) (Policy, error) {
	if len(data) == 0 {
		return Policy{}, errors.New("agent policy input is empty")
	}
	if len(data) > MaxPolicyBytes {
		return Policy{}, fmt.Errorf("agent policy input exceeds max size of %d bytes", MaxPolicyBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return Policy{}, errors.New("agent policy input contains NUL byte")
	}
	if !utf8.Valid(data) {
		return Policy{}, errors.New("agent policy input contains invalid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	openTok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return Policy{}, errors.New("agent policy input is empty")
		}
		return Policy{}, fmt.Errorf("agent policy invalid JSON: %w", err)
	}
	if openTok != json.Delim('{') {
		return Policy{}, fmt.Errorf("agent policy must be a JSON object, got %T", openTok)
	}

	var p Policy
	seenKeys := make([]string, 0, 8)
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return Policy{}, fmt.Errorf("agent policy object key: %w", keyErr)
		}
		key, ok := keyTok.(string)
		if !ok {
			return Policy{}, fmt.Errorf("agent policy expected string key, got %T", keyTok)
		}
		for _, prev := range seenKeys {
			if prev == key {
				return Policy{}, fmt.Errorf("agent policy duplicate key %q", key)
			}
			if strings.EqualFold(prev, key) {
				return Policy{}, fmt.Errorf("agent policy case-folded duplicate key %q (conflicts with %q)", key, prev)
			}
		}
		seenKeys = append(seenKeys, key)

		switch key {
		case "schema":
			val, strErr := readStrictJSONString(dec, key)
			if strErr != nil {
				return Policy{}, strErr
			}
			p.Schema = val
		case "read_only":
			val, boolErr := readStrictJSONBool(dec, key)
			if boolErr != nil {
				return Policy{}, boolErr
			}
			p.ReadOnly = val
		case "allowed_tools":
			val, listErr := readStrictJSONStringSlice(dec, key)
			if listErr != nil {
				return Policy{}, listErr
			}
			p.AllowedTools = val
		case "denied_tools":
			val, listErr := readStrictJSONStringSlice(dec, key)
			if listErr != nil {
				return Policy{}, listErr
			}
			p.DeniedTools = val
		case "write_globs":
			val, listErr := readStrictJSONStringSlice(dec, key)
			if listErr != nil {
				return Policy{}, listErr
			}
			p.WriteGlobs = val
		case "require_approval_for":
			val, listErr := readStrictJSONStringSlice(dec, key)
			if listErr != nil {
				return Policy{}, listErr
			}
			p.RequireApprovalFor = val
		case "max_file_bytes":
			val, intErr := readStrictJSONInt(dec, key)
			if intErr != nil {
				return Policy{}, intErr
			}
			p.MaxFileBytes = val
		case "max_tool_calls":
			val, intErr := readStrictJSONInt(dec, key)
			if intErr != nil {
				return Policy{}, intErr
			}
			p.MaxToolCalls = val
		default:
			return Policy{}, fmt.Errorf("agent policy unknown or mis-cased field %q", key)
		}
	}

	closeTok, closeErr := dec.Token()
	if closeErr != nil {
		return Policy{}, fmt.Errorf("agent policy object close: %w", closeErr)
	}
	if closeTok != json.Delim('}') {
		return Policy{}, fmt.Errorf("agent policy expected closing '}', got %v", closeTok)
	}

	if extraTok, extraErr := dec.Token(); !errors.Is(extraErr, io.EOF) {
		if extraErr != nil {
			return Policy{}, fmt.Errorf("agent policy trailing data: %w", extraErr)
		}
		return Policy{}, fmt.Errorf("agent policy unexpected trailing token %v", extraTok)
	}

	if valErr := p.Validate(); valErr != nil {
		return Policy{}, valErr
	}
	return p, nil
}

func readStrictJSONString(dec *json.Decoder, field string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("agent policy field %q: %w", field, err)
	}
	s, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("agent policy field %q must be a string", field)
	}
	return s, nil
}

func readStrictJSONBool(dec *json.Decoder, field string) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, fmt.Errorf("agent policy field %q: %w", field, err)
	}
	b, ok := tok.(bool)
	if !ok {
		return false, fmt.Errorf("agent policy field %q must be a boolean", field)
	}
	return b, nil
}

func readStrictJSONInt(dec *json.Decoder, field string) (int, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, fmt.Errorf("agent policy field %q: %w", field, err)
	}
	num, ok := tok.(json.Number)
	if !ok {
		return 0, fmt.Errorf("agent policy field %q must be an integer", field)
	}
	raw := string(num)
	if strings.HasPrefix(raw, "-") {
		return 0, fmt.Errorf("agent policy field %q must be non-negative, got %s", field, raw)
	}
	parsed, parseErr := strconv.ParseInt(raw, 10, 64)
	if parseErr != nil {
		return 0, fmt.Errorf("agent policy field %q must be a base-10 integer: %w", field, parseErr)
	}
	if parsed < 0 || parsed > int64(math.MaxInt) {
		return 0, fmt.Errorf("agent policy field %q out of range: %s", field, raw)
	}
	return int(parsed), nil
}

func readStrictJSONStringSlice(dec *json.Decoder, field string) ([]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("agent policy field %q: %w", field, err)
	}
	if tok == nil {
		return nil, nil
	}
	if tok != json.Delim('[') {
		return nil, fmt.Errorf("agent policy field %q must be an array of strings", field)
	}
	items := make([]string, 0)
	for dec.More() {
		elemTok, elemErr := dec.Token()
		if elemErr != nil {
			return nil, fmt.Errorf("agent policy field %q element: %w", field, elemErr)
		}
		s, ok := elemTok.(string)
		if !ok {
			return nil, fmt.Errorf("agent policy field %q elements must be strings", field)
		}
		items = append(items, s)
	}
	endTok, endErr := dec.Token()
	if endErr != nil {
		return nil, fmt.Errorf("agent policy field %q array close: %w", field, endErr)
	}
	if endTok != json.Delim(']') {
		return nil, fmt.Errorf("agent policy field %q expected closing ']'", field)
	}
	return items, nil
}
