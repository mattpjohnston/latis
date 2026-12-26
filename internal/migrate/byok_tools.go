package migrate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
)

var (
	errToolFileTooLarge = errors.New("file exceeds effective max_file_bytes")
	errToolUnsafeTarget = errors.New("unsafe file target")
)

func validateNoSymlinkPath(root *os.Root, rel string, allowMissingLeaf, expectDir bool) (fs.FileInfo, error) {
	slashRel := filepath.ToSlash(rel)
	parts := strings.Split(slashRel, "/")
	for i := range parts {
		curSlash := strings.Join(parts[:i+1], "/")
		cur := filepath.FromSlash(curSlash)
		info, err := root.Lstat(cur)
		isLeaf := i == len(parts)-1
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && allowMissingLeaf {
				return nil, nil
			}
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if isLeaf {
				return nil, fmt.Errorf("%w: symlink %q is not allowed", errToolUnsafeTarget, curSlash)
			}
			return nil, fmt.Errorf("%w: symlink component %q is not allowed", errToolUnsafeTarget, curSlash)
		}
		if !isLeaf {
			if !info.IsDir() {
				return nil, fmt.Errorf("%w: path component %q is not a directory", errToolUnsafeTarget, curSlash)
			}
			continue
		}
		if expectDir {
			if !info.IsDir() {
				return nil, fmt.Errorf("%w: path %q is not a directory", errToolUnsafeTarget, curSlash)
			}
			return info, nil
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: path %q is not a regular file", errToolUnsafeTarget, curSlash)
		}
		return info, nil
	}
	return nil, fmt.Errorf("%w: empty path", errToolUnsafeTarget)
}

func boundedEditReadLimit(maxFileBytes, oldTextLen int) int {
	if oldTextLen <= 0 {
		return maxFileBytes
	}
	if oldTextLen > math.MaxInt-maxFileBytes {
		return math.MaxInt
	}
	return maxFileBytes + oldTextLen
}

func fileModeForWrite(root *os.Root, rel string) fs.FileMode {
	if info, err := root.Lstat(rel); err == nil && info.Mode().IsRegular() {
		if perm := info.Mode().Perm(); perm != 0 {
			return perm
		}
	}
	return 0o644
}

func isReadOnlyTool(name string) bool {
	return name == "read_file" || name == "list_files"
}

func policyDeniedMessage(name, reasonCode, detail string) string {
	base := fmt.Sprintf("error: policy denied %s (%s)", name, reasonCode)
	if reasonCode == agentpolicy.ReasonReadOnly {
		return base + ": write tools are disabled in read-only mode"
	}
	if reasonCode == agentpolicy.ReasonInvalidPath && detail != "" {
		return base + ": " + detail
	}
	return base
}

func recordPolicyDecision(actionLog *agentpolicy.ActionLog, tool, targetPath string, dec agentpolicy.Decision, fileBytes int) {
	if actionLog == nil {
		return
	}
	decisionStr := "deny"
	if dec.Allowed {
		decisionStr = "allow"
	}
	actionLog.Record(tool, targetPath, decisionStr, dec.ReasonCode, fileBytes, time.Now().UTC())
}

func evaluateAndLogTool(
	compiled *agentpolicy.CompiledPolicy,
	actionLog *agentpolicy.ActionLog,
	name, targetPath string,
	fileBytes, callIndex int,
) agentpolicy.Decision {
	dec := compiled.Evaluate(agentpolicy.ActionRequest{
		Tool:       name,
		TargetPath: targetPath,
		FileBytes:  fileBytes,
		CallIndex:  callIndex,
		Approved:   false,
	})
	recordPolicyDecision(actionLog, name, targetPath, dec, fileBytes)
	return dec
}

func clampFileSizeForPolicy(sz int64, capBytes int) int {
	if sz < 0 {
		return 0
	}
	if sz > int64(math.MaxInt) {
		if capBytes < math.MaxInt {
			return capBytes + 1
		}
		return math.MaxInt
	}
	return int(sz)
}

func readBoundedToolFile(root *os.Root, rel string, maxBytes int) ([]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: path %q is not a regular file", errToolUnsafeTarget, filepath.ToSlash(rel))
	}

	readLimit := int64(maxBytes)
	if readLimit < math.MaxInt64 {
		readLimit++
	}
	data, err := io.ReadAll(io.LimitReader(f, readLimit))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, errToolFileTooLarge
	}
	return data, nil
}

func executeRepoToolWithPolicy(
	root *os.Root,
	name string,
	rawArgs json.RawMessage,
	compiled *agentpolicy.CompiledPolicy,
	actionLog *agentpolicy.ActionLog,
	callIndex int,
) string {
	switch name {
	case "read_file":
		var args struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			dec := evaluateAndLogTool(compiled, actionLog, name, "", 0, callIndex)
			if !dec.Allowed && dec.ReasonCode != agentpolicy.ReasonInvalidPath {
				return policyDeniedMessage(name, dec.ReasonCode, "")
			}
			return "error: invalid read_file arguments: " + err.Error()
		}
		rel, pathErr := sanitizeRepoRelPath(args.Path)
		preDec := compiled.Evaluate(agentpolicy.ActionRequest{
			Tool:       name,
			TargetPath: args.Path,
			FileBytes:  0,
			CallIndex:  callIndex,
			Approved:   false,
		})
		if !preDec.Allowed && preDec.ReasonCode != agentpolicy.ReasonApprovalRequired {
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			detail := ""
			if pathErr != nil {
				detail = pathErr.Error()
			}
			return policyDeniedMessage(name, preDec.ReasonCode, detail)
		}
		if pathErr != nil {
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			return "error: " + pathErr.Error()
		}
		info, symErr := validateNoSymlinkPath(root, rel, false, false)
		if errors.Is(symErr, errToolUnsafeTarget) {
			denyDec := agentpolicy.Decision{Allowed: false, ReasonCode: agentpolicy.ReasonInvalidPath}
			recordPolicyDecision(actionLog, name, args.Path, denyDec, 0)
			return policyDeniedMessage(name, agentpolicy.ReasonInvalidPath, symErr.Error())
		}
		fileBytes := 0
		if symErr == nil {
			fileBytes = clampFileSizeForPolicy(info.Size(), compiled.EffectiveMaxFileBytes())
		}
		dec := evaluateAndLogTool(compiled, actionLog, name, args.Path, fileBytes, callIndex)
		if !dec.Allowed {
			return policyDeniedMessage(name, dec.ReasonCode, "")
		}
		if symErr != nil {
			return "error: " + symErr.Error()
		}
		data, err := readBoundedToolFile(root, rel, compiled.EffectiveMaxFileBytes())
		if err != nil {
			if errors.Is(err, errToolFileTooLarge) {
				return policyDeniedMessage(name, agentpolicy.ReasonMaxFileBytesExceeded, "")
			}
			if errors.Is(err, errToolUnsafeTarget) {
				return policyDeniedMessage(name, agentpolicy.ReasonInvalidPath, err.Error())
			}
			return "error: " + err.Error()
		}
		return string(data)

	case "edit_file":
		var args struct {
			Path    string `json:"path"`
			OldText string `json:"old_text"`
			NewText string `json:"new_text"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			dec := evaluateAndLogTool(compiled, actionLog, name, "", 0, callIndex)
			if !dec.Allowed && dec.ReasonCode != agentpolicy.ReasonInvalidPath {
				return policyDeniedMessage(name, dec.ReasonCode, "")
			}
			return "error: invalid edit_file arguments: " + err.Error()
		}
		rel, pathErr := sanitizeRepoRelPath(args.Path)
		// Evaluate steps 1..8 (policy validity, tool allow/deny, call cap, read-only, path, write scope)
		// before touching disk so denied edits never inspect repository files.
		preDec := compiled.Evaluate(agentpolicy.ActionRequest{
			Tool:       name,
			TargetPath: args.Path,
			FileBytes:  0,
			CallIndex:  callIndex,
			Approved:   false,
		})
		if !preDec.Allowed && preDec.ReasonCode != agentpolicy.ReasonApprovalRequired {
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			detail := ""
			if pathErr != nil {
				detail = pathErr.Error()
			}
			return policyDeniedMessage(name, preDec.ReasonCode, detail)
		}
		if pathErr != nil {
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			return "error: " + pathErr.Error()
		}
		info, symErr := validateNoSymlinkPath(root, rel, false, false)
		if symErr != nil {
			if errors.Is(symErr, errToolUnsafeTarget) {
				denyDec := agentpolicy.Decision{Allowed: false, ReasonCode: agentpolicy.ReasonInvalidPath}
				recordPolicyDecision(actionLog, name, args.Path, denyDec, 0)
				return policyDeniedMessage(name, agentpolicy.ReasonInvalidPath, symErr.Error())
			}
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			if !preDec.Allowed {
				return policyDeniedMessage(name, preDec.ReasonCode, "")
			}
			return "error: " + symErr.Error()
		}
		if args.OldText == "" {
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			if !preDec.Allowed {
				return policyDeniedMessage(name, preDec.ReasonCode, "")
			}
			return "error: old_text is required"
		}
		readLimit := boundedEditReadLimit(compiled.EffectiveMaxFileBytes(), len(args.OldText))
		if info.Size() > int64(readLimit) {
			denyDec := agentpolicy.Decision{Allowed: false, ReasonCode: agentpolicy.ReasonMaxFileBytesExceeded}
			recordPolicyDecision(actionLog, name, args.Path, denyDec, clampFileSizeForPolicy(info.Size(), compiled.EffectiveMaxFileBytes()))
			return policyDeniedMessage(name, agentpolicy.ReasonMaxFileBytesExceeded, "")
		}
		data, err := readBoundedToolFile(root, rel, readLimit)
		if err != nil {
			if errors.Is(err, errToolFileTooLarge) {
				denyDec := agentpolicy.Decision{Allowed: false, ReasonCode: agentpolicy.ReasonMaxFileBytesExceeded}
				overBytes := clampFileSizeForPolicy(info.Size(), compiled.EffectiveMaxFileBytes())
				if overBytes <= compiled.EffectiveMaxFileBytes() && compiled.EffectiveMaxFileBytes() < math.MaxInt {
					overBytes = compiled.EffectiveMaxFileBytes() + 1
				}
				recordPolicyDecision(actionLog, name, args.Path, denyDec, overBytes)
				return policyDeniedMessage(name, agentpolicy.ReasonMaxFileBytesExceeded, "")
			}
			if errors.Is(err, errToolUnsafeTarget) {
				denyDec := agentpolicy.Decision{Allowed: false, ReasonCode: agentpolicy.ReasonInvalidPath}
				recordPolicyDecision(actionLog, name, args.Path, denyDec, 0)
				return policyDeniedMessage(name, agentpolicy.ReasonInvalidPath, err.Error())
			}
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			if !preDec.Allowed {
				return policyDeniedMessage(name, preDec.ReasonCode, "")
			}
			return "error: " + err.Error()
		}
		src := string(data)
		count := strings.Count(src, args.OldText)
		if count == 0 {
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			if !preDec.Allowed {
				return policyDeniedMessage(name, preDec.ReasonCode, "")
			}
			return fmt.Sprintf("error: old_text not found in %s", rel)
		}
		if count > 1 {
			recordPolicyDecision(actionLog, name, args.Path, preDec, 0)
			if !preDec.Allowed {
				return policyDeniedMessage(name, preDec.ReasonCode, "")
			}
			return fmt.Sprintf("error: old_text matched %d times in %s; provide more surrounding context", count, rel)
		}
		updated := strings.Replace(src, args.OldText, args.NewText, 1)
		fileBytes := len(updated)
		dec := evaluateAndLogTool(compiled, actionLog, name, args.Path, fileBytes, callIndex)
		if !dec.Allowed {
			return policyDeniedMessage(name, dec.ReasonCode, "")
		}
		if _, recheckErr := validateNoSymlinkPath(root, rel, false, false); recheckErr != nil {
			if errors.Is(recheckErr, errToolUnsafeTarget) {
				return policyDeniedMessage(name, agentpolicy.ReasonInvalidPath, recheckErr.Error())
			}
			return "error: " + recheckErr.Error()
		}
		if err := root.WriteFile(rel, []byte(updated), fileModeForWrite(root, rel)); err != nil {
			return "error: " + err.Error()
		}
		return fmt.Sprintf("ok: edited %s", rel)

	case "write_file":
		var args struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			dec := evaluateAndLogTool(compiled, actionLog, name, "", 0, callIndex)
			if !dec.Allowed && dec.ReasonCode != agentpolicy.ReasonInvalidPath {
				return policyDeniedMessage(name, dec.ReasonCode, "")
			}
			return "error: invalid write_file arguments: " + err.Error()
		}
		rel, pathErr := sanitizeRepoRelPath(args.Path)
		fileBytes := len(args.Content)
		preDec := compiled.Evaluate(agentpolicy.ActionRequest{
			Tool:       name,
			TargetPath: args.Path,
			FileBytes:  fileBytes,
			CallIndex:  callIndex,
			Approved:   false,
		})
		if !preDec.Allowed && preDec.ReasonCode != agentpolicy.ReasonApprovalRequired {
			recordPolicyDecision(actionLog, name, args.Path, preDec, fileBytes)
			detail := ""
			if pathErr != nil {
				detail = pathErr.Error()
			}
			return policyDeniedMessage(name, preDec.ReasonCode, detail)
		}
		if pathErr != nil {
			recordPolicyDecision(actionLog, name, args.Path, preDec, fileBytes)
			return "error: " + pathErr.Error()
		}
		if _, symErr := validateNoSymlinkPath(root, rel, true, false); symErr != nil {
			if errors.Is(symErr, errToolUnsafeTarget) {
				denyDec := agentpolicy.Decision{Allowed: false, ReasonCode: agentpolicy.ReasonInvalidPath}
				recordPolicyDecision(actionLog, name, args.Path, denyDec, fileBytes)
				return policyDeniedMessage(name, agentpolicy.ReasonInvalidPath, symErr.Error())
			}
			recordPolicyDecision(actionLog, name, args.Path, preDec, fileBytes)
			if !preDec.Allowed {
				return policyDeniedMessage(name, preDec.ReasonCode, "")
			}
			return "error: " + symErr.Error()
		}
		recordPolicyDecision(actionLog, name, args.Path, preDec, fileBytes)
		if !preDec.Allowed {
			return policyDeniedMessage(name, preDec.ReasonCode, "")
		}
		dir := filepath.Dir(rel)
		if dir != "." && dir != "" {
			if err := root.MkdirAll(dir, 0o750); err != nil {
				return "error: " + err.Error()
			}
		}
		if err := root.WriteFile(rel, []byte(args.Content), fileModeForWrite(root, rel)); err != nil {
			return "error: " + err.Error()
		}
		return fmt.Sprintf("ok: wrote %s (%d bytes)", rel, len(args.Content))

	case "list_files":
		var args struct {
			Dir string `json:"dir"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				dec := evaluateAndLogTool(compiled, actionLog, name, "", 0, callIndex)
				if !dec.Allowed {
					return policyDeniedMessage(name, dec.ReasonCode, "")
				}
				return "error: invalid list_files arguments: " + err.Error()
			}
		}
		targetPath := ""
		startDir := "."
		var startRel string
		var pathErr error
		if trimmedDir := strings.TrimSpace(args.Dir); trimmedDir != "" && trimmedDir != "." {
			targetPath = args.Dir
			var rel string
			rel, pathErr = sanitizeRepoRelPath(args.Dir)
			if pathErr == nil {
				startRel = rel
				startDir = filepath.ToSlash(rel)
			}
		}
		preDec := compiled.Evaluate(agentpolicy.ActionRequest{
			Tool:       name,
			TargetPath: targetPath,
			FileBytes:  0,
			CallIndex:  callIndex,
			Approved:   false,
		})
		if !preDec.Allowed && preDec.ReasonCode != agentpolicy.ReasonApprovalRequired {
			recordPolicyDecision(actionLog, name, targetPath, preDec, 0)
			detail := ""
			if pathErr != nil {
				detail = pathErr.Error()
			}
			return policyDeniedMessage(name, preDec.ReasonCode, detail)
		}
		if pathErr != nil {
			recordPolicyDecision(actionLog, name, targetPath, preDec, 0)
			return "error: " + pathErr.Error()
		}
		if startRel != "" {
			if _, symErr := validateNoSymlinkPath(root, startRel, false, true); symErr != nil {
				if errors.Is(symErr, errToolUnsafeTarget) {
					denyDec := agentpolicy.Decision{Allowed: false, ReasonCode: agentpolicy.ReasonInvalidPath}
					recordPolicyDecision(actionLog, name, targetPath, denyDec, 0)
					return policyDeniedMessage(name, agentpolicy.ReasonInvalidPath, symErr.Error())
				}
				recordPolicyDecision(actionLog, name, targetPath, preDec, 0)
				if !preDec.Allowed {
					return policyDeniedMessage(name, preDec.ReasonCode, "")
				}
				return "error: " + symErr.Error()
			}
		}
		recordPolicyDecision(actionLog, name, targetPath, preDec, 0)
		if !preDec.Allowed {
			return policyDeniedMessage(name, preDec.ReasonCode, "")
		}
		files := []string{}
		err := fs.WalkDir(root.FS(), startDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if d.Name() == ".git" {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == "vendor" {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			files = append(files, p)
			if len(files) >= 500 {
				return fs.SkipAll
			}
			return nil
		})
		if err != nil {
			return "error: " + err.Error()
		}
		sort.Strings(files)
		return strings.Join(files, "\n")

	default:
		dec := evaluateAndLogTool(compiled, actionLog, name, "", 0, callIndex)
		if !dec.Allowed {
			return policyDeniedMessage(name, dec.ReasonCode, "")
		}
		return fmt.Sprintf("error: unknown tool %q", name)
	}
}

func sanitizeRepoRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("path is required")
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("absolute path %q is not allowed", raw)
	}
	cleaned := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path %q escapes repository root", raw)
	}
	if cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return "", fmt.Errorf("modifying .git path %q is not allowed", raw)
	}
	return filepath.FromSlash(cleaned), nil
}

func toolSpecs() []struct {
	Name        string
	Description string
	Schema      map[string]any
} {
	return []struct {
		Name        string
		Description string
		Schema      map[string]any
	}{
		{
			Name:        "read_file",
			Description: "Read a text file relative to the repository root.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Repository-relative file path"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "edit_file",
			Description: "Replace an exact unique substring inside a repository file.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":     map[string]any{"type": "string", "description": "Repository-relative file path"},
					"old_text": map[string]any{"type": "string", "description": "Exact existing text to replace"},
					"new_text": map[string]any{"type": "string", "description": "Replacement text"},
				},
				"required": []string{"path", "old_text", "new_text"},
			},
		},
		{
			Name:        "write_file",
			Description: "Write complete contents to a repository-relative file.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string", "description": "Repository-relative file path"},
					"content": map[string]any{"type": "string", "description": "Full file contents"},
				},
				"required": []string{"path", "content"},
			},
		},
		{
			Name:        "list_files",
			Description: "List files in the repository or a subdirectory.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"dir": map[string]any{"type": "string", "description": "Optional repository-relative directory"},
				},
			},
		},
	}
}

func openAIToolDefinitions(readOnly bool) []any {
	specs := toolSpecs()
	out := make([]any, 0, len(specs))
	for _, s := range specs {
		if readOnly && !isReadOnlyTool(s.Name) {
			continue
		}
		out = append(out, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        s.Name,
				"description": s.Description,
				"parameters":  s.Schema,
			},
		})
	}
	return out
}

func anthropicToolDefinitions(readOnly bool) []any {
	specs := toolSpecs()
	out := make([]any, 0, len(specs))
	for _, s := range specs {
		if readOnly && !isReadOnlyTool(s.Name) {
			continue
		}
		out = append(out, map[string]any{
			"name":         s.Name,
			"description":  s.Description,
			"input_schema": s.Schema,
		})
	}
	return out
}
